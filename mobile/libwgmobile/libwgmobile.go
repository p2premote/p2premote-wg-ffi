// Package libwgmobile wraps the tailscale/wireguard-go userspace WireGuard
// implementation for Android via gomobile.
//
// On Android there is no kernel WireGuard module and no wg.exe CLI. This
// package runs the full WireGuard protocol in-process (userspace) and connects
// it to an Android VpnService TUN file descriptor.
//
// Lifecycle:
//  1. Android side calls VpnService.establish() to get a TUN fd.
//  2. Android calls WgStartWithBorrowedTunFd(fd, privateKeyHex, listenPort) to
//     start WG. The name states the ownership semantics: the caller's fd is
//     borrowed only to be duplicated. Go owns and closes only the copy: an
//     internal startup failure closes the copy before returning the error, and
//     the success path keeps it alive until WgStop. The original fd stays owned
//     by the Java side, which closes it as soon as the wgStart call returns,
//     whatever the result. Neither side ever closes the other's fd (review C3
//     ownership contract). The explicit name is also a compile-time tripwire:
//     Java code bound against an older AAR (where the entry is wgStart) fails
//     to compile, forcing the AAR to be rebuilt together with this source.
//  3. Android calls WgAddPeer(...) for each peer.
//  4. Android polls WgPeerLastHandshake(peerPubkeyHex) until > 0 (handshake OK).
//  5. On teardown Android calls WgStop().
//
// The WG peer Endpoint points at "127.0.0.1:<local_forward_port>", the local
// forward port of the punch-native (Rust) UDP tunnel, so WG-encrypted packets
// ride the plain outer P2P transport. The tunnel's sockets must be
// VpnService.protect()-ed; WgvpnService on the Android side owns that.
package libwgmobile

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
	wgTun "github.com/tailscale/wireguard-go/tun"
	"golang.org/x/crypto/curve25519"
)

// ============ android TUN fd wrapper ============

// androidTun wraps an Android VpnService file descriptor as a tun.Device.
// The fd behaves like a TUN device: Read returns IP packets, Write injects them.
type androidTun struct {
	f      *os.File
	mtu    int
	events chan wgTun.Event
	mu     sync.Mutex
	closed bool
}

func newAndroidTun(fd int, mtu int) (*androidTun, error) {
	if fd < 0 {
		return nil, errors.New("invalid fd")
	}
	if mtu <= 0 {
		mtu = 1280
	}
	// Wrap a fd already duplicated by WgStartWithBorrowedTunFd (see the ownership
	// contract in the package doc). Closing this os.File closes Go's copy only;
	// the original fd handed over by Java belongs to the Java side and is closed
	// there.
	f := os.NewFile(uintptr(fd), "android-tun")
	// No synthetic EventUp is pre-queued here (review round 3, blocker 2):
	// wireguard-go's RoutineTUNEventReader calls dev.Up() asynchronously on
	// EventUp and DISCARDS the error, racing the explicit IpcSet/Up sequence
	// below — the device could bind a random port before listen_port is
	// configured (BindUpdate zeroes the port on a failed rebind). The device
	// is now brought up solely by the explicit dev.Up() after IpcSet
	// configuration completes; the events channel stays idle until Close
	// (RoutineTUNEventReader simply blocks on it and exits when it closes).
	t := &androidTun{
		f:      f,
		mtu:    mtu,
		events: make(chan wgTun.Event, 8),
	}
	return t, nil
}

func (t *androidTun) File() *os.File { return t.f }

func (t *androidTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := t.f.Read(bufs[0][offset:])
	if err != nil {
		return 0, err
	}
	sizes[0] = n
	return 1, nil
}

func (t *androidTun) Write(bufs [][]byte, offset int) (int, error) {
	for _, buf := range bufs {
		n, err := t.f.Write(buf[offset:])
		if err != nil {
			return 0, err
		}
		if n != len(buf)-offset {
			return 0, io.ErrShortWrite
		}
	}
	return len(bufs), nil
}

func (t *androidTun) MTU() (int, error)          { return t.mtu, nil }
func (t *androidTun) Name() (string, error)      { return "android-tun", nil }
func (t *androidTun) Events() <-chan wgTun.Event { return t.events }

func (t *androidTun) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	close(t.events)
	return t.f.Close()
}

func (t *androidTun) BatchSize() int { return 1 }

// ============ WG device singleton ============

var (
	wgMu  sync.Mutex
	wgDev *device.Device
)

// WgResult is the common return type.
type WgResult struct {
	OK    bool
	Error string
}

// WgStartWithBorrowedTunFd creates a WG userspace device bound to an Android
// TUN fd. "Borrowed" states the contract: the fd is borrowed only to be
// duplicated; Go never closes it.
//
// Ownership: Go duplicates tunFd and takes responsibility for closing the copy
// on every path: a startup failure closes the copy before returning the error,
// and the success path closes it in WgStop. The caller keeps the original fd
// and closes it once this call returns, whatever the result.
//
// Parameters:
//   - tunFd: the fd from VpnService.establish(); duplicated internally, never closed by Go
//   - privateKeyHex: WG private key in hex (64 hex chars)
//   - listenPort: WG UDP listen port (51820); WG receives from the punch-native forwarder
//   - mtu: TUN MTU (recommend 1280)
func WgStartWithBorrowedTunFd(tunFd int, privateKeyHex string, listenPort, mtu int) *WgResult {
	wgMu.Lock()
	defer wgMu.Unlock()

	// Failures below this guard happen before Go takes ownership of any fd:
	// the original fd stays the caller's (Java's) responsibility to close.
	if wgDev != nil {
		return &WgResult{Error: "wg device already running; call WgStop first"}
	}

	var sk device.NoisePrivateKey
	if err := sk.FromHex(privateKeyHex); err != nil {
		return &WgResult{Error: "invalid private key hex: " + err.Error()}
	}

	// Ownership contract (review C3): duplicate the fd instead of wrapping the
	// caller's fd directly. The old code wrapped the original fd, so every
	// startup-failure branch below closed it while Java's cleanupNative still
	// believed it owned the fd: a double-close. From the successful dup on,
	// Go owns the copy and is the only party closing it.
	dupFd, err := dupTunFd(tunFd)
	if err != nil {
		return &WgResult{Error: "failed to duplicate tun fd: " + err.Error()}
	}

	t, err := newAndroidTun(dupFd, mtu)
	if err != nil {
		// Defensive: with dupFd >= 0 and a defaulted mtu this cannot fail; if it
		// ever does, close the copy so the duplicated fd never leaks.
		closeTunFd(dupFd)
		return &WgResult{Error: "failed to create tun: " + err.Error()}
	}

	logger := device.NewLogger(device.LogLevelVerbose, "libwg")
	dev := device.NewDevice(wgTun.Device(t), conn.NewDefaultBind(), logger)
	// Review round 2 (item 6): every failure branch below relies solely on
	// dev.Close(), which closes the underlying tun (Go's copy) internally and
	// is idempotent. The separate t.Close() calls were a redundant second
	// shutdown path for the same copy.
	if err := dev.SetPrivateKey(sk); err != nil {
		dev.Close()
		return &WgResult{Error: "failed to set private key: " + err.Error()}
	}

	// Set the listen port via IPC uapi.
	conf := fmt.Sprintf("listen_port=%d\n", listenPort)
	if err := dev.IpcSet(conf); err != nil {
		dev.Close()
		return &WgResult{Error: "failed to set listen_port: " + err.Error()}
	}

	if err := dev.Up(); err != nil {
		dev.Close()
		return &WgResult{Error: "failed to bring up device: " + err.Error()}
	}

	wgDev = dev
	return &WgResult{OK: true}
}

// WgAddPeer adds or updates a WG peer.
//
// Parameters:
//   - peerPubkeyHex: peer public key in hex
//   - endpoint: peer endpoint, e.g. "127.0.0.1:12345" (punch-native local forward port)
//   - allowedIPs: comma-separated CIDRs, e.g. "100.99.71.38/32,192.168.1.0/24"
//   - persistentKeepalive: keepalive interval in seconds (recommend 25, 0 to disable)
func WgAddPeer(peerPubkeyHex, endpoint, allowedIPs string, persistentKeepalive int) *WgResult {
	wgMu.Lock()
	defer wgMu.Unlock()

	if wgDev == nil {
		return &WgResult{Error: "wg device not started"}
	}

	// Validate public key hex.
	var pk device.NoisePublicKey
	if err := pk.FromHex(peerPubkeyHex); err != nil {
		return &WgResult{Error: "invalid peer pubkey hex: " + err.Error()}
	}

	conf := fmt.Sprintf("public_key=%s\n", peerPubkeyHex)
	if endpoint != "" {
		conf += fmt.Sprintf("endpoint=%s\n", endpoint)
	}
	if allowedIPs != "" {
		for _, cidr := range strings.Split(allowedIPs, ",") {
			if cidr != "" {
				conf += fmt.Sprintf("allowed_ip=%s\n", cidr)
			}
		}
	}
	if persistentKeepalive > 0 {
		conf += fmt.Sprintf("persistent_keepalive_interval=%d\n", persistentKeepalive)
	}

	if err := wgDev.IpcSet(conf); err != nil {
		return &WgResult{Error: "failed to add peer: " + err.Error()}
	}
	return &WgResult{OK: true}
}

// WgRemovePeer removes a WG peer by public key.
func WgRemovePeer(peerPubkeyHex string) *WgResult {
	wgMu.Lock()
	defer wgMu.Unlock()

	if wgDev == nil {
		return &WgResult{Error: "wg device not started"}
	}

	conf := fmt.Sprintf("public_key=%s\nremove=true\n", peerPubkeyHex)
	if err := wgDev.IpcSet(conf); err != nil {
		return &WgResult{Error: "failed to remove peer: " + err.Error()}
	}
	return &WgResult{OK: true}
}

// WgPeerLastHandshake returns the unix timestamp (seconds) of the last
// successful handshake with the given peer, or 0 if no handshake yet.
func WgPeerLastHandshake(peerPubkeyHex string) int64 {
	wgMu.Lock()
	dev := wgDev
	wgMu.Unlock()

	if dev == nil {
		return 0
	}

	// Parse IpcGet output to find the peer's last_handshake.
	out, err := dev.IpcGet()
	if err != nil {
		return 0
	}
	return parseLastHandshake(out, peerPubkeyHex)
}

// WgTransferStats holds per-peer receive/transmit byte counters read from the
// WireGuard UAPI. RxBytes is bytes received FROM the peer (download),
// TxBytes is bytes sent TO the peer (upload).
//
// Note: wireguard-go resets these counters to 0 on each rekey (key rotation).
// Callers computing cumulative traffic must detect the wrap (current < previous)
// and re-baseline from 0, not treat it as a negative delta.
type WgTransferStats struct {
	OK      bool
	RxBytes int64
	TxBytes int64
	Error   string
}

// WgPeerTransferBytes returns rx/tx byte counters for the given peer.
// Returns OK=false if the WG device is not running or the peer is not found.
func WgPeerTransferBytes(peerPubkeyHex string) *WgTransferStats {
	wgMu.Lock()
	dev := wgDev
	wgMu.Unlock()

	if dev == nil {
		return &WgTransferStats{Error: "wg device not started"}
	}

	out, err := dev.IpcGet()
	if err != nil {
		return &WgTransferStats{Error: err.Error()}
	}
	rx, tx := parseTransferBytes(out, peerPubkeyHex)
	return &WgTransferStats{OK: true, RxBytes: rx, TxBytes: tx}
}

// WgStop tears down the WG device and closes Go's duplicated TUN copy. The
// original fd handed to WgStartWithBorrowedTunFd was never Go's to close; the
// Java side owns it and closes it after the wgStart call returns.
func WgStop() *WgResult {
	wgMu.Lock()
	defer wgMu.Unlock()

	if wgDev == nil {
		return &WgResult{OK: true}
	}
	// dev.Close() closes the underlying tun (Go's duplicated copy) internally
	// and is idempotent; the former wgTunDev field and its second Close were a
	// redundant shutdown path for the same copy (review round 3, item 3).
	wgDev.Close()
	wgDev = nil
	return &WgResult{OK: true}
}

// WgIsRunning returns whether the WG device is currently active.
func WgIsRunning() bool {
	wgMu.Lock()
	defer wgMu.Unlock()
	return wgDev != nil
}

// ============ key generation ============

// Keypair holds a generated WireGuard key pair in hex.
type Keypair struct {
	// Private key in lowercase hex (64 chars).
	PrivateKeyHex string
	// Public key in lowercase hex (64 chars).
	PublicKeyHex string
}

// GenerateKeypair generates a new random WireGuard key pair.
func GenerateKeypair() (*Keypair, error) {
	// Generate 32 random bytes, clamp per WireGuard spec, derive public key.
	var sk [32]byte
	if _, err := rand.Read(sk[:]); err != nil {
		return nil, err
	}
	// Clamp: clear low 3 bits of byte 0, clear high bit of byte 31, set bit 6 of byte 31.
	sk[0] &= 248
	sk[31] = (sk[31] & 127) | 64

	var pk [32]byte
	curve25519.ScalarBaseMult(&pk, &sk)

	return &Keypair{
		PrivateKeyHex: hex.EncodeToString(sk[:]),
		PublicKeyHex:  hex.EncodeToString(pk[:]),
	}, nil
}

// ============ helpers ============

// wgPeerUAPIValues returns the value of each requested key from the
// wireguard-go UAPI dump, scoped to the peer block whose public_key matches
// pubkeyHex (hex compare, case-insensitive). A peer block runs from its
// public_key line to the next public_key or errno line; keys that never
// appear are absent from the returned map.
func wgPeerUAPIValues(uapiOut, pubkeyHex string, keys ...string) map[string]string {
	values := make(map[string]string, len(keys))
	found := false
	for _, line := range strings.Split(uapiOut, "\n") {
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "public_key":
			found = strings.EqualFold(val, pubkeyHex)
		case "errno":
			if found {
				return values
			}
		default:
			if !found {
				continue
			}
			for _, want := range keys {
				if key == want {
					values[key] = val
				}
			}
		}
	}
	return values
}

// parseLastHandshake returns the unix timestamp (seconds) of the peer's last
// successful handshake, or 0 if the peer has not handshaken.
func parseLastHandshake(uapiOut, pubkeyHex string) int64 {
	sec, _ := strconv.ParseInt(wgPeerUAPIValues(uapiOut, pubkeyHex, "last_handshake_time_sec")["last_handshake_time_sec"], 10, 64)
	return sec
}

// parseTransferBytes returns the peer's rx_bytes/tx_bytes counters.
func parseTransferBytes(uapiOut, pubkeyHex string) (rx, tx int64) {
	values := wgPeerUAPIValues(uapiOut, pubkeyHex, "rx_bytes", "tx_bytes")
	rx, _ = strconv.ParseInt(values["rx_bytes"], 10, 64)
	tx, _ = strconv.ParseInt(values["tx_bytes"], 10, 64)
	return
}
