package libwgmobile

import (
	"net"
	"os"
	"strings"
	"testing"

	wgTun "github.com/tailscale/wireguard-go/tun"
)

// 本组测试验证 C3 修复后的 TUN fd 所有权契约（入口 WgStartWithBorrowedTunFd）：
//   - Go 侧先复制（dup）Java 传入的 fd，只拥有并负责关闭副本；
//   - dup 之前的任何失败（设备已运行、私钥非法、dup 本身失败）Go 都不触碰 fd，
//     原 fd 仍由 Java 侧关闭；
//   - dup 之后的失败路径由 Go 关闭副本（dev.Close 内部关 tun，androidTun.Close 幂等）。
//
// 夹具纪律（评审 round 2 阻塞 3）：
//   - 本文件不使用 os.Pipe().Fd()：管道 fd 的模式切换与「丢弃原包装器再重包」
//     是 linux 夹具并发挂起的根因（linux 的 close 不会唤醒阻塞 Read，
//     多包装器下 Close 甚至传不到读方持有的对象）。
//   - 需要真实 fd 时用临时常规文件（无阻塞/非阻塞模式语义，跨平台一致）。
//   - 每个 fd 有且仅有一个关闭者：原 *os.File 保留到测试明确结束，关闭动作
//     （原 File.Close 或持有它的 androidTun.Close）全程至多一次，不重包。
//   - fd 打开/关闭状态用原 File 的 Stat 探测（外部关闭后 Stat 报 EBADF）。
//   - go1.26 的 os.File 带 GC finalizer：File 对象在自身未被显式 Close 的情况下
//     变为不可达时，finalizer 会关闭其 fd 号码——双包装器场景（原 f 与
//     newAndroidTun 内部 os.NewFile(fd) 包装同一 fd）下，原 f 若未显式关闭，
//     finalizer 延迟触发时可能关掉已被后继测试复用的 fd 号码（round 2 全套件
//     -count=10 污染根因，最小探针演示）。go1.26 的 (*file).close 即使 syscall
//     close 报错也会无条件清除 finalizer（file_unix.go:321-322）——因此本文件
//     纪律：同一 fd 的每个包装器都必须被显式 Close 至少一次（第二次 close 返回
//     EBADF 无害：单线程且号码无复用窗口），进程级钉住妥协已移除（round 3 项 5）。
//     显式关闭纪律（唯一成功关闭者）保持不变。

// newTempFdForTest 创建临时常规文件并返回其 fd 与原始 *os.File。
// fd 的成功关闭由各测试显式指定的唯一关闭者执行（见各测试注释）；同一 fd 的
// 每个包装器都必须被显式 Close 至少一次——go1.26 os.File 带 GC finalizer，
// 从未显式关闭的 File 变为不可达后会由 finalizer 关闭其 fd 号码（根因与
// 纪律见文件头注释）。
func newTempFdForTest(t *testing.T) (int, *os.File) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "tunfd-*.bin")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	return int(f.Fd()), f
}

// wgStopIfRunning 防御性清理单例设备，避免测试间相互污染。
func wgStopIfRunning(t *testing.T) {
	t.Helper()
	if WgIsRunning() {
		if res := WgStop(); !res.OK {
			t.Errorf("WgStop cleanup: %s", res.Error)
		}
	}
}

// mustPrivateKeyHex 生成一对合法 WG 密钥，返回私钥 hex。
func mustPrivateKeyHex(t *testing.T) string {
	t.Helper()
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	return kp.PrivateKeyHex
}

// freeUDPPort 取一个当前未被占用的 UDP 端口（供需要真实绑定的测试使用）。
func freeUDPPort(t *testing.T) int {
	t.Helper()
	addr, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatalf("listen udp :0: %v", err)
	}
	port := addr.LocalAddr().(*net.UDPAddr).Port
	addr.Close()
	return port
}

// contains 是 strings.Contains 的本地别名，减少断言处的导入噪音。
func contains(s, sub string) bool {
	return strings.Contains(s, sub)
}

func TestNewAndroidTunRejectsNegativeFd(t *testing.T) {
	tun, err := newAndroidTun(-1, 1280)
	if err == nil {
		t.Fatalf("newAndroidTun(-1) 应返回错误，实际得到 tun=%v", tun)
	}
	if tun != nil {
		t.Fatalf("newAndroidTun(-1) 应返回 nil tun")
	}
}

func TestNewAndroidTunDefaultsNonPositiveMTU(t *testing.T) {
	fd, f := newTempFdForTest(t)
	// 所有权纪律（round 3 项 5，移除双包装器钉住妥协）：tun.Close 是唯一的成功
	// syscall 关闭者；原始 File 也显式关闭一次——fd 已被 tun 关闭，该 syscall
	// 必然报错（EBADF），但 go1.26 (*file).close 在错误路径也无条件清除
	// finalizer，两个包装器均解除武装，GC 延迟关闭不可能发生。
	tun, err := newAndroidTun(fd, 0)
	if err != nil {
		t.Fatalf("newAndroidTun(fd, 0): %v", err)
	}
	mtu, err := tun.MTU()
	if err != nil || mtu != 1280 {
		t.Fatalf("MTU 应回退默认 1280，实际 %d/%v", mtu, err)
	}
	if err := tun.Close(); err != nil {
		t.Fatalf("tun.Close: %v", err)
	}
	if err := f.Close(); err == nil {
		t.Fatalf("原始 File 第二次显式关闭应失败（fd 已被 tun 关闭）")
	}
}

func TestAndroidTunCloseIsIdempotent(t *testing.T) {
	_, f := newTempFdForTest(t)
	// 直接用原始 File 构造 androidTun（包内测试）：fd 有且仅有一个持有包装器
	// （f 本身），不经 os.NewFile 重包、不丢弃原对象。
	tun := &androidTun{f: f, mtu: 1280, events: make(chan wgTun.Event, 8)}
	tun.events <- wgTun.EventUp
	// 第一次 Close 关闭 fd；第二次必须幂等返回 nil（不得二次 close 同一 fd）。
	if err := tun.Close(); err != nil {
		t.Fatalf("第一次 tun.Close: %v", err)
	}
	if err := tun.Close(); err != nil {
		t.Fatalf("第二次 tun.Close 应幂等返回 nil，实际 %v", err)
	}
	// Close 后事件通道应已关闭：先取走缓冲的 EventUp，再收到 ok=false。
	events := tun.Events()
	<-events
	if _, ok := <-events; ok {
		t.Fatalf("Close 后事件通道应已关闭")
	}
	// fd 已被 tun.Close（即 f.Close）关闭：原 File 探测应报错。
	if _, err := f.Stat(); err == nil {
		t.Fatalf("tun.Close 后 fd 应已关闭")
	}
}

func TestAndroidTunReadReturnsInjectedBytes(t *testing.T) {
	_, f := newTempFdForTest(t)
	tun := &androidTun{f: f, mtu: 1280, events: make(chan wgTun.Event, 8)}
	tun.events <- wgTun.EventUp
	defer tun.Close() // fd 的唯一关闭者

	payload := "wg-packet"
	if _, err := f.Write([]byte(payload)); err != nil {
		t.Fatalf("原 File 注入失败: %v", err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatalf("Seek: %v", err)
	}
	bufs := [][]byte{make([]byte, 64)}
	sizes := []int{0}
	count, err := tun.Read(bufs, sizes, 0)
	if err != nil {
		t.Fatalf("tun.Read: %v", err)
	}
	if count != 1 || sizes[0] != len(payload) {
		t.Fatalf("Read 应返回 1 个包 %d 字节，实际 count=%d sizes[0]=%d", len(payload), count, sizes[0])
	}
	if string(bufs[0][:sizes[0]]) != payload {
		t.Fatalf("Read 内容应为 %q，实际 %q", payload, string(bufs[0][:sizes[0]]))
	}
}

func TestWgStartWithBorrowedTunFdRejectsNegativeFdBeforeTakingOwnership(t *testing.T) {
	t.Cleanup(func() { wgStopIfRunning(t) })
	// fd=-1：dup 必然失败（linux 上 EBADF，其他平台不支持错误），Go 不得接管
	// 任何 fd；错误信息应指向复制失败，而不是旧的「直接包装原 fd」路径。
	res := WgStartWithBorrowedTunFd(-1, mustPrivateKeyHex(t), 51820, 1280)
	if res.OK {
		t.Fatalf("WgStartWithBorrowedTunFd(-1) 应失败")
	}
	if !contains(res.Error, "duplicate") {
		t.Fatalf("WgStartWithBorrowedTunFd(-1) 错误应指向 fd 复制失败，实际: %s", res.Error)
	}
	if WgIsRunning() {
		t.Fatalf("失败的 WgStartWithBorrowedTunFd 不得置位设备单例")
	}
}

func TestWgStartWithBorrowedTunFdInvalidKeyLeavesOriginalFdToJava(t *testing.T) {
	t.Cleanup(func() { wgStopIfRunning(t) })
	fd, f := newTempFdForTest(t)
	// 私钥非法属于「接管前失败」：Go 不得关闭原 fd，原 fd 仍归 Java 侧。
	res := WgStartWithBorrowedTunFd(fd, "zz-not-a-key", 51820, 1280)
	if res.OK {
		t.Fatalf("非法私钥应导致 WgStartWithBorrowedTunFd 失败")
	}
	if !contains(res.Error, "private key") {
		t.Fatalf("错误应指向私钥非法，实际: %s", res.Error)
	}
	// 原 fd 仍打开可用：用原 File 探测（若 Go 背后关掉，Stat 会报错）。
	if _, err := f.Stat(); err != nil {
		t.Fatalf("接管前失败后原 fd 应仍然打开（归 Java 关闭）: %v", err)
	}
	// 模拟 Java 侧按契约关闭原 fd：唯一关闭者，恰一次。
	f.Close()
}