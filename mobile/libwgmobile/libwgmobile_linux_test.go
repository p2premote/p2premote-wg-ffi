//go:build linux

package libwgmobile

import (
	"net"
	"os"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

// 本组测试用非阻塞 socketpair 模拟 TUN fd（评审 round 2 阻塞 3 的夹具要求 +
// round 3 项 2/5 的断言收紧与身份核对）。
//
// 夹具语义（WSL 实测 + wireguard-go/Go 源码确认）：
//   - os.NewFile 会自动探测 fd 的非阻塞标志（IsNonblock → kindNonBlock），
//     读操作走 runtime poller 等待而非立即返回 EAGAIN——设备读循环阻塞等待，
//     不会触发自毁；Close 能唤醒阻塞在 poller 上的读（实测 WgStop 无挂起）。
//     因此设备在测试期间保持存活，所有权断言全部确定性成立。
//   - linux 的 close() 不会唤醒阻塞中的裸 syscall Read（同一 os.File 对象亦然，
//     WSL 实测变体 A/B 均挂起）——这正是旧夹具（管道 + 丢弃重包 + .Fd() 切模式）
//     并发挂起的根因；非阻塞 socketpair + 单包装器 + poller 语义杜绝该问题。
//   - 每个 fd 有且仅有一个持有者：socketpair fd 在测试侧始终是裸 int（零包装器），
//     Go 侧唯一包装器是 WgStartWithBorrowedTunFd 内部 dup 出的副本；不使用
//     os.Pipe().Fd()、不做 os.NewFile 重包、不依赖 GC。
//   - fd 打开/关闭状态用 unix.FcntlInt(fd, unix.F_GETFD, 0) 探测（EBADF 即已关闭）。
//
// 副本身份核对（round 3 项 5，取代 fd 号码预测）：F_DUPFD_CLOEXEC 副本与原 fd
// 共享同一 socket inode，而 socketpair 两端 inode 互异（WSL 实测：fd1 ino ≠ fd2
// ino、dup ino == fd1 ino）。扫描 /proc/self/fd 并逐一 fstat，即可按「与原 fd
// 共享 inode」唯一确定副本，彻底摆脱 fd 号码预测与复用干扰；原 fd 关闭后副本
// 仍持有同一 socket（dup 共享 struct file），inode 身份依然有效。
//
// 跨测试污染史（round 2 根因确认，修复在 generic 测试文件）：go1.26 的 os.File
// 带 GC finalizer，未显式关闭的陈旧原 File 包装器变为不可达时 finalizer 延迟
// 触发，关掉的 fd 号码可能已被本文件测试复用（症状：fd 凭空关闭 / dup EBADF /
// broken pipe）。generic 测试已改为「同一 fd 的每个包装器都必须被显式 Close
// 至少一次」纪律（go1.26 (*file).close 即使 syscall 报错也无条件清 finalizer），
// 进程级钉住已移除；本文件 socketpair fd 是裸 int（无 os.File 包装器），天然免疫。
//
// 关闭纪律：socketpair 的 fd 一律由测试体末尾显式关闭，本助手不注册任何
// cleanup 关闭——「先 fcntl 探测再关闭」的 cleanup 模式存在非原子窗口，
// 显式关闭是唯一无歧义的归属方式；失败路径泄漏由进程退出回收（泄漏期间
// fd 保持打开、号码不会被复用）。

// newNonBlockingSocketpair 创建 AF_UNIX/SOCK_STREAM 非阻塞对，fd 以裸 int
// 交给测试（测试侧零包装器对象）。关闭纪律见文件头注释。
func newNonBlockingSocketpair(t *testing.T) (int, int) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK, 0)
	if err != nil {
		t.Fatalf("Socketpair: %v", err)
	}
	return fds[0], fds[1]
}

// fdIsOpen 用 fcntl F_GETFD 探测 fd 是否仍是有效打开描述符（EBADF 表示已关闭）。
func fdIsOpen(fd int) bool {
	_, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	return err == nil
}

// socketInodeOf 用 fstat 取 fd 的 socket inode 号（dup 副本与原 fd 共享同一 inode）。
func socketInodeOf(t *testing.T, fd int) uint64 {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		t.Fatalf("Fstat(fd %d): %v", fd, err)
	}
	return st.Ino
}

// openFdsWithInode 扫描 /proc/self/fd，返回当前打开、inode 等于 inode 的全部 fd
// （排除 exclude 列表与扫描目录自身 fd）。扫描目录 fd 在返回前已关闭；扫描与
// 逐一 fstat 之间单线程测试体无其他 fd 打开动作，结果确定。
func openFdsWithInode(t *testing.T, inode uint64, exclude ...int) []int {
	t.Helper()
	dir, err := os.Open("/proc/self/fd")
	if err != nil {
		t.Fatalf("open /proc/self/fd: %v", err)
	}
	dirFd := int(dir.Fd())
	names, err := dir.Readdirnames(-1)
	dir.Close()
	if err != nil {
		t.Fatalf("ReadDir /proc/self/fd: %v", err)
	}
	excluded := make(map[int]bool, len(exclude))
	for _, fd := range exclude {
		excluded[fd] = true
	}
	matches := []int{}
	for _, name := range names {
		n, err := strconv.Atoi(name)
		if err != nil || n == dirFd || excluded[n] {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstat(n, &st); err != nil {
			continue // 号码已失效（单线程体内不应发生）：跳过
		}
		if st.Ino == inode && st.Ino != 0 {
			matches = append(matches, n)
		}
	}
	return matches
}

// writeReadRoundTrip 经 fd2 写入一字节、再从 fd1 读回，证明 fd1 仍打开可用。
// 调用前提：设备读循环已确认退出（失败分支的 dev.Close / 测试内 WgStop 会
// 等待读循环结束），避免字节被读循环抢走造成竞争。
func writeReadRoundTrip(t *testing.T, fd1, fd2 int) {
	t.Helper()
	if _, err := unix.Write(fd2, []byte{0x5A}); err != nil {
		t.Fatalf("fd2 写入失败: %v", err)
	}
	buf := make([]byte, 1)
	n, err := unix.Read(fd1, buf)
	if err != nil || n != 1 || buf[0] != 0x5A {
		t.Fatalf("fd1 读回失败: n=%d err=%v", n, err)
	}
}

// TestWgStartSuccessOperatesOnDuplicatedFd 验证 C3 契约成功路径（linux 真实 dup，
// round 3 身份核对版）：
//   - WgStartWithBorrowedTunFd 成功后副本按 inode 唯一确定（与原 fd 共享 inode，
//     恰一个）且打开；原 fd 保持打开——原 fd 的关闭责任始终在 Java 侧
//     （WgvpnService 在 wgStart 返回后立即关闭）；
//   - 关闭原 fd 后 Go 仍正常工作：控制面 IPC（WgAddPeer）成功；
//   - 关闭原 fd 后副本身份核对仍成立（round 3 项 5：不只依赖控制面 WgAddPeer）；
//   - 重复 WgStop 安全幂等，停止后 WgIsRunning 复位；
//   - 停止后副本关闭：inode 扫描不再有任何 fd 共享原 fd 的 inode；
//   - 可再次成功启动（第二轮同样按 inode 核对副本身份与关闭）。
func TestWgStartSuccessOperatesOnDuplicatedFd(t *testing.T) {
	fd1, fd2 := newNonBlockingSocketpair(t)
	kp, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	t.Cleanup(func() { wgStopIfRunning(t) })

	inode1 := socketInodeOf(t, fd1)
	port := freeUDPPort(t)
	res := WgStartWithBorrowedTunFd(fd1, kp.PrivateKeyHex, port, 1280)
	if !res.OK {
		t.Fatalf("合法 fd 下 WgStartWithBorrowedTunFd 应在 linux 成功，实际错误: %s", res.Error)
	}
	if !WgIsRunning() {
		t.Fatalf("WgStart 成功后 WgIsRunning 应为 true")
	}
	// 副本身份：除 fd1 外恰有一个 fd 共享 inode1（Go 接管的 dup 副本）且打开。
	dups := openFdsWithInode(t, inode1, fd1)
	if len(dups) != 1 {
		t.Fatalf("WgStart 成功后应恰有一个副本 fd 共享 inode %d，实际: %v", inode1, dups)
	}
	dupFd := dups[0]
	if !fdIsOpen(dupFd) {
		t.Fatalf("副本 fd %d 应打开（Go 只接管复制）", dupFd)
	}
	if !fdIsOpen(fd1) {
		t.Fatalf("WgStart 成功后原 fd 应仍然打开（Go 只接管副本）")
	}

	// Java 侧按契约关闭原 fd：唯一关闭；关闭后探测确认失效。
	unix.Close(fd1)
	if fdIsOpen(fd1) {
		t.Fatalf("unix.Close 后 fd1 应已关闭")
	}

	// 关闭原 fd 后 Go 仍正常工作：设备存活（读循环阻塞在 poller 上等待数据），
	// 控制面 IPC 添加 peer 成功。
	if r := WgAddPeer(kp.PublicKeyHex, "127.0.0.1:9", "", 0); !r.OK {
		t.Fatalf("WgAddPeer 应在关闭原 fd 后仍成功: %s", r.Error)
	}
	// 关闭原 fd 后副本身份核对仍成立（round 3 项 5）。
	if dups2 := openFdsWithInode(t, inode1, fd1); len(dups2) != 1 || dups2[0] != dupFd {
		t.Fatalf("关闭原 fd 后副本 fd %d 身份应仍成立，实际: %v", dupFd, dups2)
	}

	// 重复 WgStop 安全幂等；停止后单例复位。WgStop 的 Close 等待读循环退出，
	// 返回后副本必然已关闭。
	if r := WgStop(); !r.OK {
		t.Fatalf("第一次 WgStop: %s", r.Error)
	}
	if r := WgStop(); !r.OK {
		t.Fatalf("第二次 WgStop 应幂等安全: %s", r.Error)
	}
	if WgIsRunning() {
		t.Fatalf("WgStop 后 WgIsRunning 应为 false")
	}
	// 停止后副本已关闭：inode 扫描不再有任何 fd 共享 inode1（fd1 已按契约关闭，
	// 其 socket 随副本关闭彻底释放）。
	if remaining := openFdsWithInode(t, inode1); len(remaining) != 0 {
		t.Fatalf("WgStop 后副本应已关闭，仍发现共享 inode %d 的 fd: %v", inode1, remaining)
	}

	// 可再次成功启动（新 socketpair；fd1 已按契约由 Java 侧关闭）。
	fd3, fd4 := newNonBlockingSocketpair(t)
	inode3 := socketInodeOf(t, fd3)
	port2 := freeUDPPort(t)
	res = WgStartWithBorrowedTunFd(fd3, kp.PrivateKeyHex, port2, 1280)
	if !res.OK {
		t.Fatalf("第二次 WgStartWithBorrowedTunFd 应成功: %s", res.Error)
	}
	if dups3 := openFdsWithInode(t, inode3, fd3); len(dups3) != 1 {
		t.Fatalf("第二轮副本应按 inode 唯一确定，实际: %v", dups3)
	}
	if r := WgStop(); !r.OK {
		t.Fatalf("第二轮 WgStop: %s", r.Error)
	}
	if remaining := openFdsWithInode(t, inode3, fd3); len(remaining) != 0 {
		t.Fatalf("第二轮副本应在 WgStop 后关闭，仍发现共享 inode %d 的 fd: %v", inode3, remaining)
	}
	// 显式关闭本轮全部 socketpair fd（关闭纪律见文件头注释）。
	unix.Close(fd2)
	unix.Close(fd3)
	unix.Close(fd4)
}

// TestWgStartIpcSetInvalidPortLeavesOriginalFdToJava 故障注入：listen_port=70000
// 超出 u16，IpcSet 在解析阶段失败（先于绑定、与设备状态无关，确定性进入
// "failed to set listen_port" 失败面）。断言（round 3 项 2 收紧）：错误必须严格
// 指向 IpcSet 失败面且不得是设备启动失败面——本用例与端口占用用例各自严格
// 证明 dup 之后两条清理路径之一。所有权不变量：原 fd 打开且可用、副本已关闭
// （inode 扫描）、不挂起。
func TestWgStartIpcSetInvalidPortLeavesOriginalFdToJava(t *testing.T) {
	fd1, fd2 := newNonBlockingSocketpair(t)
	kp := mustPrivateKeyHex(t)
	t.Cleanup(func() { wgStopIfRunning(t) })

	inode1 := socketInodeOf(t, fd1)
	res := WgStartWithBorrowedTunFd(fd1, kp, 70000, 1280)
	if res.OK {
		t.Fatalf("越界 listen_port 应导致 WgStartWithBorrowedTunFd 失败")
	}
	if !contains(res.Error, "failed to set listen_port") {
		t.Fatalf("错误应严格指向 listen_port 设置失败（IpcSet 阶段），实际: %s", res.Error)
	}
	if contains(res.Error, "bring up") {
		t.Fatalf("越界端口应在 IpcSet 解析阶段失败，而非设备启动阶段，实际: %s", res.Error)
	}
	if WgIsRunning() {
		t.Fatalf("失败的 WgStartWithBorrowedTunFd 不得置位设备单例")
	}
	if !fdIsOpen(fd1) {
		t.Fatalf("IpcSet 失败后原 fd 应仍然打开（归 Java 侧关闭）")
	}
	// 副本已关闭（失败分支 dev.Close）：inode 扫描不再有任何 fd 共享 inode1。
	if remaining := openFdsWithInode(t, inode1, fd1); len(remaining) != 0 {
		t.Fatalf("IpcSet 失败后副本应已关闭，仍发现共享 inode %d 的 fd: %v", inode1, remaining)
	}
	// 失败分支的 dev.Close() 已等读循环退出，socketpair 往返验证无竞争：
	// 原 fd 仍打开可用。
	writeReadRoundTrip(t, fd1, fd2)
	// 显式关闭本测试的全部 socketpair fd（关闭纪律见文件头注释）。
	unix.Close(fd1)
	unix.Close(fd2)
}

// TestWgStartUpPortInUseLeavesOriginalFdToJava 故障注入：占用 UDP 端口使绑定
// 失败。round 3 阻塞 2 收紧（去掉合成 EventUp 后启动路径唯一且确定）：
// IpcSet listen_port 阶段在设备 DOWN 态时 BindUpdate 不实际绑定（device.go
// `if !device.isUp() { return nil }`），端口占用的失败确定 surfaced 于显式
// dev.Up() 阶段——错误必须严格为 "failed to bring up device" 且含端口占用
// 原因（address already in use），不再兼容 "listen_port" 前缀。与越界端口
// 用例各自严格证明 dup 之后两条清理路径之一。所有权不变量：原 fd 打开且
// 可用、副本已关闭（inode 扫描）、不挂起。
func TestWgStartUpPortInUseLeavesOriginalFdToJava(t *testing.T) {
	fd1, fd2 := newNonBlockingSocketpair(t)
	kp := mustPrivateKeyHex(t)
	t.Cleanup(func() { wgStopIfRunning(t) })

	// 先占用端口（blocker 的 inode 与 socketpair 互异，不影响后续身份扫描）。
	blocker, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatalf("占用 udp 端口: %v", err)
	}
	defer blocker.Close()
	occupiedPort := blocker.LocalAddr().(*net.UDPAddr).Port

	inode1 := socketInodeOf(t, fd1)
	res := WgStartWithBorrowedTunFd(fd1, kp, occupiedPort, 1280)
	if res.OK {
		t.Fatalf("端口占用应导致 WgStartWithBorrowedTunFd 失败")
	}
	if !contains(res.Error, "failed to bring up device") {
		t.Fatalf("错误应严格指向设备启动失败（Up 阶段），实际: %s", res.Error)
	}
	if !contains(res.Error, "address already in use") {
		t.Fatalf("错误应含端口占用原因，实际: %s", res.Error)
	}
	if contains(res.Error, "failed to set listen_port") {
		t.Fatalf("去掉合成 EventUp 后端口占用不应再 surfaced 于 IpcSet 阶段，实际: %s", res.Error)
	}
	if WgIsRunning() {
		t.Fatalf("失败的 WgStartWithBorrowedTunFd 不得置位设备单例")
	}
	if !fdIsOpen(fd1) {
		t.Fatalf("启动失败后原 fd 应仍然打开（归 Java 侧关闭）")
	}
	// 副本已关闭（失败分支 dev.Close）：inode 扫描不再有任何 fd 共享 inode1。
	if remaining := openFdsWithInode(t, inode1, fd1); len(remaining) != 0 {
		t.Fatalf("启动失败后副本应已关闭，仍发现共享 inode %d 的 fd: %v", inode1, remaining)
	}
	// 失败分支的 dev.Close() 已等读循环退出，往返验证无竞争：原 fd 仍可用。
	writeReadRoundTrip(t, fd1, fd2)
	// 显式关闭本测试的全部 socketpair fd（关闭纪律见文件头注释）。
	unix.Close(fd1)
	unix.Close(fd2)
}