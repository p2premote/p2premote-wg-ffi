//go:build android || linux

package libwgmobile

import "golang.org/x/sys/unix"

// dupTunFd 复制（dup）Java 侧传入的 TUN fd。
//
// 所有权契约（评审 C3）：原 fd 永远由 Java 侧关闭——WgvpnService 在 wgStart
// 调用结束后（无论成功、失败还是抛异常）立即关闭原 fd。Go 只操作并关闭自己
// 复制出来的副本：启动内部失败时在返回错误前关闭副本，成功时副本存活到
// WgStop 才关闭。双方各自只关自己拥有的 fd，启动失败路径因此既不会像旧实现
// 那样 double-close（Go 关掉原 fd，而 Java 的 cleanupNative 仍以为归自己），
// 也不会泄漏副本。
//
// 使用 fcntl F_DUPFD_CLOEXEC（评审 round 2 建议 6）：原子地复制 fd 并在副本上
// 设置 CLOEXEC，副本不会泄漏进 exec 出的子进程；相比先 dup 再单独设置
// CLOEXEC 标志，没有中间窗口。
func dupTunFd(fd int) (int, error) {
	return unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
}

// closeTunFd 关闭复制出来的副本 fd。仅用于 newAndroidTun 在 dup 成功之后
// 失败的防御分支；该分支实际不可达（dup 成功后 fd 必然 >= 0，mtu 会取默认值），
// 调用方有意忽略其错误返回值。
func closeTunFd(fd int) error {
	return unix.Close(fd)
}