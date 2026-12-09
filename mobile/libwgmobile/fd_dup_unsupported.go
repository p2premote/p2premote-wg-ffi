//go:build !android && !linux

package libwgmobile

import "errors"

// errFdDupUnsupported 标记无法复制 fd 的平台。libwgmobile 的真实运行平台
// 是 Android（gomobile bind 产出 AAR）；此回退实现让包在其他宿主（如
// Windows 开发机/CI）上仍可编译，失败路径保持可单测。
var errFdDupUnsupported = errors.New("tun fd duplication requires android or linux")

// dupTunFd 在不受支持的平台上一律失败：WgStartWithBorrowedTunFd 由此不接管
// 任何 fd 所有权，原 fd 仍由 Java 侧按契约负责关闭。
func dupTunFd(fd int) (int, error) {
	return 0, errFdDupUnsupported
}

// closeTunFd 在不受支持的平台不可达（dupTunFd 不会成功），为对称起见
// 返回同一原因错误。
func closeTunFd(fd int) error {
	return errFdDupUnsupported
}