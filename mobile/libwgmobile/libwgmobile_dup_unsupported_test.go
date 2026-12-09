//go:build !android && !linux

package libwgmobile

import (
	"testing"
)

// TestWgStartWithBorrowedTunFdDupFailureLeavesOriginalFdToJava 在不支持 fd
// 复制的平台（本仓库单测在开发机/CI 的 windows 宿主上运行）上验证 C3 契约的
// 「dup 失败」故障注入路径：WgStartWithBorrowedTunFd 无法复制 fd 时必须返回
// 指向复制失败的错误、不得触碰原 fd、不得置位设备单例；原 fd 仍由 Java 侧
// 按契约负责关闭。android/linux 上 dup 真实可用，该场景由平台内路径覆盖，
// 本文件不参与编译。
func TestWgStartWithBorrowedTunFdDupFailureLeavesOriginalFdToJava(t *testing.T) {
	t.Cleanup(func() { wgStopIfRunning(t) })
	fd, f := newTempFdForTest(t)
	res := WgStartWithBorrowedTunFd(fd, mustPrivateKeyHex(t), freeUDPPort(t), 1280)
	if res.OK {
		t.Fatalf("不支持 fd 复制的平台应在 dup 阶段失败，而不是包装原 fd 继续启动")
	}
	if !contains(res.Error, "duplicate") {
		t.Fatalf("错误应指向 fd 复制失败，实际: %s", res.Error)
	}
	if WgIsRunning() {
		t.Fatalf("失败的 WgStartWithBorrowedTunFd 不得置位设备单例")
	}
	// 原 fd 仍打开：用原 File 探测（常规文件无模式语义，Stat 安全）。
	if _, err := f.Stat(); err != nil {
		t.Fatalf("dup 失败后原 fd 应仍然打开（归 Java 侧关闭）: %v", err)
	}
	// 模拟 Java 侧按契约关闭原 fd：唯一关闭者，恰一次。
	f.Close()
}