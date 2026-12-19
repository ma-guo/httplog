//go:build !windows

// clientproc 包把经代理的 TCP 连接映射回打开它的进程。
// 其他平台在 Windows EC 调试流程中用不到它，
// 因此 Lookup 在这些平台上总是报告 "unknown"。
package clientproc

// Lookup 返回拥有 localAddr 的 pid 和可执行文件名。它只在
// Windows 上实现。
func Lookup(localAddr string) (uint32, string) { return 0, "" }

// Describe 返回简短的 "name pid N" 描述，非 Windows 上返回 ""。
func Describe(localAddr string) string { return "" }
