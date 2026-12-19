//go:build windows

// clientproc 包把经代理的 TCP 连接映射回打开它的进程。
// TLS 告警只带客户端套接字，当多个应用共用
// 代理时这毫无用处；所属进程能告诉用户故障属于
// EC、微信还是浏览器。
package clientproc

import (
	"encoding/binary"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"syscall"
	"unsafe"
)

const (
	afInet                         = 2
	tcpTableOwnerPIDConnections    = 4
	processQueryLimitedInformation = 0x1000
	errorInsufficientBuffer        = 122
)

var (
	modIphlpapi                    = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtendedTcpTable        = modIphlpapi.NewProc("GetExtendedTcpTable")
	modKernel32                    = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess                = modKernel32.NewProc("OpenProcess")
	procQueryFullProcessImageNameW = modKernel32.NewProc("QueryFullProcessImageNameW")
	procCloseHandle                = modKernel32.NewProc("CloseHandle")
)

// mibTCPRowOwnerPID 对应 MIB_TCPROW_OWNER_PID。
type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

// Lookup 返回拥有 localAddr 的 pid 和可执行文件名
// （即代理日志中的 "127.0.0.1:61071"）。无法获取时返回 0 和 ""，
// 例如受保护进程或套接字已关闭。
func Lookup(localAddr string) (uint32, string) {
	_, portRaw, err := net.SplitHostPort(localAddr)
	if err != nil {
		return 0, ""
	}
	port, err := strconv.Atoi(portRaw)
	if err != nil || port <= 0 || port > 65535 {
		return 0, ""
	}
	pid := findPID(uint16(port))
	if pid == 0 {
		return 0, ""
	}
	return pid, imageName(pid)
}

// Describe 返回拥有 localAddr 的进程的简短 "name pid N" 描述，
// 无法确定时返回 ""。
func Describe(localAddr string) string {
	pid, name := Lookup(localAddr)
	if pid == 0 {
		return ""
	}
	if name == "" {
		return fmt.Sprintf("pid %d", pid)
	}
	return fmt.Sprintf("%s pid %d", name, pid)
}

func findPID(localPort uint16) uint32 {
	var size uint32
	procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, afInet, tcpTableOwnerPIDConnections, 0)
	if size == 0 {
		return 0
	}
	for attempt := 0; attempt < 3; attempt++ {
		buf := make([]byte, size)
		r, _, _ := procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0, afInet, tcpTableOwnerPIDConnections, 0,
		)
		if r == 0 {
			count := *(*uint32)(unsafe.Pointer(&buf[0]))
			if count == 0 {
				return 0
			}
			rows := unsafe.Slice((*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[4])), int(count))
			for i := range rows {
				if networkPort(rows[i].LocalPort) == localPort {
					return rows[i].OwningPID
				}
			}
			return 0
		}
		// 在探测大小和这次调用之间表又变大了；再重试一次。
		if r != errorInsufficientBuffer {
			return 0
		}
	}
	return 0
}

// networkPort 把 API 以网络字节序存储在 DWORD 中的端口字段
// 转为主机字节序的端口号。
func networkPort(v uint32) uint16 {
	b := (*[4]byte)(unsafe.Pointer(&v))
	return binary.BigEndian.Uint16(b[:2])
}

func imageName(pid uint32) string {
	if pid == 0 {
		return ""
	}
	h, _, _ := procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
	if h == 0 {
		return ""
	}
	defer procCloseHandle.Call(h)
	buf := make([]uint16, 1024)
	n := uint32(len(buf))
	ok, _, _ := procQueryFullProcessImageNameW.Call(
		h, 0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&n)),
	)
	if ok == 0 || n == 0 {
		return ""
	}
	return filepath.Base(syscall.UTF16ToString(buf[:n]))
}
