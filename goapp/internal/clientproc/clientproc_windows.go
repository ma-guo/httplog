//go:build windows

// Package clientproc maps a proxied TCP connection back to the process that
// opened it. A TLS alert only names the client socket, which is useless when
// several apps share the proxy; the owning process tells the user whether the
// failure belongs to EC, WeChat or a browser.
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

// mibTCPRowOwnerPID matches MIB_TCPROW_OWNER_PID.
type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

// Lookup returns the pid and executable name that owns localAddr
// ("127.0.0.1:61071" as logged by the proxy). Zero and "" when unavailable,
// e.g. for protected processes or after the socket has already closed.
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

// Describe returns a short "name pid N" description of the process owning
// localAddr, or "" when it cannot be determined.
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
		// The table grew between the sizing call and this one; retry once more.
		if r != errorInsufficientBuffer {
			return 0
		}
	}
	return 0
}

// networkPort converts the port field, which the API stores in network byte
// order in a DWORD, to a host-order port number.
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
