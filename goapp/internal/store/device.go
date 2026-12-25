package store

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
)

var (
	deviceUIDOnce sync.Once
	deviceUIDVal  string
)

// deviceUID 返回由设备指纹派生的 8 位十六进制标识，用于归档文件名。
// 同一台设备始终得到同一个值，且不直接暴露原始设备指纹。
func deviceUID() string {
	deviceUIDOnce.Do(func() {
		deviceUIDVal = uidFromFingerprint(deviceFingerprint())
	})
	return deviceUIDVal
}

// uidFromFingerprint 对设备指纹做 SHA-256，取前 4 字节编码为 8 位小写十六进制。
func uidFromFingerprint(fingerprint string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(fingerprint)))
	return hex.EncodeToString(sum[:4])
}

// deviceFingerprint 读取当前平台的稳定设备标识；读取失败时退回主机名。
func deviceFingerprint() string {
	switch runtime.GOOS {
	case "darwin":
		if out, err := exec.Command("ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output(); err == nil {
			if uuid := parseIORegUUID(string(out)); uuid != "" {
				return uuid
			}
		}
		if out, err := exec.Command("sysctl", "-n", "kern.uuid").Output(); err == nil {
			if uuid := strings.TrimSpace(string(out)); uuid != "" {
				return uuid
			}
		}
	case "linux":
		for _, path := range []string{
			"/etc/machine-id",
			"/var/lib/dbus/machine-id",
			"/sys/class/dmi/id/product_uuid",
		} {
			if data, err := os.ReadFile(path); err == nil {
				if id := strings.TrimSpace(string(data)); id != "" {
					return id
				}
			}
		}
	case "windows":
		if out, err := exec.Command("reg", "query", `HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid").Output(); err == nil {
			if id := parseMachineGuid(string(out)); id != "" {
				return id
			}
		}
	}
	if host, err := os.Hostname(); err == nil {
		if host = strings.TrimSpace(host); host != "" {
			return runtime.GOOS + ":" + host
		}
	}
	return runtime.GOOS
}

// parseIORegUUID 从 ioreg 输出中提取 IOPlatformUUID。
func parseIORegUUID(output string) string {
	for _, line := range strings.Split(output, "\n") {
		if !strings.Contains(line, `"IOPlatformUUID"`) {
			continue
		}
		i := strings.IndexByte(line, '=')
		if i < 0 {
			continue
		}
		return strings.Trim(strings.TrimSpace(line[i+1:]), `"`)
	}
	return ""
}

// parseMachineGuid 从 reg query 输出中提取 MachineGuid。
func parseMachineGuid(output string) string {
	for _, line := range strings.Split(output, "\n") {
		i := strings.Index(line, "MachineGuid")
		if i < 0 {
			continue
		}
		rest := line[i+len("MachineGuid"):]
		if j := strings.Index(rest, "REG_SZ"); j >= 0 {
			rest = rest[j+len("REG_SZ"):]
		}
		if id := strings.TrimSpace(rest); id != "" {
			return id
		}
	}
	return ""
}
