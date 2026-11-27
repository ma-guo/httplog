//go:build windows

package sysproxy

import (
	"fmt"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/windows/registry"
)

const platformName = "windows"

const keyPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

type windowsManager struct{}

func newPlatform() platformManager { return windowsManager{} }

func (windowsManager) listServices() ([]string, error) {
	return []string{"WinINet"}, nil
}

func (windowsManager) snapshotService(string) (ServiceState, error) {
	key, err := registry.OpenKey(registry.CURRENT_USER, keyPath, registry.QUERY_VALUE)
	if err != nil {
		return ServiceState{}, err
	}
	defer key.Close()

	enabled := uint32(0)
	if v, _, err := key.GetIntegerValue("ProxyEnable"); err == nil {
		enabled = uint32(v)
	}
	server, _, _ := key.GetStringValue("ProxyServer")
	override, _, _ := key.GetStringValue("ProxyOverride")
	autoURL, _, _ := key.GetStringValue("AutoConfigURL")
	ep := Endpoint{Enabled: enabled != 0, Server: server}
	if h, p, ok := strings.Cut(server, ":"); ok {
		if n, err := strconv.Atoi(p); err == nil && !strings.Contains(h, "=") {
			ep.Server, ep.Port = h, n
		}
	}
	return ServiceState{Web: ep, Secure: ep, Bypass: splitOverride(override), AutoPAC: autoURL}, nil
}

func (windowsManager) apply(_ []string, host string, port int) error {
	key, err := registry.OpenKey(registry.CURRENT_USER, keyPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	if err := key.SetStringValue("ProxyServer", fmt.Sprintf("%s:%d", host, port)); err != nil {
		return err
	}
	if err := key.SetDWordValue("ProxyEnable", 1); err != nil {
		return err
	}
	if err := key.SetStringValue("ProxyOverride", "localhost;127.0.0.1;<local>"); err != nil {
		return err
	}
	notifyWinINet()
	return nil
}

func (windowsManager) restore(services map[string]ServiceState) error {
	st, ok := services["WinINet"]
	if !ok {
		return nil
	}
	key, err := registry.OpenKey(registry.CURRENT_USER, keyPath, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	if st.Web.Server != "" {
		server := st.Web.Server
		if st.Web.Port > 0 {
			server = fmt.Sprintf("%s:%d", st.Web.Server, st.Web.Port)
		}
		_ = key.SetStringValue("ProxyServer", server)
	}
	if st.Web.Enabled {
		_ = key.SetDWordValue("ProxyEnable", 1)
	} else {
		_ = key.SetDWordValue("ProxyEnable", 0)
	}
	if len(st.Bypass) > 0 {
		_ = key.SetStringValue("ProxyOverride", strings.Join(st.Bypass, ";"))
	} else {
		_ = key.DeleteValue("ProxyOverride")
	}
	if st.AutoPAC != "" {
		_ = key.SetStringValue("AutoConfigURL", st.AutoPAC)
	}
	notifyWinINet()
	return nil
}

func splitOverride(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ";") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// notifyWinINet asks running WinINet applications to re-read the settings.
func notifyWinINet() {
	dll := syscall.NewLazyDLL("wininet.dll")
	if dll.Load() != nil {
		return
	}
	proc := dll.NewProc("InternetSetOptionW")
	const (
		internetOptionRefresh         = 37
		internetOptionSettingsChanged = 39
	)
	_, _, _ = proc.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = proc.Call(0, internetOptionRefresh, 0, 0)
}

