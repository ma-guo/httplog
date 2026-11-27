//go:build linux

package sysproxy

import (
	"bytes"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

const platformName = "linux"

type linuxManager struct{}

func newPlatform() platformManager { return linuxManager{} }

const (
	proxySchema = "org.gnome.system.proxy"
	httpSchema  = "org.gnome.system.proxy.http"
	httpsSchema = "org.gnome.system.proxy.https"
)

func (linuxManager) listServices() ([]string, error) {
	if _, err := exec.LookPath("gsettings"); err != nil {
		return nil, fmt.Errorf("未找到 gsettings；Linux 目前只支持 GNOME 桌面")
	}
	if _, err := gsettings("get", proxySchema, "mode"); err != nil {
		return nil, fmt.Errorf("读取 GNOME 代理设置失败: %w", err)
	}
	return []string{"GNOME"}, nil
}

func (linuxManager) snapshotService(string) (ServiceState, error) {
	mode, _ := gsettings("get", proxySchema, "mode")
	web, _ := linuxEndpoint(httpSchema)
	secure, _ := linuxEndpoint(httpsSchema)
	clean := trimGVariantString(mode)
	enabled := clean == "manual"
	web.Enabled = enabled
	secure.Enabled = enabled
	return ServiceState{Web: web, Secure: secure, Mode: clean}, nil
}

func linuxEndpoint(schema string) (Endpoint, error) {
	host, _ := gsettings("get", schema, "host")
	port, _ := gsettings("get", schema, "port")
	ep := Endpoint{Server: trimGVariantString(host)}
	if n, err := strconv.Atoi(strings.TrimSpace(port)); err == nil {
		ep.Port = n
	}
	return ep, nil
}

func (linuxManager) apply(_ []string, host string, port int) error {
	if err := setManual(httpSchema, host, port); err != nil {
		return err
	}
	if err := setManual(httpsSchema, host, port); err != nil {
		return err
	}
	_, err := gsettings("set", proxySchema, "mode", "manual")
	return err
}

func setManual(schema, host string, port int) error {
	if _, err := gsettings("set", schema, "host", host); err != nil {
		return err
	}
	_, err := gsettings("set", schema, "port", strconv.Itoa(port))
	return err
}

func (linuxManager) restore(services map[string]ServiceState) error {
	st, ok := services["GNOME"]
	if !ok {
		return nil
	}
	if st.Web.Server != "" {
		_ = setManual(httpSchema, st.Web.Server, st.Web.Port)
	}
	if st.Secure.Server != "" {
		_ = setManual(httpsSchema, st.Secure.Server, st.Secure.Port)
	}
	mode := st.Mode
	if mode == "" {
		mode = "none"
		if st.Web.Enabled {
			mode = "manual"
		}
	}
	_, err := gsettings("set", proxySchema, "mode", mode)
	return err
}

func trimGVariantString(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '\'' || s[0] == '"') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

func gsettings(args ...string) (string, error) {
	cmd := exec.Command("gsettings", args...)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("%s", msg)
	}
	return strings.TrimSpace(out.String()), nil
}
