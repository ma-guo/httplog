//go:build darwin

package sysproxy

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const platformName = "darwin"

type darwinManager struct{}

func newPlatform() platformManager { return darwinManager{} }

func (darwinManager) listServices() ([]string, error) {
	out, err := run("/usr/sbin/networksetup", "-listallnetworkservices")
	if err != nil {
		return nil, err
	}
	var services []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "An asterisk") || strings.HasPrefix(line, "*") {
			continue
		}
		services = append(services, line)
	}
	return services, nil
}

func (darwinManager) snapshotService(name string) (ServiceState, error) {
	web, err := getEndpoint(name, false)
	if err != nil {
		return ServiceState{}, err
	}
	secure, err := getEndpoint(name, true)
	if err != nil {
		return ServiceState{}, err
	}
	bypass, _ := run("/usr/sbin/networksetup", "-getproxybypassdomains", name)
	var domains []string
	for _, line := range strings.Split(bypass, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.Contains(strings.ToLower(line), "aren't any") {
			continue
		}
		domains = append(domains, line)
	}
	return ServiceState{Web: web, Secure: secure, Bypass: domains}, nil
}

func getEndpoint(service string, secure bool) (Endpoint, error) {
	flag := "-getwebproxy"
	if secure {
		flag = "-getsecurewebproxy"
	}
	out, err := run("/usr/sbin/networksetup", flag, service)
	if err != nil {
		return Endpoint{}, err
	}
	ep := Endpoint{}
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "Enabled":
			ep.Enabled = strings.EqualFold(v, "yes")
		case "Server":
			ep.Server = v
		case "Port":
			ep.Port, _ = strconv.Atoi(v)
		}
	}
	return ep, nil
}

func (darwinManager) apply(services []string, host string, port int) error {
	var b strings.Builder
	b.WriteString("#!/bin/bash\nset -e\n")
	for _, svc := range services {
		q := shQuote(svc)
		fmt.Fprintf(&b, "/usr/sbin/networksetup -setwebproxy %s %s %d\n", q, shQuote(host), port)
		fmt.Fprintf(&b, "/usr/sbin/networksetup -setsecurewebproxy %s %s %d\n", q, shQuote(host), port)
	}
	return runAdminScript(b.String())
}

func (darwinManager) restore(services map[string]ServiceState) error {
	var b strings.Builder
	b.WriteString("#!/bin/bash\nset -e\n")
	for svc, st := range services {
		q := shQuote(svc)
		writeRestore(&b, q, false, st.Web)
		writeRestore(&b, q, true, st.Secure)
	}
	return runAdminScript(b.String())
}

func writeRestore(b *strings.Builder, svc string, secure bool, ep Endpoint) {
	stateFlag := "-setwebproxystate"
	setFlag := "-setwebproxy"
	if secure {
		stateFlag = "-setsecurewebproxystate"
		setFlag = "-setsecurewebproxy"
	}
	if ep.Enabled && ep.Server != "" && ep.Port > 0 {
		fmt.Fprintf(b, "/usr/sbin/networksetup %s %s %s %d\n", setFlag, svc, shQuote(ep.Server), ep.Port)
	} else {
		fmt.Fprintf(b, "/usr/sbin/networksetup %s %s off\n", stateFlag, svc)
	}
}

// runAdminScript writes script and runs it through one authorization prompt.
func runAdminScript(script string) error {
	f, err := os.CreateTemp("", "ec-recorder-proxy-*.sh")
	if err != nil {
		return err
	}
	path := f.Name()
	defer os.Remove(path)
	if _, err := f.WriteString(script); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(path, 0o700); err != nil {
		return err
	}

	if os.Geteuid() == 0 {
		_, err := run("/bin/bash", path)
		return err
	}

	apple := fmt.Sprintf("do shell script \"/bin/bash \" & quoted form of %s with administrator privileges", appleQuote(path))
	cmd := exec.Command("/usr/bin/osascript", "-")
	cmd.Stdin = strings.NewReader(apple)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg == "" {
			msg = err.Error()
		}
		if strings.Contains(strings.ToLower(msg), "user canceled") || strings.Contains(msg, "-128") {
			return fmt.Errorf("已取消管理员授权")
		}
		return fmt.Errorf("设置系统代理失败: %s", msg)
	}
	return nil
}

func shQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func appleQuote(s string) string {
	return `"` + strings.ReplaceAll(s, `\`, `\\`) + `"`
}

func run(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		return "", err
	}
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			msg := strings.TrimSpace(errb.String())
			if msg == "" {
				msg = err.Error()
			}
			return out.String(), fmt.Errorf("%s", msg)
		}
		return out.String(), nil
	case <-time.After(60 * time.Second):
		_ = cmd.Process.Kill()
		return out.String(), fmt.Errorf("%s 超时", name)
	}
}
