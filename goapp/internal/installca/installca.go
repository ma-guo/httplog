package installca

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// Result reports what happened.
type Result struct {
	OK      bool
	Message string
}

// Install trusts caPath as a root certificate for the current user (and, where
// needed, for the machine).
func Install(caPath string) Result {
	if caPath == "" {
		return Result{OK: false, Message: "CA 证书尚未生成，请先启动代理。"}
	}
	switch {
	case isDarwin():
		return installDarwin(caPath)
	case isWindows():
		return installWindows(caPath)
	default:
		return installLinux(caPath)
	}
}

func installDarwin(caPath string) Result {
	out, _ := run("security", "default-keychain", "-d", "user")
	keychain := strings.TrimSpace(strings.Trim(strings.TrimSpace(out), `"`))
	if keychain == "" {
		if home, e := os.UserHomeDir(); e == nil {
			keychain = home + "/Library/Keychains/login.keychain-db"
		}
	}
	if _, err := run("security", "add-trusted-cert", "-r", "trustRoot", "-k", keychain, caPath); err == nil {
		return Result{OK: true, Message: "CA 已加入登录钥匙串（受信任根证书）。重启目标应用后生效。"}
	}

	apple := fmt.Sprintf(`do shell script "/usr/bin/security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain " & quoted form of %s with administrator privileges`, appleQuote(caPath))
	cmd := exec.Command("/usr/bin/osascript", "-")
	cmd.Stdin = strings.NewReader(apple)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return Result{OK: false, Message: "CA 安装失败：" + msg}
	}
	return Result{OK: true, Message: "CA 已加入系统钥匙串。重启目标应用后生效。"}
}

func installWindows(caPath string) Result {
	if _, err := run("certutil", "-addstore", "-f", "-user", "Root", caPath); err == nil {
		return Result{OK: true, Message: "CA 已加入当前用户的受信任根证书库。重启目标应用后生效。"}
	}
	ps := fmt.Sprintf(`Start-Process -FilePath 'certutil.exe' -ArgumentList @('-addstore','-f','Root','%s') -Verb RunAs -Wait`, strings.ReplaceAll(caPath, "'", "''"))
	if _, err := run("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps); err != nil {
		return Result{OK: false, Message: "CA 安装失败：" + err.Error()}
	}
	return Result{OK: true, Message: "CA 已加入本机受信任根证书库。重启目标应用后生效。"}
}

func installLinux(caPath string) Result {
	const dst = "/usr/local/share/ca-certificates/ec-recorder.crt"
	var err error
	if _, e := exec.LookPath("pkexec"); e == nil {
		_, err = run("pkexec", "sh", "-c", fmt.Sprintf("cp %q %s && update-ca-certificates", caPath, dst))
	} else {
		_, err = run("sudo", "-n", "sh", "-c", fmt.Sprintf("cp %q %s && update-ca-certificates", caPath, dst))
	}
	if err != nil {
		return Result{OK: false, Message: "CA 安装失败：" + err.Error() + "\n可手动执行： sudo cp " + caPath + " " + dst + " && sudo update-ca-certificates"}
	}
	return Result{OK: true, Message: "CA 已加入系统信任库。重启目标应用后生效。"}
}

func isDarwin() bool  { return runtime.GOOS == "darwin" }
func isWindows() bool { return runtime.GOOS == "windows" }

func run(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	var out, errb bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if msg == "" {
			msg = err.Error()
		}
		return out.String(), fmt.Errorf("%s", msg)
	}
	return out.String(), nil
}

func appleQuote(s string) string {
	return `"` + strings.ReplaceAll(s, `\`, `\\`) + `"`
}
