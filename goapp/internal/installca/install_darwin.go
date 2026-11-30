package installca

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

func platformInstall(caPath string) Result {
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

// trustStatus asks the Security framework, which is what Safari/Chrome/CEF use
// on macOS, whether the certificate is trusted as a root.
func trustStatus(caPath string) (bool, bool) {
	if _, err := run("security", "verify-cert", "-c", caPath, "-p", "ssl"); err != nil {
		return false, true
	}
	return true, true
}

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
