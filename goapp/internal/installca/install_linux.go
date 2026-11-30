package installca

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
)

func platformInstall(caPath string) Result {
	const dst = "/usr/local/share/ca-certificates/httplog.crt"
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

// trustStatus is not implemented for Linux: the bundle layout differs between
// distributions, so the UI avoids claiming a definite state.
func trustStatus(caPath string) (bool, bool) { return false, false }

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
