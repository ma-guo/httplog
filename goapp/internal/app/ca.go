package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ma-guo/ec-recorder/internal/config"
)

// caFiles 是 go-mitmproxy 与本应用写入 CA 目录的文件。
// 目录变更时会复制它们，让已受信任的根证书继续有效。
var caFiles = []string{
	"mitmproxy-ca.pem",
	"mitmproxy-ca-cert.pem",
	"mitmproxy-ca-cert.cer",
	"mitmproxy-ca.p12",
	"mitmproxy-ca-cert.p12",
	"ca.pem",
	"ca.cer",
	filepath.Join("certs", "ca.pem"),
	filepath.Join("certs", "ca.cer"),
}

// SetCADir 切换 CA 目录。现有 CA 文件会先复制到新目录，
// 让客户端已信任的证书继续有效；
// 随后重启运行中的代理以使用新位置。
func (a *App) SetCADir(dir string) (config.Config, error) {
	cfg := a.Config()
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return cfg, errors.New("CA 目录不能为空")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return cfg, fmt.Errorf("解析 CA 目录失败: %w", err)
	}
	old := strings.TrimSpace(cfg.SslCaDir)
	if old != "" && filepath.Clean(old) == filepath.Clean(abs) {
		return cfg, nil
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return cfg, fmt.Errorf("创建 CA 目录失败: %w", err)
	}
	if old != "" {
		for _, name := range caFiles {
			if err := copyFileIfMissing(filepath.Join(old, name), filepath.Join(abs, name)); err != nil {
				return cfg, fmt.Errorf("迁移 CA 证书失败: %w", err)
			}
		}
	}
	cfg.SslCaDir = abs
	return a.applyConfig(cfg)
}

func copyFileIfMissing(src, dst string) error {
	if filepath.Clean(src) == filepath.Clean(dst) {
		return nil
	}
	data, err := os.ReadFile(src)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := os.Stat(dst); err == nil {
		return nil // 保留目标目录中已有的内容
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0o644)
}
