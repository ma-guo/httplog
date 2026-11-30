package app

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ma-guo/ec-recorder/internal/config"
)

func TestSetCADirCopiesCertificate(t *testing.T) {
	tmp := t.TempDir()
	oldDir := filepath.Join(tmp, "old-ca")
	newDir := filepath.Join(tmp, "new-ca")
	if err := os.MkdirAll(filepath.Join(oldDir, "certs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldDir, "mitmproxy-ca.pem"), []byte("PEM"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldDir, "certs", "ca.pem"), []byte("CERT"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(tmp, "config.json")
	cfg := config.Default()
	cfg.SslCaDir = oldDir
	cfg.OutputDir = filepath.Join(tmp, "out")
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	a, err := New(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	got, err := a.SetCADir(newDir)
	if err != nil {
		t.Fatalf("SetCADir: %v", err)
	}
	if got.SslCaDir != newDir {
		t.Fatalf("SslCaDir = %q，期望 %q", got.SslCaDir, newDir)
	}
	if data, err := os.ReadFile(filepath.Join(newDir, "mitmproxy-ca.pem")); err != nil || string(data) != "PEM" {
		t.Fatalf("CA 根证书未复制到新目录: %q, %v", data, err)
	}
	if data, err := os.ReadFile(filepath.Join(newDir, "certs", "ca.pem")); err != nil || string(data) != "CERT" {
		t.Fatalf("certs/ca.pem 未复制到新目录: %q, %v", data, err)
	}

	reloaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.SslCaDir != newDir {
		t.Fatalf("配置未持久化新目录: %q", reloaded.SslCaDir)
	}

	again, err := a.SetCADir(newDir)
	if err != nil {
		t.Fatalf("重复切换同一目录应成功: %v", err)
	}
	if again.SslCaDir != newDir {
		t.Fatalf("SslCaDir = %q", again.SslCaDir)
	}
}

func TestSetCADirRejectsEmpty(t *testing.T) {
	a, err := New(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.SetCADir("   "); err == nil {
		t.Fatal("空目录应返回错误")
	}
}
