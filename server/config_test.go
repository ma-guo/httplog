package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeConfig(t *testing.T, dir, body string) string {
	t.Helper()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "port: 9101\nbearerToken: abc123\nsaveDir: ./data\n")

	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != 9101 {
		t.Errorf("port = %d，期望 9101", cfg.Port)
	}
	if cfg.BearerToken != "abc123" {
		t.Errorf("token = %q", cfg.BearerToken)
	}
	if want := filepath.Join(dir, "data"); cfg.SaveDir != want {
		t.Errorf("saveDir = %q，期望 %q", cfg.SaveDir, want)
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "bearerToken: abc123\n")

	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != defaultPort {
		t.Errorf("port = %d，期望默认 %d", cfg.Port, defaultPort)
	}
	if want := filepath.Join(dir, "uploads"); cfg.SaveDir != want {
		t.Errorf("saveDir = %q，期望 %q", cfg.SaveDir, want)
	}
}

func TestLoadConfigTrustedProxies(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "bearerToken: abc123\ntrustedProxies:\n  - 10.0.0.0/8\n  - 192.168.1.10\n")
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.trustedNets) != 2 {
		t.Fatalf("trustedNets = %d，期望 2", len(cfg.trustedNets))
	}
	if !cfg.trustedNets[0].Contains(net.ParseIP("10.1.2.3")) {
		t.Error("10.0.0.0/8 应包含 10.1.2.3")
	}
	if !cfg.trustedNets[1].Contains(net.ParseIP("192.168.1.10")) {
		t.Error("单个 IP 应作为 /32 处理")
	}
}

func TestLoadConfigDefaultsTrustedProxies(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "bearerToken: abc123\n")
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.trustedNets) != 2 {
		t.Fatalf("默认 trustedNets = %d，期望 2", len(cfg.trustedNets))
	}
	if !cfg.trustedNets[0].Contains(net.ParseIP("127.0.0.1")) {
		t.Error("默认应信任 127.0.0.1")
	}
}

func TestLoadConfigRejectsBadTrustedProxy(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "bearerToken: abc123\ntrustedProxies:\n  - not-an-ip\n")
	_, err := loadConfig(path)
	if err == nil || !strings.Contains(err.Error(), "trustedProxies") {
		t.Fatalf("错误 = %v，期望包含 trustedProxies", err)
	}
}

func TestLoadConfigAbsoluteSaveDir(t *testing.T) {
	dir := t.TempDir()
	abs := filepath.Join(dir, "logs")
	path := writeConfig(t, dir, "bearerToken: abc123\nsaveDir: "+abs+"\n")

	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SaveDir != abs {
		t.Errorf("saveDir = %q，期望 %q", cfg.SaveDir, abs)
	}
}

func TestLoadConfigRejectsInvalid(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"no token", "port: 9000\nsaveDir: ./uploads\n", "bearerToken 不能为空"},
		{"blank token", "bearerToken: \"   \"\n", "bearerToken 不能为空"},
		{"token spaces", "bearerToken: \"a b\"\n", "不能包含空白字符"},
		{"bad port", "port: 70000\nbearerToken: abc\n", "port 必须在"},
		{"unknown key", "bearerToken: abc\nport: 9000\nsaveDirr: ./x\n", "解析配置文件"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := writeConfig(t, t.TempDir(), tc.body)
			_, err := loadConfig(path)
			if err == nil {
				t.Fatal("应返回错误")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("错误 = %v，期望包含 %q", err, tc.want)
			}
		})
	}
}

func TestLoadConfigMissingFile(t *testing.T) {
	_, err := loadConfig(filepath.Join(t.TempDir(), "nope.yaml"))
	if err == nil || !strings.Contains(err.Error(), "读取配置文件") {
		t.Fatalf("错误 = %v", err)
	}
}
