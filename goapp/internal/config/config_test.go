package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDefaults(t *testing.T) {
	cfg := Default()
	if cfg.Port != 8899 || cfg.ListenHost != "127.0.0.1" {
		t.Errorf("defaults = %+v", cfg)
	}
	if !cfg.CaServerEnabled || cfg.CaServerPort != 8898 {
		t.Errorf("CA server defaults = %+v", cfg)
	}
	if !cfg.Rules.Enabled || !cfg.Rules.SaveBody || !cfg.Rules.Redact {
		t.Errorf("rule defaults = %+v", cfg.Rules)
	}
	if len(cfg.RedactKeys) == 0 {
		t.Error("redact keys missing")
	}
}

func TestDefaultCADir(t *testing.T) {
	dir := DefaultCADir()
	if dir == "" || !filepath.IsAbs(dir) {
		t.Fatalf("DefaultCADir = %q，应为绝对路径", dir)
	}
	if !strings.Contains(dir, "ec-recorder") || filepath.Base(dir) != "ca" {
		t.Fatalf("DefaultCADir = %q，应位于 ec-recorder 下的 ca 目录", dir)
	}
}

func TestUploadTimeoutDefault(t *testing.T) {
	if got := Default().Upload.TimeoutSeconds; got != 300 {
		t.Errorf("默认上报超时 = %d，期望 300", got)
	}

	cfg := Default()
	cfg.Upload.TimeoutSeconds = 0
	merged, err := Merge(cfg, map[string]any{"upload": map[string]any{"enabled": true}})
	if err != nil {
		t.Fatal(err)
	}
	if merged.Upload.TimeoutSeconds != 300 {
		t.Errorf("未配置时应回落到 300，实际 %d", merged.Upload.TimeoutSeconds)
	}

	custom, err := Merge(Default(), map[string]any{"upload": map[string]any{"timeoutSeconds": 45}})
	if err != nil {
		t.Fatal(err)
	}
	if custom.Upload.TimeoutSeconds != 45 {
		t.Errorf("自定义超时 = %d，期望 45", custom.Upload.TimeoutSeconds)
	}
}

func TestSaveLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	cfg := Default()
	cfg.Port = 9999
	cfg.ListenHost = "0.0.0.0"
	cfg.Rules.Hosts = []string{"*.example.com"}
	if err := Save(path, cfg); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Port != 9999 || loaded.ListenHost != "0.0.0.0" {
		t.Errorf("loaded = %+v", loaded)
	}
	if len(loaded.Rules.Hosts) != 1 || loaded.Rules.Hosts[0] != "*.example.com" {
		t.Errorf("hosts = %v", loaded.Rules.Hosts)
	}
}

func TestMergePartialPatch(t *testing.T) {
	base := Default()
	merged, err := Merge(base, map[string]any{
		"port":       9001,
		"listenHost": "0.0.0.0",
		"rules": map[string]any{
			"hosts": []any{"api.example.com"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if merged.Port != 9001 || merged.ListenHost != "0.0.0.0" {
		t.Errorf("merge = %+v", merged)
	}
	if len(merged.Rules.Hosts) != 1 {
		t.Errorf("hosts = %v", merged.Rules.Hosts)
	}
	// Unpatched nested fields keep their defaults.
	if merged.Rules.MaxBodyBytes != base.Rules.MaxBodyBytes {
		t.Errorf("maxBodyBytes = %d", merged.Rules.MaxBodyBytes)
	}
	// Values below 1024 are clamped back to the default.
	clamped, _ := Merge(base, map[string]any{"port": 12})
	if clamped.Port != 8899 {
		t.Errorf("port clamp = %d", clamped.Port)
	}
}

func TestLoadMissingFile(t *testing.T) {
	cfg, err := Load(filepath.Join(t.TempDir(), "nope.json"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Port != 8899 {
		t.Errorf("port = %d", cfg.Port)
	}
}

func TestLoadInvalidFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("expected an error")
	}
}

func TestNormalizeListenHost(t *testing.T) {
	cases := map[string]string{
		"localhost":   "127.0.0.1",
		"":            "127.0.0.1",
		"any":         "0.0.0.0",
		"::":          "0.0.0.0",
		"192.168.1.5": "192.168.1.5",
	}
	for in, want := range cases {
		cfg, _ := Merge(Default(), map[string]any{"listenHost": in})
		if cfg.ListenHost != want {
			t.Errorf("listenHost %q -> %q, want %q", in, cfg.ListenHost, want)
		}
	}
}
