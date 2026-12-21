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
	if !strings.Contains(dir, "httplog") || filepath.Base(dir) != "ca" {
		t.Fatalf("DefaultCADir = %q，应位于 httplog 下的 ca 目录", dir)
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

func TestUploadMethodsDefaultsAndNormalization(t *testing.T) {
	def := Default().Upload.Methods
	for _, want := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "WS"} {
		found := false
		for _, m := range def {
			if m == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("默认上报方法缺少 %s: %v", want, def)
		}
	}

	// 明确保存空列表表示不上报任何方法，归一化不能把它改回默认。
	empty, err := Merge(Default(), map[string]any{"upload": map[string]any{"methods": []any{}}})
	if err != nil {
		t.Fatal(err)
	}
	if empty.Upload.Methods == nil || len(empty.Upload.Methods) != 0 {
		t.Fatalf("显式空方法列表应保留为空，实际 %#v", empty.Upload.Methods)
	}

	// 去空白、转大写、去重。
	normalized, err := Merge(Default(), map[string]any{"upload": map[string]any{
		"methods": []any{" get ", "POST", "get", "", "WS"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(normalized.Upload.Methods, ",")
	if got != "GET,POST,WS" {
		t.Fatalf("归一化后的方法 = %q，期望 GET,POST,WS", got)
	}

	pathsCfg, err := Merge(Default(), map[string]any{"upload": map[string]any{
		"includePaths": []any{" /api/foo ", "/visit", "", "/api/foo"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(pathsCfg.Upload.IncludePaths, ","); got != "/api/foo,/visit" {
		t.Fatalf("归一化后的包含路径 = %q，期望 /api/foo,/visit", got)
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
	// 未覆盖的嵌套字段保留默认值。
	if merged.Rules.MaxBodyBytes != base.Rules.MaxBodyBytes {
		t.Errorf("maxBodyBytes = %d", merged.Rules.MaxBodyBytes)
	}
	// 小于 1024 的值会回落到默认值。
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
