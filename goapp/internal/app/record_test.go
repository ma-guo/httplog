package app

import (
	"path/filepath"
	"testing"

	"github.com/ma-guo/ec-recorder/internal/config"
	"github.com/ma-guo/ec-recorder/internal/model"
)

func TestHandleRecordAppliesRules(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	cfg := config.Default()
	cfg.OutputDir = t.TempDir()
	cfg.Rules.Hosts = []string{"allowed.test"}
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	a, err := New(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	a.handleRecord(model.Record{Method: "GET", URL: "https://allowed.test/api", Host: "allowed.test"})
	if got := a.Store().Stats().Total; got != 1 {
		t.Fatalf("匹配规则的记录应保留，total = %d", got)
	}
	a.handleRecord(model.Record{Method: "GET", URL: "https://other.test/api", Host: "other.test"})
	if got := a.Store().Stats().Total; got != 1 {
		t.Fatalf("不匹配规则的记录不应入列表，total = %d", got)
	}
}
