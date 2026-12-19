package sysproxy

import (
	"fmt"
	"path/filepath"
	"testing"
)

type fakePlatform struct {
	services []string
	state    map[string]ServiceState
	applied  []string
}

func (f *fakePlatform) listServices() ([]string, error) { return f.services, nil }

func (f *fakePlatform) snapshotService(name string) (ServiceState, error) {
	if st, ok := f.state[name]; ok {
		return st, nil
	}
	return ServiceState{}, nil
}

func (f *fakePlatform) apply(_ []string, host string, port int) error {
	f.applied = append(f.applied, fmt.Sprintf("%s:%d", host, port))
	return nil
}

func (f *fakePlatform) restore(services map[string]ServiceState) error {
	f.applied = append(f.applied, "restore")
	return nil
}

func newTestManager(t *testing.T) (*Manager, *fakePlatform) {
	t.Helper()
	fp := &fakePlatform{
		services: []string{"Wi-Fi"},
		state: map[string]ServiceState{
			"Wi-Fi": {
				Web:    Endpoint{Enabled: true, Server: "127.0.0.1", Port: 17891},
				Secure: Endpoint{Enabled: true, Server: "127.0.0.1", Port: 17891},
			},
		},
	}
	m := New(filepath.Join(t.TempDir(), "system-proxy.json"))
	m.plat = fp
	return m, fp
}

func TestEnableSnapshotsAndDisableRestores(t *testing.T) {
	m, fp := newTestManager(t)

	if m.Enabled() {
		t.Fatal("should start disabled")
	}
	if err := m.Enable("127.0.0.1", 8899); err != nil {
		t.Fatal(err)
	}
	if !m.Enabled() {
		t.Fatal("should be enabled")
	}
	if len(fp.applied) != 1 {
		t.Errorf("apply calls = %v", fp.applied)
	}

	// 用相同目标再次启用不会再次弹窗。
	if err := m.Enable("127.0.0.1", 8899); err != nil {
		t.Fatal(err)
	}
	if len(fp.applied) != 1 {
		t.Errorf("redundant apply: %v", fp.applied)
	}

	if err := m.Disable(); err != nil {
		t.Fatal(err)
	}
	if m.Enabled() {
		t.Fatal("should be disabled")
	}
	if len(fp.applied) != 2 || fp.applied[1] != "restore" {
		t.Errorf("applied = %v", fp.applied)
	}
}

func TestCrashRecovery(t *testing.T) {
	m, fp := newTestManager(t)
	if err := m.Enable("127.0.0.1", 8899); err != nil {
		t.Fatal(err)
	}

	// 模拟崩溃后的新进程：标记已经在磁盘上。
	m2 := New(m.path)
	m2.plat = fp
	if !m2.Enabled() {
		t.Fatal("marker should report enabled")
	}
	if err := m2.RestoreIfNeeded(); err != nil {
		t.Fatal(err)
	}
	if m2.Enabled() {
		t.Fatal("restore should clear the marker")
	}

	// 第二次还原是空操作。
	if err := m2.RestoreIfNeeded(); err != nil {
		t.Fatal(err)
	}
}

func TestRestoreRebuildsPreviousProxy(t *testing.T) {
	m, _ := newTestManager(t)
	if err := m.Enable("127.0.0.1", 8899); err != nil {
		t.Fatal(err)
	}
	if got := m.state.Services["Wi-Fi"]; !got.Web.Enabled || got.Web.Port != 17891 {
		t.Errorf("snapshot lost: %+v", got)
	}
}
