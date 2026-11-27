package sysproxy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Endpoint is one proxy setting of a network service.
type Endpoint struct {
	Enabled bool   `json:"enabled"`
	Server  string `json:"server"`
	Port    int    `json:"port"`
}

// ServiceState is the snapshot of one network service.
type ServiceState struct {
	Web     Endpoint `json:"web"`
	Secure  Endpoint `json:"secure"`
	Bypass  []string `json:"bypass,omitempty"`
	AutoPAC string   `json:"autoPac,omitempty"`
	// Mode keeps the platform's proxy mode when it has more than on/off,
	// such as GNOME's "auto" or "manual".
	Mode string `json:"mode,omitempty"`
}

type snapshot struct {
	Version   int                     `json:"version"`
	Platform  string                  `json:"platform"`
	Applied   bool                    `json:"applied"`
	Host      string                  `json:"host,omitempty"`
	Port      int                     `json:"port,omitempty"`
	UpdatedAt int64                   `json:"updatedAt"`
	Services  map[string]ServiceState `json:"services"`
}

// Manager snapshots the system proxy, applies this app's proxy, and restores
// the snapshot on stop, quit or the next launch after a crash.
type Manager struct {
	mu     sync.Mutex
	path   string
	state  snapshot
	loaded bool
	plat   platformManager
}

type platformManager interface {
	listServices() ([]string, error)
	snapshotService(name string) (ServiceState, error)
	apply(services []string, host string, port int) error
	restore(services map[string]ServiceState) error
}

// New creates a manager whose crash-recovery marker lives at path.
func New(path string) *Manager {
	return &Manager{path: path, plat: newPlatform()}
}

// Enabled reports whether this app currently owns the system proxy.
func (m *Manager) Enabled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loadLocked()
	return m.state.Applied
}

// RestoreIfNeeded restores a snapshot left behind by an earlier crash.
func (m *Manager) RestoreIfNeeded() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loadLocked()
	if !m.state.Applied {
		return nil
	}
	return m.restoreLocked()
}

// Enable snapshots the current settings and points every network service at
// host:port. On macOS this asks for administrator rights once.
func (m *Manager) Enable(host string, port int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loadLocked()
	if m.state.Applied {
		if m.state.Host == host && m.state.Port == port {
			return nil
		}
		m.state.Host = host
		m.state.Port = port
		m.state.UpdatedAt = time.Now().UnixMilli()
		if err := m.saveLocked(); err != nil {
			return err
		}
		return m.plat.apply(m.serviceNames(), host, port)
	}

	services, err := m.plat.listServices()
	if err != nil {
		return err
	}
	if len(services) == 0 {
		return errors.New("没有找到可用的网络服务")
	}
	snap := make(map[string]ServiceState, len(services))
	for _, svc := range services {
		st, err := m.plat.snapshotService(svc)
		if err != nil {
			return fmt.Errorf("读取 %s 的代理设置失败: %w", svc, err)
		}
		snap[svc] = st
	}
	m.state = snapshot{
		Version: 1, Platform: platformName, Applied: true,
		Host: host, Port: port,
		UpdatedAt: time.Now().UnixMilli(), Services: snap,
	}
	// Persist before applying: a crash mid-apply still leaves a restorable
	// snapshot on disk.
	if err := m.saveLocked(); err != nil {
		return err
	}
	if err := m.plat.apply(services, host, port); err != nil {
		return err
	}
	return nil
}

// Disable restores the snapshot taken by Enable.
func (m *Manager) Disable() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loadLocked()
	if !m.state.Applied {
		return nil
	}
	return m.restoreLocked()
}

func (m *Manager) restoreLocked() error {
	services := make(map[string]ServiceState, len(m.state.Services))
	for k, v := range m.state.Services {
		services[k] = v
	}
	if err := m.plat.restore(services); err != nil {
		return err
	}
	m.state.Applied = false
	m.state.UpdatedAt = time.Now().UnixMilli()
	return m.saveLocked()
}

func (m *Manager) serviceNames() []string {
	out := make([]string, 0, len(m.state.Services))
	for k := range m.state.Services {
		out = append(out, k)
	}
	return out
}

func (m *Manager) loadLocked() {
	if m.loaded {
		return
	}
	m.loaded = true
	data, err := os.ReadFile(m.path)
	if err != nil {
		return
	}
	_ = json.Unmarshal(data, &m.state)
	if m.state.Services == nil {
		m.state.Services = map[string]ServiceState{}
	}
}

func (m *Manager) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(m.path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(m.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.path)
}
