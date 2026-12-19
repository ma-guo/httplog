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

// Endpoint 是某个网络服务的一项代理设置。
type Endpoint struct {
	Enabled bool   `json:"enabled"`
	Server  string `json:"server"`
	Port    int    `json:"port"`
}

// ServiceState 是单个网络服务的快照。
type ServiceState struct {
	Web     Endpoint `json:"web"`
	Secure  Endpoint `json:"secure"`
	Bypass  []string `json:"bypass,omitempty"`
	AutoPAC string   `json:"autoPac,omitempty"`
	// 当平台代理模式不止开/关两档时，Mode 保留原模式，
	// 例如 GNOME 的 "auto" 或 "manual"。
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

// Manager 快照系统代理，应用本应用的代理，并在停止、
// 退出或崩溃后下次启动时还原快照。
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

// New 创建管理器，崩溃恢复标记保存在 path。
func New(path string) *Manager {
	return &Manager{path: path, plat: newPlatform()}
}

// Enabled 报告本应用当前是否接管了系统代理。
func (m *Manager) Enabled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loadLocked()
	return m.state.Applied
}

// RestoreIfNeeded 还原上次崩溃遗留的快照。
func (m *Manager) RestoreIfNeeded() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loadLocked()
	if !m.state.Applied {
		return nil
	}
	return m.restoreLocked()
}

// Enable 快照当前设置，并把所有网络服务指向
// host:port。在 macOS 上只会请求一次管理员权限。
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
	// 先落盘再应用：应用过程中崩溃，磁盘上仍留有可还原的
	// 快照。
	if err := m.saveLocked(); err != nil {
		return err
	}
	if err := m.plat.apply(services, host, port); err != nil {
		return err
	}
	return nil
}

// Disable 还原 Enable 拍摄的快照。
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
