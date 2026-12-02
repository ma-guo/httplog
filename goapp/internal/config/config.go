package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Rules decides which flows are recorded. It never blocks traffic.
type Rules struct {
	Enabled      bool     `json:"enabled"`
	URLInclude   []string `json:"urlInclude"`
	URLExclude   []string `json:"urlExclude"`
	Hosts        []string `json:"hosts"`
	Methods      []string `json:"methods"`
	SaveBody     bool     `json:"saveBody"`
	MaxBodyBytes int64    `json:"maxBodyBytes"`
	Redact       bool     `json:"redact"`
}

// Upload reports archived logs to a remote collector. The token is sent as
// "Authorization: Bearer <token>" so the endpoint can authenticate the agent.
type Upload struct {
	Enabled         bool   `json:"enabled"`
	URL             string `json:"url"`
	Token           string `json:"token"`
	IntervalMinutes int    `json:"intervalMinutes"`
	SizeMB          int    `json:"sizeMB"`
	// TimeoutSeconds bounds one report round trip, including the body upload
	// and the wait for the collector's response. Zero means the default.
	TimeoutSeconds int `json:"timeoutSeconds"`
}

// Webhook pushes every recorded flow to a fixed endpoint as
// {"curl","data","header"}.
type Webhook struct {
	Enabled bool   `json:"enabled"`
	URL     string `json:"url"`
	Token   string `json:"token"`
}

// Config is the persisted application configuration. It intentionally keeps
// the field names of the previous Electron build so existing config.json files
// keep working.
type Config struct {
	Port               int      `json:"port"`
	ListenHost         string   `json:"listenHost"`
	AutoStart          bool     `json:"autoStart"`
	SslCaDir           string   `json:"sslCaDir"`
	OutputDir          string   `json:"outputDir"`
	Rules              Rules    `json:"rules"`
	RedactKeys         []string `json:"redactKeys"`
	MaxRecordsInMemory int      `json:"maxRecordsInMemory"`

	// Upload reports the JSONL archives and deletes them after success.
	Upload Upload `json:"upload"`
	// Webhook pushes each captured flow to an external endpoint.
	Webhook Webhook `json:"webhook"`

	// Global proxy (P2).
	SystemProxyOnStart bool `json:"systemProxyOnStart"`
	// VerifyUpstream checks origin TLS certificates. Off by default so hosts
	// with self-signed certificates are still recorded and forwarded.
	VerifyUpstream bool `json:"verifyUpstream"`

	// MitmPorts lists the CONNECT ports whose TLS is decrypted and recorded.
	// CONNECT to any other port is tunnelled as raw TCP and only written to the
	// runtime log, because those ports usually carry private protocols (IM,
	// database, file transfer) that cannot be parsed as HTTP; intercepting them
	// breaks the connection. Empty means "decrypt every port".
	MitmPorts []int `json:"mitmPorts"`

	// CA download page (P3).
	CaServerEnabled bool `json:"caServerEnabled"`
	CaServerPort    int  `json:"caServerPort"`

	// SOCKS5 inbound (P4). It forwards HTTPS through the local HTTP proxy,
	// so CONNECT traffic is still decrypted and recorded.
	SocksEnabled bool `json:"socksEnabled"`
	SocksPort    int  `json:"socksPort"`

	// Transparent mode is reserved: it needs a privileged helper and is not
	// started by this build.
	TransparentEnabled bool `json:"transparentEnabled"`
	TransparentPort    int  `json:"transparentPort"`

	// QuitKeepsRunning keeps the process and proxy alive when the window is
	// closed or the app menu asks to quit. The tray menu's "退出程序" still
	// terminates the app.
	QuitKeepsRunning bool `json:"quitKeepsRunning"`
}

var defaultRedactKeys = []string{
	"token", "authorization", "password", "passwd", "pwd", "secret", "cookie",
	"sessionid", "session_id", "access_token", "refresh_token", "accessToken",
	"refreshToken", "sign", "signature", "secretkey", "appsecret", "idcard",
	"idno", "bankcard", "mobile", "phone", "mobilephone", "tel",
}

// appDirName is the per-user directory that holds the config, CA and logs.
const appDirName = "httplog"

// legacyAppDirName was used by older builds; MigrateLegacyDir moves it once.
const legacyAppDirName = "ec-recorder"

// DefaultCADir returns the initial CA directory for this platform, kept beside
// the configuration file:
//
//	macOS   ~/Library/Application Support/httplog/ca
//	Windows %AppData%\httplog\ca
//	Linux   ~/.config/httplog/ca
func DefaultCADir() string {
	if dir, err := os.UserConfigDir(); err == nil && dir != "" {
		return filepath.Join(dir, appDirName, "ca")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "."+appDirName, "ca")
}

// MigrateLegacyDir renames the old "ec-recorder" user directory to "httplog"
// on first start after the rename, so existing settings keep working. It does
// nothing when the new directory already exists.
func MigrateLegacyDir() error {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		return nil
	}
	current := filepath.Join(dir, appDirName)
	if _, err := os.Stat(current); err == nil {
		return nil
	}
	legacy := filepath.Join(dir, legacyAppDirName)
	if _, err := os.Stat(legacy); err != nil {
		return nil
	}
	if err := os.Rename(legacy, current); err != nil {
		// Windows keeps handles open for files of a running instance, which
		// makes the rename fail. Copy instead so settings are not lost.
		if copyErr := copyDir(legacy, current); copyErr != nil {
			return fmt.Errorf("迁移旧配置目录 %s 失败: %w", legacy, copyErr)
		}
	}
	return nil
}

// copyDir copies src into dst, skipping files that already exist. Directories
// and regular files are enough; the config directory holds no links.
func copyDir(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if _, err := os.Stat(target); err == nil {
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
}

// migrateLegacyCADir rewrites a CA path that still points into the old user
// directory after MigrateLegacyDir.
func migrateLegacyCADir(p string) string {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" || p == "" {
		return p
	}
	legacy := filepath.Join(dir, legacyAppDirName)
	rel, err := filepath.Rel(legacy, p)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return p
	}
	current := filepath.Join(dir, appDirName, rel)
	if _, err := os.Stat(current); err != nil {
		return p
	}
	return current
}

// Default returns the default configuration for the current user.
func Default() Config {
	home, _ := os.UserHomeDir()
	return Config{
		Port:               8899,
		ListenHost:         "127.0.0.1",
		AutoStart:          true,
		SslCaDir:           DefaultCADir(),
		OutputDir:          filepath.Join(home, "Httplog", "captures"),
		MaxRecordsInMemory: 2000,
		SystemProxyOnStart: false,
		MitmPorts:          []int{443, 8443},
		CaServerEnabled:    true,
		CaServerPort:       8898,
		SocksEnabled:       false,
		SocksPort:          1080,
		TransparentPort:    8897,
		QuitKeepsRunning:   true,
		Rules: Rules{
			Enabled: true,
			URLExclude: []string{
				".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg",
				".woff", ".woff2", ".ttf", ".mp4", ".ico",
			},
			Methods:      []string{"GET", "POST", "PUT", "PATCH", "DELETE"},
			SaveBody:     true,
			MaxBodyBytes: 262144,
			Redact:       true,
		},
		RedactKeys: append([]string(nil), defaultRedactKeys...),
		Upload: Upload{
			IntervalMinutes: 5,
			SizeMB:          10,
			TimeoutSeconds:  300,
		},
	}
}

// DefaultPath returns the per-user config path, beside the CA directory. When
// a legacy directory still holds the settings (an interrupted migration), it
// keeps using it instead of starting from defaults.
func DefaultPath() string {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		dir = "."
	}
	current := filepath.Join(dir, appDirName, "config.json")
	if _, err := os.Stat(current); err == nil {
		return current
	}
	legacy := filepath.Join(dir, legacyAppDirName, "config.json")
	if _, err := os.Stat(legacy); err == nil {
		return legacy
	}
	return current
}

// LogDir returns the directory for runtime logs, beside the config file so
// users can find both in one place.
func LogDir() string {
	return filepath.Join(filepath.Dir(DefaultPath()), "logs")
}

// Load reads path, merging it over Default so missing fields keep defaults.
func Load(path string) (Config, error) {
	cfg := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Default(), fmt.Errorf("读取配置 %s 失败: %w", path, err)
	}
	normalize(&cfg)
	cfg.SslCaDir = migrateLegacyCADir(cfg.SslCaDir)
	return cfg, nil
}

// Save writes cfg atomically.
func Save(path string, cfg Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Merge applies a JSON object patch to base and returns the merged config.
func Merge(base Config, patch map[string]any) (Config, error) {
	if patch == nil {
		return base, nil
	}
	raw, err := json.Marshal(base)
	if err != nil {
		return base, err
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return base, err
	}
	deepMerge(obj, patch)
	raw, err = json.Marshal(obj)
	if err != nil {
		return base, err
	}
	var out Config
	if err := json.Unmarshal(raw, &out); err != nil {
		return base, err
	}
	normalize(&out)
	return out, nil
}

func deepMerge(dst, patch map[string]any) {
	for k, v := range patch {
		if v == nil {
			dst[k] = nil
			continue
		}
		pv, ok := v.(map[string]any)
		if !ok {
			dst[k] = v
			continue
		}
		dv, ok := dst[k].(map[string]any)
		if !ok {
			dst[k] = pv
			continue
		}
		deepMerge(dv, pv)
	}
}

func normalize(c *Config) {
	if c.Port < 1024 || c.Port > 65535 {
		c.Port = 8899
	}
	switch c.ListenHost {
	case "", "localhost":
		c.ListenHost = "127.0.0.1"
	case "0.0.0.0", "::", "any":
		c.ListenHost = "0.0.0.0"
	default:
		// Keep an explicit interface address as given.
	}
	if c.CaServerPort <= 0 || c.CaServerPort > 65535 {
		c.CaServerPort = 8898
	}
	if c.SocksPort <= 0 || c.SocksPort > 65535 {
		c.SocksPort = 1080
	}
	if c.TransparentPort <= 0 || c.TransparentPort > 65535 {
		c.TransparentPort = 8897
	}
	if c.MaxRecordsInMemory <= 0 {
		c.MaxRecordsInMemory = 2000
	}
	// Keep only valid ports; a nil list keeps its "decrypt everything" meaning.
	if c.MitmPorts != nil {
		ports := c.MitmPorts[:0]
		for _, p := range c.MitmPorts {
			if p > 0 && p <= 65535 {
				ports = append(ports, p)
			}
		}
		c.MitmPorts = ports
	}
	if c.Rules.MaxBodyBytes <= 0 {
		c.Rules.MaxBodyBytes = 262144
	}
	if c.Rules.Methods == nil {
		c.Rules.Methods = []string{"GET", "POST", "PUT", "PATCH", "DELETE"}
	}
	if c.RedactKeys == nil {
		c.RedactKeys = append([]string(nil), defaultRedactKeys...)
	}
	if c.OutputDir == "" {
		home, _ := os.UserHomeDir()
		c.OutputDir = filepath.Join(home, "Httplog", "captures")
	}
	if c.SslCaDir == "" {
		c.SslCaDir = DefaultCADir()
	}
	if c.Upload.IntervalMinutes <= 0 {
		c.Upload.IntervalMinutes = 5
	}
	if c.Upload.SizeMB <= 0 {
		c.Upload.SizeMB = 10
	}
	if c.Upload.TimeoutSeconds <= 0 {
		c.Upload.TimeoutSeconds = 300
	}
	c.Upload.URL = strings.TrimSpace(c.Upload.URL)
	c.Upload.Token = strings.TrimSpace(c.Upload.Token)
	c.Webhook.URL = strings.TrimSpace(c.Webhook.URL)
	c.Webhook.Token = strings.TrimSpace(c.Webhook.Token)
}

// IsLoopback reports whether the proxy is bound to this machine only.
func (c Config) IsLoopback() bool {
	h := strings.TrimSpace(c.ListenHost)
	return h == "" || h == "127.0.0.1" || h == "localhost" || h == "::1"
}

// PlatformName is used in messages.
func PlatformName() string {
	switch runtime.GOOS {
	case "darwin":
		return "macOS"
	case "windows":
		return "Windows"
	default:
		return runtime.GOOS
	}
}
