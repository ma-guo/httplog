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

// Rules 决定哪些流量会被记录，从不拦截流量。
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

// Upload 把归档日志上报到远程收集端。token 以
// "Authorization: Bearer <token>" 发送，便于收集端认证代理。
type Upload struct {
	Enabled         bool   `json:"enabled"`
	URL             string `json:"url"`
	Token           string `json:"token"`
	IntervalMinutes int    `json:"intervalMinutes"`
	SizeMB          int    `json:"sizeMB"`
	// Methods 只上报这些请求方法对应的日志；空列表表示
	// 不上报任何日志。nil（旧配置未包含该字段）视为全部方法。
	Methods []string `json:"methods"`
	// IncludePaths 只上报路径包含其中任一子串的日志，一行一个。
	// 留空表示不限制路径；包含匹配，例如配置 "/api" 时，
	// "/api/foo" 或 "/v2/api/bar" 都会匹配。
	IncludePaths []string `json:"includePaths"`
	// TimeoutSeconds 限制单次上报往返的总时长，包括上传
	// 响应体和等待收集端响应。0 表示使用默认值。
	TimeoutSeconds int `json:"timeoutSeconds"`
}

// DefaultUploadMethods 是日志上报默认选中的方法列表，涵盖
// 代理会记录的普通 HTTP 方法与 WebSocket 记录（WS）。
func DefaultUploadMethods() []string {
	return []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "WS"}
}

// Webhook 把每条记录以
// {"curl","data","header"} 推送到固定端点。
type Webhook struct {
	Enabled bool   `json:"enabled"`
	URL     string `json:"url"`
	Token   string `json:"token"`
}

// Config 是持久化的应用配置。它有意保留
// 上一版 Electron 构建的字段名，让已有的 config.json
// 继续可用。
type Config struct {
	Port               int      `json:"port"`
	ListenHost         string   `json:"listenHost"`
	AutoStart          bool     `json:"autoStart"`
	SslCaDir           string   `json:"sslCaDir"`
	OutputDir          string   `json:"outputDir"`
	Rules              Rules    `json:"rules"`
	RedactKeys         []string `json:"redactKeys"`
	MaxRecordsInMemory int      `json:"maxRecordsInMemory"`

	// Upload 上报 JSONL 归档，成功后再删除。
	Upload Upload `json:"upload"`
	// Webhook 把每条捕获的流量推送到外部端点。
	Webhook Webhook `json:"webhook"`

	// 全局代理（P2）。
	SystemProxyOnStart bool `json:"systemProxyOnStart"`
	// VerifyUpstream 校验源站 TLS 证书。默认关闭，
	// 自签名证书的主机仍会被记录并转发。
	VerifyUpstream bool `json:"verifyUpstream"`

	// MitmPorts 列出需要解密并记录的 CONNECT 端口。
	// CONNECT 到其他端口时按原始 TCP 直通，只在
	// 运行日志里留痕，因为这些端口通常承载私有协议（IM、
	// 数据库、文件传输），无法按 HTTP 解析；拦截它们
	// 会破坏连接。留空表示“解密所有端口”。
	MitmPorts []int `json:"mitmPorts"`

	// MitmBypassHosts 列出始终按原始 TCP 直通的主机，即使
	// 端口在 MitmPorts 内或 MitmPorts 为空也一样。它们的 TLS 永远
	// 不解密，这样使用自带根证书库校验的客户端
	// （EC 的 IM 通道 im1.ecqun.com）才能正常工作；代价是
	// 这些主机不会出现在记录列表里。支持精确主机名和
	// "*.ecqun.com" 这类通配符。
	MitmBypassHosts []string `json:"mitmBypassHosts"`

	// CA 下载页（P3）。
	CaServerEnabled bool `json:"caServerEnabled"`
	CaServerPort    int  `json:"caServerPort"`

	// SOCKS5 入口（P4）。HTTPS 经本地 HTTP 代理转发，
	// 因此 CONNECT 流量仍会解密并记录。
	SocksEnabled bool `json:"socksEnabled"`
	SocksPort    int  `json:"socksPort"`

	// 透明代理模式为预留项：需要特权辅助进程，
	// 当前构建不会启动。
	TransparentEnabled bool `json:"transparentEnabled"`
	TransparentPort    int  `json:"transparentPort"`

	// QuitKeepsRunning 在窗口关闭或应用菜单请求退出时
	// 保持进程和代理存活。托盘菜单的“退出程序”仍会
	// 终止应用。
	QuitKeepsRunning bool `json:"quitKeepsRunning"`
}

var defaultRedactKeys = []string{
	"token", "authorization", "password", "passwd", "pwd", "secret", "cookie",
	"sessionid", "session_id", "access_token", "refresh_token", "accessToken",
	"refreshToken", "sign", "signature", "secretkey", "appsecret", "idcard",
	"idno", "bankcard", "mobile", "phone", "mobilephone", "tel",
}

// appDirName 是每个用户存放配置、CA 和日志的目录名。
const appDirName = "httplog"

// legacyAppDirName 是旧版本使用的目录名；MigrateLegacyDir 会迁移一次。
const legacyAppDirName = "ec-recorder"

// DefaultCADir 返回当前平台初始的 CA 目录，放在
// 配置文件旁边：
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

// MigrateLegacyDir 首次启动时把旧的 "ec-recorder" 用户目录
// 重命名为 "httplog"，让已有设置继续生效。
// 新目录已存在时不做任何事。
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
		// Windows 会占用正在运行的实例的文件句柄，
		// 导致重命名失败。改为复制，避免设置丢失。
		if copyErr := copyDir(legacy, current); copyErr != nil {
			return fmt.Errorf("迁移旧配置目录 %s 失败: %w", legacy, copyErr)
		}
	}
	return nil
}

// copyDir 把 src 复制到 dst，跳过已存在的文件。
// 目录和普通文件就足够；配置目录里没有链接。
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

// migrateLegacyCADir 改写仍指向旧用户目录的
// CA 路径（在 MigrateLegacyDir 之后）。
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

// Default 返回当前用户的默认配置。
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
		MitmBypassHosts:    []string{"im1.ecqun.com", "*.ecqun.com"},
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
			Methods:         DefaultUploadMethods(),
			TimeoutSeconds:  300,
		},
	}
}

// DefaultPath 返回每个用户的配置路径，位于 CA 目录旁边。
// 如果旧目录里仍有设置（迁移未完成），
// 会继续使用它而不是从默认值开始。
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

// LogDir 返回运行日志目录，放在配置文件旁边，
// 方便用户在一个地方找到两者。
func LogDir() string {
	return filepath.Join(filepath.Dir(DefaultPath()), "logs")
}

// Load 读取 path 并合并到 Default 上，缺失字段保留默认值。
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

// Save 原子地写入 cfg。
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

// Merge 把 JSON 对象补丁应用到 base 并返回合并后的配置。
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
		// 保留显式指定的网卡地址。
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
	// 只保留有效端口；nil 列表保持“解密所有端口”的含义。
	if c.MitmPorts != nil {
		ports := c.MitmPorts[:0]
		for _, p := range c.MitmPorts {
			if p > 0 && p <= 65535 {
				ports = append(ports, p)
			}
		}
		c.MitmPorts = ports
	}
	if c.MitmBypassHosts == nil {
		c.MitmBypassHosts = []string{"im1.ecqun.com", "*.ecqun.com"}
	} else {
		hosts := make([]string, 0, len(c.MitmBypassHosts))
		seen := make(map[string]bool, len(c.MitmBypassHosts))
		for _, h := range c.MitmBypassHosts {
			h = strings.ToLower(strings.TrimSpace(h))
			if h == "" || seen[h] {
				continue
			}
			seen[h] = true
			hosts = append(hosts, h)
		}
		c.MitmBypassHosts = hosts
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
	if c.Upload.Methods == nil {
		c.Upload.Methods = DefaultUploadMethods()
	} else {
		// 保留显式空列表（表示不上报任何方法），只做
		// 去空白、大写与去重。
		methods := make([]string, 0, len(c.Upload.Methods))
		seen := make(map[string]bool, len(c.Upload.Methods))
		for _, m := range c.Upload.Methods {
			m = strings.ToUpper(strings.TrimSpace(m))
			if m == "" || seen[m] {
				continue
			}
			seen[m] = true
			methods = append(methods, m)
		}
		c.Upload.Methods = methods
	}
	paths := make([]string, 0, len(c.Upload.IncludePaths))
	seenPaths := make(map[string]bool, len(c.Upload.IncludePaths))
	for _, p := range c.Upload.IncludePaths {
		p = strings.TrimSpace(p)
		if p == "" || seenPaths[p] {
			continue
		}
		seenPaths[p] = true
		paths = append(paths, p)
	}
	c.Upload.IncludePaths = paths
	c.Upload.URL = strings.TrimSpace(c.Upload.URL)
	c.Upload.Token = strings.TrimSpace(c.Upload.Token)
	c.Webhook.URL = strings.TrimSpace(c.Webhook.URL)
	c.Webhook.Token = strings.TrimSpace(c.Webhook.Token)
}

// IsLoopback 报告代理是否只绑定在本机。
func (c Config) IsLoopback() bool {
	h := strings.TrimSpace(c.ListenHost)
	return h == "" || h == "127.0.0.1" || h == "localhost" || h == "::1"
}

// PlatformName 用于提示信息。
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
