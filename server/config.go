package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

const defaultPort = 9000

// defaultTrustedProxies trusts a reverse proxy on the same machine, which is
// where nginx and Caddy usually sit. Only requests from these addresses may
// supply X-Forwarded-For / X-Real-IP.
var defaultTrustedProxies = []string{"127.0.0.1/32", "::1/128"}

// config is the YAML configuration of the upload receiver.
type config struct {
	Port           int      `yaml:"port"`
	BearerToken    string   `yaml:"bearerToken"`
	SaveDir        string   `yaml:"saveDir"`
	TrustedProxies []string `yaml:"trustedProxies"`

	// trustedNets is the parsed form of TrustedProxies, built by loadConfig.
	trustedNets []*net.IPNet
}

// loadConfig reads and validates the YAML config. A relative saveDir is
// resolved against the config file's directory, so the server behaves the same
// no matter which directory it is started from.
func loadConfig(path string) (config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return config{}, fmt.Errorf("读取配置文件 %s 失败: %w", path, err)
	}

	var cfg config
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return config{}, fmt.Errorf("解析配置文件 %s 失败: %w", path, err)
	}

	if cfg.Port == 0 {
		cfg.Port = defaultPort
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return config{}, fmt.Errorf("port 必须在 1-65535 之间，当前为 %d", cfg.Port)
	}

	cfg.BearerToken = strings.TrimSpace(cfg.BearerToken)
	if cfg.BearerToken == "" {
		return config{}, errors.New("bearerToken 不能为空：请生成随机 token，并在 Httplog 的「认证信息」里填同一个值")
	}
	if strings.ContainsAny(cfg.BearerToken, " \t\r\n") {
		return config{}, errors.New("bearerToken 不能包含空白字符")
	}

	dir := strings.TrimSpace(cfg.SaveDir)
	if dir == "" {
		dir = "uploads"
	}
	absConfig, err := filepath.Abs(path)
	if err != nil {
		return config{}, fmt.Errorf("解析配置文件路径失败: %w", err)
	}
	dir = expandHome(dir)
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(filepath.Dir(absConfig), dir)
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return config{}, fmt.Errorf("解析保存目录失败: %w", err)
	}
	cfg.SaveDir = absDir

	trusted := cfg.TrustedProxies
	if len(trusted) == 0 {
		trusted = defaultTrustedProxies
	}
	cfg.trustedNets, err = parseTrustedProxies(trusted)
	if err != nil {
		return config{}, err
	}

	return cfg, nil
}

// parseTrustedProxies accepts CIDRs and bare IP addresses. A bare address is
// treated as a single-host network.
func parseTrustedProxies(values []string) ([]*net.IPNet, error) {
	nets := make([]*net.IPNet, 0, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		if !strings.Contains(value, "/") {
			ip := net.ParseIP(value)
			if ip == nil {
				return nil, fmt.Errorf("trustedProxies 中的 %q 不是有效的 IP 或 CIDR", raw)
			}
			if ip.To4() != nil {
				value += "/32"
			} else {
				value += "/128"
			}
		}
		_, ipNet, err := net.ParseCIDR(value)
		if err != nil {
			return nil, fmt.Errorf("trustedProxies 中的 %q 不是有效的 CIDR: %w", raw, err)
		}
		nets = append(nets, ipNet)
	}
	if len(nets) == 0 {
		return nil, errors.New("trustedProxies 不能为空：留空表示信任本机回环代理")
	}
	return nets, nil
}

func expandHome(p string) string {
	if p == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			return home
		}
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}
