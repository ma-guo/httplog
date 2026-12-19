package rules

import (
	"net"
	"net/url"
	"strings"

	"github.com/ma-guo/ec-recorder/internal/config"
)

// HostMatches 报告 host 是否匹配 pattern。模式是精确
// 主机名，或 "*.example.com" 这样的通配符。
func HostMatches(host, pattern string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" {
		return false
	}
	// 同时与去掉端口后的主机名比较。
	if hp := stripPort(h); hp != h {
		if hostMatchesName(hp, p) {
			return true
		}
	}
	return hostMatchesName(h, p)
}

func hostMatchesName(h, p string) bool {
	// 单独的 "*" 匹配所有主机。
	if p == "*" {
		return true
	}
	if strings.HasPrefix(p, "*.") {
		suffix := p[1:] // ".example.com"
		return h == p[2:] || strings.HasSuffix(h, suffix)
	}
	return h == p
}

func stripPort(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

// HostsAny 报告 host 是否匹配 patterns 中任意一项。它用于
// “不解密这些主机”列表，该列表独立于捕获规则。
func HostsAny(host string, patterns []string) bool {
	for _, p := range patterns {
		if HostMatches(host, p) {
			return true
		}
	}
	return false
}

// HostsMatch 报告主机是否通过规则中的主机部分。它用于
// CONNECT 时的诊断：此时请求方法和路径尚不可知，
// 用它解释为什么已解密的主机可能不出现在记录列表里。
func HostsMatch(r config.Rules, host string) bool {
	if !r.Enabled {
		return false
	}
	if len(r.Hosts) == 0 {
		return true
	}
	for _, pattern := range r.Hosts {
		if HostMatches(host, pattern) {
			return true
		}
	}
	return false
}

// Match 决定一条流量是否被记录，从不影响转发。
func Match(r config.Rules, method, rawURL, host string) bool {
	if !r.Enabled {
		return false
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	if len(r.Methods) > 0 {
		found := false
		for _, allowed := range r.Methods {
			if strings.EqualFold(strings.TrimSpace(allowed), m) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	if len(r.Hosts) > 0 {
		found := false
		for _, pattern := range r.Hosts {
			if HostMatches(host, pattern) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	for _, key := range r.URLExclude {
		if key != "" && strings.Contains(rawURL, key) {
			return false
		}
	}
	if len(r.URLInclude) > 0 {
		found := false
		for _, key := range r.URLInclude {
			if key != "" && strings.Contains(rawURL, key) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// SplitURL 从 URL 中提取 host（含端口）和 path，并容忍畸形输入。
func SplitURL(raw string) (host, path string) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", raw
	}
	p := u.EscapedPath()
	if u.RawQuery != "" {
		p += "?" + u.RawQuery
	}
	return u.Host, p
}
