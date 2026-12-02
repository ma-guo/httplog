package rules

import (
	"net"
	"net/url"
	"strings"

	"github.com/ma-guo/ec-recorder/internal/config"
)

// HostMatches reports whether host matches pattern. Patterns are exact
// hostnames or wildcards such as "*.example.com".
func HostMatches(host, pattern string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" {
		return false
	}
	// Compare against the hostname without a port as well.
	if hp := stripPort(h); hp != h {
		if hostMatchesName(hp, p) {
			return true
		}
	}
	return hostMatchesName(h, p)
}

func hostMatchesName(h, p string) bool {
	// A single "*" matches every host.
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

// HostsMatch reports whether a host passes the host part of the rules. It is
// used for diagnostics on a CONNECT, before the request method and path are
// known, to explain why a decrypted host may not show up in the record list.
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

// Match decides whether a flow is recorded. It never affects forwarding.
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

// SplitURL derives host (with port) and path from a URL, tolerating bad input.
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
