package rules

import (
	"testing"

	"github.com/ma-guo/ec-recorder/internal/config"
)

func TestHostMatches(t *testing.T) {
	cases := []struct {
		host, pattern string
		want          bool
	}{
		{"api.example.com", "*.example.com", true},
		{"example.com", "*.example.com", true},
		{"a.b.example.com:443", "*.example.com", true},
		{"example.com.evil.test", "*.example.com", false},
		{"notexample.com", "*.example.com", false},
		{"API.EXAMPLE.COM", "api.example.com", true},
		{"api.example.com:8080", "api.example.com", true},
		{"", "*.example.com", false},
		{"api.example.com", "", false},
		// 单独的 "*" 匹配所有主机，包括深层子域名。
		{"api.qq.com", "*", true},
		{"a.b.c.qq.com:443", "*", true},
		{"qq.com", "*", true},
		{"", "*", true},
		// "*.qq.com" 匹配该域名及任意深度的子域名。
		{"api.qq.com", "*.qq.com", true},
		{"a.b.qq.com", "*.qq.com", true},
		{"qq.com", "*.qq.com", true},
		{"notqq.com", "*.qq.com", false},
		{"qq.com.evil.test", "*.qq.com", false},
	}
	for _, c := range cases {
		if got := HostMatches(c.host, c.pattern); got != c.want {
			t.Errorf("HostMatches(%q, %q) = %v, want %v", c.host, c.pattern, got, c.want)
		}
	}
}

func TestMatch(t *testing.T) {
	base := config.Rules{
		Enabled:    true,
		Methods:    []string{"GET", "POST"},
		Hosts:      []string{"*.example.com"},
		URLInclude: []string{"/api/"},
		URLExclude: []string{".png"},
	}
	if !Match(base, "get", "https://api.example.com/api/users", "api.example.com") {
		t.Fatal("expected match")
	}
	if Match(base, "DELETE", "https://api.example.com/api/users", "api.example.com") {
		t.Fatal("method filter should reject DELETE")
	}
	if Match(base, "GET", "https://api.example.com/logo.png", "api.example.com") {
		t.Fatal("exclude filter should reject")
	}
	if Match(base, "GET", "https://other.test/api/users", "other.test") {
		t.Fatal("host filter should reject")
	}
	if Match(base, "GET", "https://api.example.com/static/app.js", "api.example.com") {
		t.Fatal("include filter should reject")
	}
	off := base
	off.Enabled = false
	if Match(off, "GET", "https://api.example.com/api/users", "api.example.com") {
		t.Fatal("disabled rules must not record")
	}

	// 主机列表中只有 "*" 时会记录所有域名。
	anyHost := config.Rules{Enabled: true, Hosts: []string{"*"}, Methods: []string{"GET"}}
	if !Match(anyHost, "GET", "https://anything.example/api", "anything.example") {
		t.Fatal("* should match every host")
	}
	if !Match(anyHost, "GET", "https://a.b.qq.com/x", "a.b.qq.com") {
		t.Fatal("* should match deep subdomains")
	}
}

func TestHostsMatchIgnoresMethodAndPathFilters(t *testing.T) {
	r := config.Rules{Enabled: true, Hosts: []string{"crmsvc.workec.com", "*.ecqun.com"}, Methods: []string{"GET"}}
	if !HostsMatch(r, "crmsvc.workec.com:443") {
		t.Fatal("exact host with port should match")
	}
	if !HostsMatch(r, "im1.ecqun.com:443") {
		t.Fatal("wildcard host should match")
	}
	if HostsMatch(r, "html.workec.com:443") {
		t.Fatal("host outside the list should not match")
	}
	off := r
	off.Enabled = false
	if HostsMatch(off, "crmsvc.workec.com:443") {
		t.Fatal("disabled rules should not match")
	}
}

func TestHostsAnyMatchesWildcardsAndPorts(t *testing.T) {
	patterns := []string{"im1.ecqun.com", "*.example.test"}
	cases := []struct {
		host string
		want bool
	}{
		{"im1.ecqun.com:443", true},
		{"IM1.ECQUN.COM:1863", true},
		{"sub.example.test:443", true},
		{"example.test:443", true},
		{"workec.com:443", false},
	}
	for _, tc := range cases {
		if got := HostsAny(tc.host, patterns); got != tc.want {
			t.Errorf("HostsAny(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
	if HostsAny("im1.ecqun.com:443", nil) {
		t.Error("empty pattern list should match nothing")
	}
}
