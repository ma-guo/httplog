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
}
