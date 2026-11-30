package config

import "testing"

func TestYAMLRoundTrip(t *testing.T) {
	cfg := Default()
	cfg.Port = 9911
	cfg.ListenHost = "0.0.0.0"
	cfg.Rules.Hosts = []string{"*.example.com", "api.example.com"}
	cfg.Rules.URLInclude = nil
	cfg.RedactKeys = []string{"token", "mobile"}

	data, err := MarshalYAML(cfg)
	if err != nil {
		t.Fatalf("MarshalYAML: %v", err)
	}
	got, err := ParseYAML(data)
	if err != nil {
		t.Fatalf("ParseYAML: %v", err)
	}
	if got.Port != cfg.Port || got.ListenHost != cfg.ListenHost {
		t.Fatalf("basic fields differ: %+v", got)
	}
	if len(got.Rules.Hosts) != 2 || got.Rules.Hosts[0] != "*.example.com" {
		t.Fatalf("hosts differ: %#v", got.Rules.Hosts)
	}
	if len(got.RedactKeys) != 2 || got.RedactKeys[1] != "mobile" {
		t.Fatalf("redact keys differ: %#v", got.RedactKeys)
	}
}

func TestParseYAMLKeepsDefaults(t *testing.T) {
	got, err := ParseYAML([]byte("port: 8898\nrules:\n  hosts: [a.com]\n"))
	if err != nil {
		t.Fatalf("ParseYAML: %v", err)
	}
	if got.Port != 8898 {
		t.Fatalf("port = %d", got.Port)
	}
	if got.ListenHost != Default().ListenHost {
		t.Fatalf("listenHost = %q", got.ListenHost)
	}
	if got.Rules.MaxBodyBytes != Default().Rules.MaxBodyBytes {
		t.Fatalf("maxBodyBytes = %d", got.Rules.MaxBodyBytes)
	}
	if len(got.Rules.Hosts) != 1 || got.Rules.Hosts[0] != "a.com" {
		t.Fatalf("hosts = %#v", got.Rules.Hosts)
	}
}

func TestParseYAMLRejectsWrongShape(t *testing.T) {
	if _, err := ParseYAML([]byte("- a\n- b\n")); err == nil {
		t.Fatal("expected an error for a YAML sequence")
	}
	if _, err := ParseYAML([]byte("port: not-a-number\n")); err == nil {
		t.Fatal("expected an error for a non-numeric port")
	}
}
