package redact

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ma-guo/ec-recorder/internal/model"
)

var keys = []string{"token", "password", "mobile", "authorization"}

func TestMaskValue(t *testing.T) {
	if got := MaskValue("Bearer abcdefghijklmnop"); got != "Bearer ***" {
		t.Errorf("credential prefix: %v", got)
	}
	if got := MaskValue("short"); got != "***" {
		t.Errorf("short value: %v", got)
	}
	if got := MaskValue("0123456789abcdef"); got != "0123***(16)" {
		t.Errorf("long value: %v", got)
	}
}

func TestHeaders(t *testing.T) {
	h := Headers(model.HeaderMap{
		"Authorization": "Bearer abcdefghijklmnop",
		"X-Token":       "abcdefghijklmnop",
		"Accept":        "application/json",
	}, keys)
	if h["Authorization"] != "Bearer ***" {
		t.Errorf("authorization = %q", h["Authorization"])
	}
	if h["X-Token"] != "abcd***(16)" {
		t.Errorf("x-token = %q", h["X-Token"])
	}
	if h["Accept"] != "application/json" {
		t.Errorf("accept must be untouched, got %q", h["Accept"])
	}
}

func TestBodyJSON(t *testing.T) {
	in := `{"user":"ada","token":"abcdefghijklmnop","nested":{"password":"p@ss"},"list":[{"mobile":"13800000000"}]}`
	out := Body(in, "application/json; charset=utf-8", keys)
	var v map[string]any
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("output is not JSON: %v (%s)", err, out)
	}
	if v["user"] != "ada" {
		t.Errorf("user changed: %v", v["user"])
	}
	if v["token"] == "abcdefghijklmnop" {
		t.Error("token was not masked")
	}
	nested := v["nested"].(map[string]any)
	if nested["password"] == "p@ss" {
		t.Error("nested password was not masked")
	}
	list := v["list"].([]any)
	item := list[0].(map[string]any)
	if item["mobile"] == "13800000000" {
		t.Error("mobile in array was not masked")
	}
}

func TestBodyForm(t *testing.T) {
	out := Body("user=ada&password=hunter22&token=abcdefghijklmnop", "application/x-www-form-urlencoded", keys)
	if strings.Contains(out, "hunter22") || strings.Contains(out, "abcdefghijklmnop") {
		t.Errorf("form secrets survived: %s", out)
	}
	if !strings.Contains(out, "user=ada") {
		t.Errorf("form lost non-sensitive field: %s", out)
	}
}

func TestQuery(t *testing.T) {
	out := Query("https://api.example.com/x?token=abcdefghijklmnop&page=2", keys)
	if strings.Contains(out, "abcdefghijklmnop") {
		t.Errorf("query secret survived: %s", out)
	}
	if !strings.Contains(out, "page=2") {
		t.Errorf("query lost field: %s", out)
	}
}

func TestBodyNonJSONUntouched(t *testing.T) {
	in := "plain text token=abcdefghijklmnop"
	if got := Body(in, "text/plain", keys); got != in {
		t.Errorf("non-JSON body changed: %q", got)
	}
}
