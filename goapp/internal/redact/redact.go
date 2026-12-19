package redact

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/ma-guo/ec-recorder/internal/model"
)

// MaskValue 用掩码替换敏感值。像 "Bearer" 这样的
// 凭证前缀会保留。
func MaskValue(v any) any {
	if v == nil {
		return nil
	}
	s, ok := v.(string)
	if !ok {
		return "***"
	}
	t := strings.TrimSpace(s)
	if t == "" {
		return t
	}
	if strings.ContainsAny(t, " \t\r\n") {
		parts := strings.Fields(t)
		if len(parts) == 2 {
			return parts[0] + " ***"
		}
		return "***"
	}
	n := utf8.RuneCountInString(t)
	if n <= 8 {
		return "***"
	}
	runes := []rune(t)
	return string(runes[:4]) + "***(" + itoa(n) + ")"
}

func itoa(n int) string {
	// 小工具，避免引入 strconv 的格式差异
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

// IsSensitive 报告 key 是否包含任一配置的敏感键。
func IsSensitive(key string, keys []string) bool {
	k := strings.ToLower(key)
	for _, rk := range keys {
		if rk != "" && strings.Contains(k, strings.ToLower(rk)) {
			return true
		}
	}
	return false
}

// Headers 对敏感请求头值做掩码。
func Headers(h model.HeaderMap, keys []string) model.HeaderMap {
	out := make(model.HeaderMap, len(h))
	for k, v := range h {
		if IsSensitive(k, keys) {
			out[k], _ = MaskValue(v).(string)
			if out[k] == "" {
				out[k] = "***"
			}
		} else {
			out[k] = v
		}
	}
	return out
}

// Body 根据 contentType 对 JSON 或表单请求体做掩码。
func Body(text, contentType string, keys []string) string {
	if text == "" {
		return text
	}
	ct := strings.ToLower(contentType)
	switch {
	case strings.Contains(ct, "json"):
		return jsonText(text, keys)
	case strings.Contains(ct, "x-www-form-urlencoded"):
		return formText(text, keys)
	default:
		return text
	}
}

func jsonText(text string, keys []string) string {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return text
	}
	masked := redactJSON(v, keys)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(masked); err != nil {
		return text
	}
	return strings.TrimSuffix(buf.String(), "\n")
}

func redactJSON(v any, keys []string) any {
	switch t := v.(type) {
	case []any:
		for i := range t {
			t[i] = redactJSON(t[i], keys)
		}
		return t
	case map[string]any:
		for k, val := range t {
			if IsSensitive(k, keys) {
				t[k] = MaskValue(val)
				continue
			}
			if val != nil {
				t[k] = redactJSON(val, keys)
			}
		}
		return t
	default:
		return v
	}
}

func formText(text string, keys []string) string {
	vals, err := url.ParseQuery(text)
	if err != nil {
		return text
	}
	changed := false
	for k := range vals {
		if IsSensitive(k, keys) {
			m := MaskValue(vals.Get(k))
			s, _ := m.(string)
			if s == "" {
				s = "***"
			}
			vals.Set(k, s)
			changed = true
		}
	}
	if !changed {
		return text
	}
	return vals.Encode()
}

// Query 对 rawURL 中的敏感查询参数做掩码。
func Query(rawURL string, keys []string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	changed := false
	for k := range q {
		if IsSensitive(k, keys) {
			m := MaskValue(q.Get(k))
			s, _ := m.(string)
			if s == "" {
				s = "***"
			}
			q.Set(k, s)
			changed = true
		}
	}
	if !changed {
		return rawURL
	}
	u.RawQuery = q.Encode()
	return u.String()
}
