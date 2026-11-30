package main

import (
	"bytes"
	"io"
	"log"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func newUploadServer(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	ts, dir, _ := newUploadServerLogged(t)
	return ts, dir
}

func newUploadServerLogged(t *testing.T) (*httptest.Server, string, *bytes.Buffer) {
	t.Helper()
	dir := t.TempDir()
	var logs bytes.Buffer
	h := &uploadHandler{
		token: "test-token",
		dir:   dir,
		log:   log.New(&logs, "", 0),
	}
	ts := httptest.NewServer(newMux(h))
	t.Cleanup(ts.Close)
	return ts, dir, &logs
}

type filePart struct {
	name string
	body string
}

func buildMultipart(t *testing.T, files []filePart, fields map[string]string) (*bytes.Buffer, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range files {
		w, err := mw.CreateFormFile("files", f.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, f.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf, mw.FormDataContentType()
}

func post(t *testing.T, ts *httptest.Server, token string, files []filePart, fields map[string]string) (int, string) {
	t.Helper()
	body, ct := buildMultipart(t, files, fields)
	req, err := http.NewRequest(http.MethodPost, ts.URL+uploadPath, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", ct)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(raw)
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func mustContain(t *testing.T, dir, name, want string) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", name, err)
	}
	if string(got) != want {
		t.Fatalf("%s 内容 = %q，期望 %q", name, got, want)
	}
}

func TestUploadDuplicateNames(t *testing.T) {
	ts, dir := newUploadServer(t)

	for i, body := range []string{"first", "second", "third"} {
		code, resp := post(t, ts, "test-token", []filePart{{"ec-2026-11-28.jsonl", body}}, nil)
		if code != http.StatusOK || strings.TrimSpace(resp) != "success" {
			t.Fatalf("第 %d 次上传: code=%d body=%q", i+1, code, resp)
		}
	}

	want := []string{
		"ec-2026-11-28-1.jsonl",
		"ec-2026-11-28-2.jsonl",
		"ec-2026-11-28.jsonl",
	}
	if got := dirNames(t, dir); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("文件列表 = %v，期望 %v", got, want)
	}
	mustContain(t, dir, "ec-2026-11-28.jsonl", "first")
	mustContain(t, dir, "ec-2026-11-28-1.jsonl", "second")
	mustContain(t, dir, "ec-2026-11-28-2.jsonl", "third")
}

func TestUploadSameNameInOneRequest(t *testing.T) {
	ts, dir := newUploadServer(t)

	code, resp := post(t, ts, "test-token", []filePart{
		{"ec-2026-11-28.jsonl", "a"},
		{"ec-2026-11-28.jsonl", "b"},
	}, nil)
	if code != http.StatusOK || strings.TrimSpace(resp) != "success" {
		t.Fatalf("code=%d body=%q", code, resp)
	}

	want := []string{"ec-2026-11-28-1.jsonl", "ec-2026-11-28.jsonl"}
	if got := dirNames(t, dir); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("文件列表 = %v，期望 %v", got, want)
	}
	mustContain(t, dir, "ec-2026-11-28.jsonl", "a")
	mustContain(t, dir, "ec-2026-11-28-1.jsonl", "b")
}

func TestUploadStripsDirectoryTraversal(t *testing.T) {
	ts, dir := newUploadServer(t)

	code, resp := post(t, ts, "test-token", []filePart{
		{"../../evil.jsonl", "payload"},
		{`..\..\windows.jsonl`, "payload"},
	}, nil)
	if code != http.StatusOK || strings.TrimSpace(resp) != "success" {
		t.Fatalf("code=%d body=%q", code, resp)
	}

	want := []string{"evil.jsonl", "windows.jsonl"}
	if got := dirNames(t, dir); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("文件列表 = %v，期望 %v", got, want)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "evil.jsonl")); err == nil {
		t.Fatal("文件被写到了保存目录之外")
	}
}

func TestUploadRequiresBearerToken(t *testing.T) {
	ts, dir := newUploadServer(t)

	cases := []struct {
		name   string
		token  string
		status int
	}{
		{"missing", "", http.StatusUnauthorized},
		{"wrong", "nope", http.StatusUnauthorized},
		{"correct", "test-token", http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, _ := post(t, ts, tc.token, []filePart{{"log.jsonl", "x"}}, nil)
			if code != tc.status {
				t.Fatalf("code=%d，期望 %d", code, tc.status)
			}
		})
	}

	if got := dirNames(t, dir); len(got) != 1 || got[0] != "log.jsonl" {
		t.Fatalf("认证失败的上传不应落盘，目录 = %v", got)
	}
}

func TestAuthFailureIsLogged(t *testing.T) {
	ts, _, logs := newUploadServerLogged(t)

	files := []filePart{{"log.jsonl", "x"}}
	if code, _ := post(t, ts, "", files, nil); code != http.StatusUnauthorized {
		t.Fatalf("缺少 token: code=%d", code)
	}
	if code, _ := post(t, ts, "wrong-token", files, nil); code != http.StatusUnauthorized {
		t.Fatalf("错误 token: code=%d", code)
	}
	if code, _ := post(t, ts, "test-token", files, nil); code != http.StatusOK {
		t.Fatalf("正确 token: code=%d", code)
	}

	out := logs.String()
	if !strings.Contains(out, "认证失败：缺少 Authorization 头") {
		t.Errorf("缺少 token 未写日志:\n%s", out)
	}
	if !strings.Contains(out, "认证失败：Bearer token 不匹配") {
		t.Errorf("错误 token 未写日志:\n%s", out)
	}
	if got := strings.Count(out, "认证失败"); got != 2 {
		t.Errorf("认证失败日志条数 = %d，期望 2:\n%s", got, out)
	}
	if !strings.Contains(out, uploadPath) {
		t.Errorf("日志应包含请求路径 %s:\n%s", uploadPath, out)
	}
	for _, secret := range []string{"wrong-token", "test-token"} {
		if strings.Contains(out, secret) {
			t.Errorf("日志泄露了 token %q:\n%s", secret, out)
		}
	}
}

func mustNets(t *testing.T, values ...string) []*net.IPNet {
	t.Helper()
	nets, err := parseTrustedProxies(values)
	if err != nil {
		t.Fatal(err)
	}
	return nets
}

func TestClientIP(t *testing.T) {
	h := &uploadHandler{trustedProxies: mustNets(t, "127.0.0.1/32", "::1/128", "10.0.0.0/8")}

	cases := []struct {
		name    string
		remote  string
		headers map[string]string
		want    string
	}{
		{"direct client", "203.0.113.7:45850", nil, "203.0.113.7"},
		{"untrusted peer ignores forwarded", "203.0.113.7:45850", map[string]string{"X-Forwarded-For": "198.51.100.9"}, "203.0.113.7"},
		{"forwarded single", "127.0.0.1:45850", map[string]string{"X-Forwarded-For": "198.51.100.9"}, "198.51.100.9"},
		{"forwarded chain skips trusted", "127.0.0.1:45850", map[string]string{"X-Forwarded-For": "198.51.100.9, 10.0.0.5"}, "198.51.100.9"},
		{"forwarded all trusted keeps leftmost", "127.0.0.1:45850", map[string]string{"X-Forwarded-For": "10.0.0.5"}, "10.0.0.5"},
		{"x-real-ip fallback", "127.0.0.1:45850", map[string]string{"X-Real-IP": "198.51.100.9"}, "198.51.100.9"},
		{"no headers", "127.0.0.1:45850", nil, "127.0.0.1"},
		{"invalid remote", "not-an-address", nil, "not-an-address"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, uploadPath, nil)
			r.RemoteAddr = tc.remote
			for k, v := range tc.headers {
				r.Header.Set(k, v)
			}
			if got := h.clientIP(r); got != tc.want {
				t.Fatalf("clientIP = %q，期望 %q", got, tc.want)
			}
		})
	}
}

func TestUploadLogsForwardedIP(t *testing.T) {
	dir := t.TempDir()
	var logs bytes.Buffer
	h := &uploadHandler{
		token:          "test-token",
		dir:            dir,
		log:            log.New(&logs, "", 0),
		trustedProxies: mustNets(t, "127.0.0.1/32", "::1/128"),
	}
	ts := httptest.NewServer(newMux(h))
	t.Cleanup(ts.Close)

	body, ct := buildMultipart(t, []filePart{{"ec-2026-11-28.jsonl", "x"}}, nil)
	req, err := http.NewRequest(http.MethodPost, ts.URL+uploadPath, body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", ct)
	req.Header.Set("Authorization", "Bearer test-token")
	req.Header.Set("X-Forwarded-For", "198.51.100.9")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("code=%d", resp.StatusCode)
	}

	out := logs.String()
	if !strings.Contains(out, "from 198.51.100.9") {
		t.Fatalf("日志未使用转发 IP:\n%s", out)
	}
	if strings.Contains(out, "from 127.0.0.1") {
		t.Fatalf("日志仍显示回环地址:\n%s", out)
	}
}

func TestUploadRejectsEmptyRequest(t *testing.T) {
	ts, dir := newUploadServer(t)

	code, _ := post(t, ts, "test-token", nil, map[string]string{"note": "no files"})
	if code != http.StatusBadRequest {
		t.Fatalf("code=%d，期望 400", code)
	}
	if got := dirNames(t, dir); len(got) != 0 {
		t.Fatalf("目录应为空，实际 %v", got)
	}
}

func TestUploadRejectsPlainBody(t *testing.T) {
	ts, _ := newUploadServer(t)

	req, err := http.NewRequest(http.MethodPost, ts.URL+uploadPath, strings.NewReader("not multipart"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer test-token")
	req.Header.Set("Content-Type", "text/plain")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("code=%d，期望 415", resp.StatusCode)
	}
}

func TestSafeFileName(t *testing.T) {
	cases := map[string]string{
		"ec-2026-11-28.jsonl":    "ec-2026-11-28.jsonl",
		"../../etc/passwd":       "passwd",
		`..\..\boot.ini`:         "boot.ini",
		"  spaced name.jsonl  ":  "spaced name.jsonl",
		"bad\x00name.jsonl":      "bad_name.jsonl",
		"":                       "upload",
		"..":                     "upload",
		"目录/日志 2026-11-28.jsonl": "日志 2026-11-28.jsonl",
	}
	for in, want := range cases {
		if got := safeFileName(in); got != want {
			t.Errorf("safeFileName(%q) = %q，期望 %q", in, got, want)
		}
	}
}

func TestValidBearer(t *testing.T) {
	if !validBearer("Bearer abc", "abc") {
		t.Error("标准 Bearer 头应通过")
	}
	if !validBearer("bearer   abc  ", "abc") {
		t.Error("大小写与多余空格应被容忍")
	}
	for _, h := range []string{"", "abc", "Basic abc", "Bearer ", "Bearer abcd"} {
		if validBearer(h, "abc") {
			t.Errorf("%q 不应通过", h)
		}
	}
}

func TestUnknownPathIsNotFound(t *testing.T) {
	ts, _ := newUploadServer(t)

	body, ct := buildMultipart(t, []filePart{{"log.jsonl", "x"}}, nil)
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/logs", body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", ct)
	req.Header.Set("Authorization", "Bearer test-token")
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("code=%d，期望 404（接口只在 %s 下）", resp.StatusCode, apiPrefix)
	}
}

func TestHealthz(t *testing.T) {
	ts, _ := newUploadServer(t)

	resp, err := ts.Client().Get(ts.URL + healthPath)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(raw) != "ok" {
		t.Fatalf("GET %s: code=%d body=%q", healthPath, resp.StatusCode, raw)
	}

	req, err := http.NewRequest(http.MethodPost, ts.URL+healthPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp2, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST %s: code=%d，期望 405", healthPath, resp2.StatusCode)
	}
}
