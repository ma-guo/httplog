package webhook

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ma-guo/ec-recorder/internal/config"
	"github.com/ma-guo/ec-recorder/internal/model"
)

func testConfig(url string) *config.Config {
	cfg := config.Default()
	cfg.Webhook = config.Webhook{Enabled: true, URL: url, Token: "hook-token"}
	return &cfg
}

func TestSenderPostsPayloadAndAuth(t *testing.T) {
	type received struct {
		auth    string
		payload model.WebhookPayload
	}
	ch := make(chan received, 1)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("方法应为 POST，实际 %s", r.Method)
		}
		var p model.WebhookPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Errorf("解析 payload 失败: %v", err)
		}
		ch <- received{auth: r.Header.Get("Authorization"), payload: p}
		// The sender must not care about the response structure.
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("not json"))
	}))
	defer srv.Close()

	cfg := testConfig(srv.URL)
	s := New(Options{Config: func() config.Config { return *cfg }})
	s.Start()
	defer s.Stop()

	rec := model.Record{
		Method:      "POST",
		URL:         "https://api.example.com/order?id=7",
		ReqHeaders:  model.HeaderMap{"content-type": "application/json", "host": "api.example.com"},
		ReqBody:     `{"a":1}`,
		RespHeaders: model.HeaderMap{"content-type": "application/json"},
		RespBody:    `{"id":7,"ok":true}`,
	}
	s.Send(rec)

	select {
	case got := <-ch:
		if got.auth != "Bearer hook-token" {
			t.Fatalf("认证头错误: %q", got.auth)
		}
		if got.payload.Data != rec.RespBody {
			t.Fatalf("data 应为响应体，实际 %q", got.payload.Data)
		}
		if got.payload.Header["content-type"] != "application/json" {
			t.Fatalf("header 应为响应头，实际 %#v", got.payload.Header)
		}
		if !strings.Contains(got.payload.Curl, "curl -X POST 'https://api.example.com/order?id=7'") {
			t.Fatalf("curl 缺少请求方法/地址: %q", got.payload.Curl)
		}
		if !strings.Contains(got.payload.Curl, "content-type: application/json") ||
			!strings.Contains(got.payload.Curl, `--data-raw '{"a":1}'`) {
			t.Fatalf("curl 缺少请求头或请求体: %q", got.payload.Curl)
		}
		if strings.Contains(got.payload.Curl, " -H 'host:") {
			t.Fatalf("curl 不应包含 host 头: %q", got.payload.Curl)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("5 秒内没有收到推送")
	}

	// A rejected hook response is ignored: the flow counted as sent.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if s.Status().Sent == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("推送计数未更新: %+v", s.Status())
}

func TestSenderSkipsDisabledAndPartial(t *testing.T) {
	calls := make(chan struct{}, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls <- struct{}{}
	}))
	defer srv.Close()

	cfg := testConfig(srv.URL)
	cfg.Webhook.Enabled = false
	s := New(Options{Config: func() config.Config { return *cfg }})
	s.Start()
	defer s.Stop()

	s.Send(model.Record{Method: "GET", URL: "http://example.com/a"})
	cfg.Webhook.Enabled = true
	s.Send(model.Record{Method: "GET", URL: "http://example.com/b", Partial: true})

	select {
	case <-calls:
		t.Fatal("禁用或部分记录不应推送")
	case <-time.After(300 * time.Millisecond):
	}
}

func TestSendDoesNotWaitForHookResponse(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	defer close(release)

	cfg := testConfig(srv.URL)
	s := New(Options{Config: func() config.Config { return *cfg }})
	s.Start()
	defer s.Stop()

	start := time.Now()
	s.Send(model.Record{Method: "GET", URL: "http://example.com/slow"})
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("Send 不应等待 Hook 返回，实际耗时 %s", elapsed)
	}
}
