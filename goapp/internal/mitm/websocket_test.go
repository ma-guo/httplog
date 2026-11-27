package mitm

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/ma-guo/ec-recorder/internal/model"
)

func newWSEcho(t *testing.T, secure bool) string {
	t.Helper()
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			mt, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if err := conn.WriteMessage(mt, data); err != nil {
				return
			}
		}
	})
	var s *httptest.Server
	if secure {
		s = httptest.NewTLSServer(h)
	} else {
		s = httptest.NewServer(h)
	}
	t.Cleanup(s.Close)
	return s.URL
}

// collectWS drains records until the final (non-partial) WebSocket record
// arrives, and returns it.
func collectWS(t *testing.T, records chan model.Record) model.Record {
	t.Helper()
	deadline := time.After(5 * time.Second)
	var last model.Record
	for {
		select {
		case rec := <-records:
			if rec.Kind != "ws" {
				continue
			}
			last = rec
			if len(rec.WSMessages) >= 2 && !rec.Partial {
				return rec
			}
		case <-deadline:
			if len(last.WSMessages) < 2 {
				t.Fatalf("websocket messages not captured: %+v", last)
			}
			return last
		}
	}
}

func checkWSRecord(t *testing.T, rec model.Record, wantURL string) {
	t.Helper()
	if wantURL != "" {
		got, err := url.Parse(rec.URL)
		if err != nil {
			t.Fatalf("invalid ws url %q: %v", rec.URL, err)
		}
		want, _ := url.Parse(wantURL)
		if got.Scheme != want.Scheme || got.Host != want.Host || got.Path != want.Path {
			t.Errorf("ws url = %q, want %q", rec.URL, wantURL)
		}
		if token := got.Query().Get("token"); !strings.Contains(token, "***") || token == "abcdefghijklmnop" {
			t.Errorf("token not masked: %q", token)
		}
	}
	if strings.Contains(rec.URL, "abcdefghijklmnop") {
		t.Errorf("ws url not redacted: %s", rec.URL)
	}
	var client, server int
	for _, m := range rec.WSMessages {
		switch m.Dir {
		case "client":
			client++
		case "server":
			server++
		}
	}
	if client < 1 || server < 1 {
		t.Errorf("ws messages = %+v", rec.WSMessages)
	}
}

func TestCapturesSecureWebSocket(t *testing.T) {
	backend := newWSEcho(t, true)
	cfg := baseConfig(t)
	records := make(chan model.Record, 16)
	p, addr := newProxy(t, cfg, records)
	defer p.Stop()

	u, _ := url.Parse(backend)
	wsURL := "wss://" + u.Host + "/live?token=abcdefghijklmnop"
	proxyURL, _ := url.Parse("http://" + addr)
	dialer := &websocket.Dialer{
		Proxy:             http.ProxyURL(proxyURL),
		HandshakeTimeout:  5 * time.Second,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		EnableCompression: false,
	}
	conn, _, err := dialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if err := conn.WriteMessage(websocket.TextMessage, []byte("hello")); err != nil {
		t.Fatal(err)
	}
	_, data, err := conn.ReadMessage()
	if err != nil || string(data) != "hello" {
		t.Fatalf("echo = %q err=%v", data, err)
	}
	conn.Close()

	rec := collectWS(t, records)
	checkWSRecord(t, rec, "wss://"+u.Host+"/live?token=***")
	if rec.Method != "WS" || rec.Host != u.Host {
		t.Errorf("method/host = %s/%s", rec.Method, rec.Host)
	}
}

func TestCapturesPlainWebSocket(t *testing.T) {
	backend := newWSEcho(t, false)
	cfg := baseConfig(t)
	records := make(chan model.Record, 16)
	p, addr := newProxy(t, cfg, records)
	defer p.Stop()

	u, _ := url.Parse(backend)
	proxyURL, _ := url.Parse("http://" + addr)
	dialer := &websocket.Dialer{
		Proxy:            http.ProxyURL(proxyURL),
		HandshakeTimeout: 5 * time.Second,
	}
	conn, _, err := dialer.Dial("ws://"+u.Host+"/live", nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if err := conn.WriteMessage(websocket.TextMessage, []byte("ping")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := conn.ReadMessage(); err != nil {
		t.Fatalf("read: %v", err)
	}
	conn.Close()

	rec := collectWS(t, records)
	// go-mitmproxy only exposes the CONNECT flow for plain ws:// tunnels, so
	// the path is unknown here; the scheme and host must still be right.
	checkWSRecord(t, rec, "")
	if !strings.HasPrefix(rec.URL, "ws://"+u.Host) {
		t.Errorf("ws url = %q, want ws://%s prefix", rec.URL, u.Host)
	}
}
