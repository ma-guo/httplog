package mitm

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ma-guo/ec-recorder/internal/config"
	"github.com/ma-guo/ec-recorder/internal/model"
)

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func newProxy(t *testing.T, cfg config.Config, records chan model.Record) (*Proxy, string) {
	t.Helper()
	port := freePort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	p, err := New(Options{
		Addr:   addr,
		CaDir:  cfg.SslCaDir,
		Config: func() config.Config { return cfg },
		OnRecord: func(r model.Record) {
			select {
			case records <- r:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("new proxy: %v", err)
	}
	if err := p.Start(); err != nil {
		t.Fatalf("start proxy: %v", err)
	}
	return p, addr
}

func proxyClient(addr string) *http.Client {
	u, _ := url.Parse("http://" + addr)
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(u),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
}

func baseConfig(t *testing.T) config.Config {
	cfg := config.Default()
	cfg.SslCaDir = filepath.Join(t.TempDir(), "ca")
	cfg.Rules = config.Rules{
		Enabled:      true,
		Hosts:        []string{"127.0.0.1", "*.example.test"},
		Methods:      []string{"GET", "POST"},
		SaveBody:     true,
		MaxBodyBytes: 1 << 20,
		Redact:       true,
	}
	return cfg
}

func TestCapturesHTTPS(t *testing.T) {
	backend := httptestNewTLSServer(t)
	cfg := baseConfig(t)
	records := make(chan model.Record, 8)
	p, addr := newProxy(t, cfg, records)
	defer p.Stop()

	resp, err := proxyClient(addr).Get(backend + "/hello?token=abcdefghijklmnop")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), `"ok":true`) {
		t.Fatalf("backend response = %d %s", resp.StatusCode, body)
	}

	select {
	case rec := <-records:
		if rec.Method != "GET" || rec.Status != 200 {
			t.Errorf("record = %s %d", rec.Method, rec.Status)
		}
		if !strings.Contains(rec.URL, "token=") || strings.Contains(rec.URL, "abcdefghijklmnop") {
			t.Errorf("URL not redacted: %s", rec.URL)
		}
		if !rec.Redacted {
			t.Error("record should be marked redacted")
		}
		if !strings.Contains(rec.RespBody, `"ok":true`) {
			t.Errorf("response body not captured: %q", rec.RespBody)
		}
		if rec.DurationMs < 0 {
			t.Errorf("duration = %d", rec.DurationMs)
		}
		if rec.Host == "" || rec.Path == "" {
			t.Errorf("host/path missing: %+v", rec)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for a recorded flow")
	}
}

func TestCapturesPlainHTTP(t *testing.T) {
	backend := httptestNewServer(t)
	cfg := baseConfig(t)
	records := make(chan model.Record, 8)
	p, addr := newProxy(t, cfg, records)
	defer p.Stop()

	resp, err := proxyClient(addr).Post(backend+"/api/form", "application/json", strings.NewReader(`{"password":"hunter22","user":"ada"}`))
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	resp.Body.Close()

	select {
	case rec := <-records:
		if rec.Method != "POST" {
			t.Errorf("method = %s", rec.Method)
		}
		if strings.Contains(rec.ReqBody, "hunter22") || !strings.Contains(rec.ReqBody, `"user":"ada"`) {
			t.Errorf("request body redaction = %q", rec.ReqBody)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for a recorded flow")
	}
}

func TestNonMatchingTrafficIsForwardedButNotRecorded(t *testing.T) {
	backend := httptestNewServer(t)
	cfg := baseConfig(t)
	cfg.Rules.Hosts = []string{"api.only-this.test"}
	records := make(chan model.Record, 8)
	p, addr := newProxy(t, cfg, records)
	defer p.Stop()

	resp, err := proxyClient(addr).Get(backend + "/unmatched")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "hello") {
		t.Fatalf("traffic was not forwarded: %q", body)
	}
	select {
	case rec := <-records:
		t.Fatalf("unexpected record: %+v", rec)
	case <-time.After(400 * time.Millisecond):
	}
}

func TestCAIsPublished(t *testing.T) {
	cfg := baseConfig(t)
	records := make(chan model.Record, 1)
	p, _ := newProxy(t, cfg, records)
	defer p.Stop()

	caPath := p.CAPath()
	if caPath == "" {
		t.Fatal("CA path is empty")
	}
	if !strings.HasSuffix(caPath, filepath.Join("certs", "ca.pem")) {
		t.Errorf("unexpected CA path: %s", caPath)
	}
}

func httptestNewTLSServer(t *testing.T) string {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"user":"ada"}`)
	}))
	t.Cleanup(s.Close)
	return s.URL
}

func httptestNewServer(t *testing.T) string {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello")
	}))
	t.Cleanup(s.Close)
	return s.URL
}
