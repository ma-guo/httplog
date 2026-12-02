package mitm

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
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
	// Test backends listen on random ports, so decrypt every CONNECT instead of
	// only the production 443/8443 list.
	cfg.MitmPorts = nil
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

	cerPath := p.CERPath()
	if cerPath == "" {
		t.Fatal("CER path is empty")
	}
	if !strings.HasSuffix(cerPath, filepath.Join("certs", "ca.cer")) {
		t.Errorf("unexpected CER path: %s", cerPath)
	}
	der, err := os.ReadFile(cerPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		t.Errorf("ca.cer is not a DER certificate: %v", err)
	}
}

func TestLogsResponseDeliveryWithoutSecret(t *testing.T) {
	backend := httptestNewTLSServer(t)
	cfg := baseConfig(t)
	records := make(chan model.Record, 8)
	p, addr := newProxy(t, cfg, records)
	defer p.Stop()

	var buf bytes.Buffer
	oldOut, oldFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() {
		log.SetOutput(oldOut)
		log.SetFlags(oldFlags)
	}()

	resp, err := proxyClient(addr).Get(backend + "/hello?token=supersecretvalue")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(buf.String(), "响应已回传") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	out := buf.String()
	if !strings.Contains(out, "响应已回传") {
		t.Fatalf("no delivery log:\n%s", out)
	}
	if !strings.Contains(out, "24 B") {
		t.Errorf("delivery log lacks body size:\n%s", out)
	}
	// The runtime log must never carry query secrets, even before the record
	// goes through finalizeRecord's redaction.
	if strings.Contains(out, "supersecretvalue") {
		t.Fatalf("query secret leaked into the log:\n%s", out)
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

func TestBodyForViewKeepsJSONEncodable(t *testing.T) {
	if got := bodyForView(`{"ok":true}`, "application/json", nil); got != `{"ok":true}` {
		t.Fatalf("valid body changed: %q", got)
	}
	bin := bodyForView("\x89PNG\r\n\x1a\n\xff\xfe", "image/png", nil)
	if !strings.Contains(bin, "二进制") {
		t.Fatalf("binary body not labelled: %q", bin)
	}
	// "中文" in GBK; a Chinese service can return GBK for a text type.
	gbk := bodyForView("\xd6\xd0\xce\xc4", "text/plain; charset=gbk", nil)
	if gbk != "中文" {
		t.Fatalf("gbk body not decoded: %q", gbk)
	}
	gz := bodyForView("\x1f\x8b\xff", "application/json", model.HeaderMap{"content-encoding": "gzip"})
	if !strings.Contains(gz, "压缩") {
		t.Fatalf("compressed body not labelled: %q", gz)
	}
}

func TestClientCancelNote(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{fmt.Errorf(`Get "https://html.workec.com/x": use of closed network connection`), true},
		{fmt.Errorf("Post \"https://x/y\": context canceled"), true},
		{fmt.Errorf("http2: client connection force closed via ClientConn.Close"), true},
		{fmt.Errorf("read tcp 1.2.3.4:5->6.7.8.9:443: wsarecv: An established connection was aborted"), true},
		{fmt.Errorf("dial tcp: connection refused"), false},
		{nil, false},
	}
	for _, c := range cases {
		if got := clientCancelNote(c.err) != ""; got != c.want {
			t.Errorf("clientCancelNote(%v) benign=%v, want %v", c.err, got, c.want)
		}
	}
}
