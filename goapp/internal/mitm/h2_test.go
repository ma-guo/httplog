package mitm

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ma-guo/ec-recorder/internal/model"
)

// TestCapturesHTTP2 guards the HTTP/2 MITM path. EC's embedded browser is
// Chromium/CEF, so most of its page traffic is h2. If the proxy silently
// downgrades or breaks h2, the browser closes the connection and the page
// fails with "use of closed network connection".
func TestCapturesHTTP2(t *testing.T) {
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"proto":%q}`, r.Proto)
	}))
	backend.EnableHTTP2 = true
	backend.StartTLS()
	t.Cleanup(backend.Close)

	cfg := baseConfig(t)
	records := make(chan model.Record, 16)
	p, addr := newProxy(t, cfg, records)
	defer p.Stop()

	u, _ := url.Parse("http://" + addr)
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:              http.ProxyURL(u),
			ForceAttemptHTTP2:  true,
			TLSClientConfig:    &tls.Config{InsecureSkipVerify: true},
			DisableCompression: true,
		},
	}

	for i := 0; i < 5; i++ {
		resp, err := client.Get(backend.URL + "/h2")
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.ProtoMajor != 2 {
			t.Fatalf("request %d downgraded to %s", i, resp.Proto)
		}
		if !strings.Contains(string(body), "HTTP/2.0") {
			t.Fatalf("backend saw the wrong protocol: %s", body)
		}
	}

	select {
	case rec := <-records:
		if rec.Status != 200 || rec.HTTPVersion != "HTTP/2.0" {
			t.Fatalf("record = %s %d", rec.HTTPVersion, rec.Status)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("h2 flow was not recorded")
	}
}
