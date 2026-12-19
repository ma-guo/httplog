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

// TestCapturesHTTP2 守护 HTTP/2 MITM 路径。EC 的内嵌浏览器是
// Chromium/CEF，因此大部分页面流量都是 h2。如果代理静默
// 降级或破坏 h2，浏览器会关闭连接，页面随即
// 报 "use of closed network connection"。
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
