package mitm

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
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

type trackingListener struct {
	net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func (l *trackingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	l.conns = append(l.conns, c)
	l.mu.Unlock()
	return c, nil
}

func (l *trackingListener) closeAll() {
	l.mu.Lock()
	conns := append([]net.Conn(nil), l.conns...)
	l.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

// TestHTTP2RecoversFromUpstreamClose 守护上游 HTTP/2 连接中途断开后的恢复。
// 旧实现把下游 h2 请求绑定到预连接的单条上游 tlsConn，断开后无法重新
// 拨号，请求直接收到 502，浏览器侧表现为初始化接口 CORS 失败。
func TestHTTP2RecoversFromUpstreamClose(t *testing.T) {
	var attempts atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tl := &trackingListener{Listener: ln}
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ping" {
			http.NotFound(w, r)
			return
		}
		n := attempts.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"n":%d,"proto":%q}`, n, r.Proto)
	}))
	backend.Listener = tl
	backend.EnableHTTP2 = true
	backend.StartTLS()
	t.Cleanup(backend.Close)

	cfg := baseConfig(t)
	records := make(chan model.Record, 8)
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
	getPing := func() string {
		t.Helper()
		resp, err := client.Get(backend.URL + "/ping")
		if err != nil {
			t.Fatalf("请求失败: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"proto":"HTTP/2.0"`) {
			t.Fatalf("期望 h2 200，实际 %d %s", resp.StatusCode, body)
		}
		return string(body)
	}

	// 先建立并复用上游 h2 连接，再模拟服务端/中间网络关闭该连接。
	if body := getPing(); !strings.Contains(body, `"n":1`) {
		t.Fatalf("首次请求 = %s", body)
	}
	tl.closeAll()
	time.Sleep(50 * time.Millisecond)

	// 上游连接关闭后，同一客户端连接上的后续请求应通过共享连接池重连。
	if body := getPing(); !strings.Contains(body, `"n":2`) {
		t.Fatalf("重连后的请求 = %s", body)
	}
	if attempts.Load() != 2 {
		t.Fatalf("后端应收到 2 次请求，实际 %d 次", attempts.Load())
	}
}

// TestHTTP2ConcurrentRequestsRecoverFromUpstreamDrop 守护上游 h2 连接
// 在并发请求进行中断开时的重试能力：单个写失败会 force close 整条上游
// 连接，幂等的 OPTIONS/GET 必须换新连接重试，不能直接回 502。
func TestHTTP2ConcurrentRequestsRecoverFromUpstreamDrop(t *testing.T) {
	var slowAttempts atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tl := &trackingListener{Listener: ln}
	started := make(chan struct{}, 4)
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			n := slowAttempts.Add(1)
			if n <= 3 {
				started <- struct{}{}
				<-r.Context().Done()
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"retry":%d}`, n)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	backend.Listener = tl
	backend.EnableHTTP2 = true
	backend.StartTLS()
	t.Cleanup(backend.Close)

	cfg := baseConfig(t)
	records := make(chan model.Record, 16)
	p, addr := newProxy(t, cfg, records)
	defer p.Stop()

	u, _ := url.Parse("http://" + addr)
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy:              http.ProxyURL(u),
			ForceAttemptHTTP2:  true,
			TLSClientConfig:    &tls.Config{InsecureSkipVerify: true},
			DisableCompression: true,
		},
	}

	resp, err := client.Get(backend.URL + "/ping")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	const concurrent = 3
	var wg sync.WaitGroup
	statuses := make(chan int, concurrent)
	for i := 0; i < concurrent; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp, err := client.Get(fmt.Sprintf("%s/slow?i=%d", backend.URL, i))
			if err != nil {
				t.Errorf("并发请求 %d 失败: %v", i, err)
				statuses <- 0
				return
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			statuses <- resp.StatusCode
		}(i)
	}
	for i := 0; i < concurrent; i++ {
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatal("等待后端收到并发请求超时")
		}
	}
	tl.closeAll()
	wg.Wait()
	close(statuses)
	for status := range statuses {
		if status != http.StatusOK {
			t.Fatalf("上游连接断开后应重试成功，实际状态码 %d", status)
		}
	}
	if got := slowAttempts.Load(); got < concurrent*2 {
		t.Fatalf("后端应同时收到原始请求与重试请求，实际 %d 次", got)
	}
}
