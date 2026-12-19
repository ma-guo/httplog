package mitm

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ma-guo/ec-recorder/internal/config"
	"github.com/ma-guo/ec-recorder/internal/model"
)

func connectRequest(host string) *http.Request {
	return &http.Request{Method: http.MethodConnect, Host: host}
}

func TestShouldInterceptHonoursMitmPorts(t *testing.T) {
	cfg := config.Default()
	cfg.MitmPorts = []int{443, 8443}
	cfg.MitmBypassHosts = nil
	p := &Proxy{opts: Options{Config: func() config.Config { return cfg }}}

	cases := []struct {
		host string
		want bool
	}{
		{"example.com:443", true},
		{"example.com:8443", true},
		// 没有显式端口的 CONNECT 不是私有协议标记。
		{"example.com", true},
		{"im1.ecqun.com:1863", false},
		{"d1.ecqun.com:5342", false},
		{"f1.ecqun.com:8000", false},
	}
	for _, tc := range cases {
		if got := p.shouldIntercept(connectRequest(tc.host)); got != tc.want {
			t.Errorf("shouldIntercept(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
	if n := p.Tunneled(); n != 3 {
		t.Errorf("Tunneled() = %d, want 3", n)
	}
}

func TestShouldInterceptWithoutPortListDecryptsEverything(t *testing.T) {
	cfg := config.Default()
	cfg.MitmPorts = nil
	cfg.MitmBypassHosts = nil
	p := &Proxy{opts: Options{Config: func() config.Config { return cfg }}}

	if !p.shouldIntercept(connectRequest("im1.ecqun.com:1863")) {
		t.Error("empty MitmPorts should decrypt every port")
	}
	if n := p.Tunneled(); n != 0 {
		t.Errorf("Tunneled() = %d, want 0", n)
	}
}

// TestShouldInterceptBypassesConfiguredHosts 守护“不解密”列表。
// EC 的 IM 通道用自带的根证书库校验证书，因此
// 解密 im1.ecqun.com 会让它报告网络故障；即使在 443 上、
// 即使其他情况会解密所有端口，它也必须被隧道转发。
func TestShouldInterceptBypassesConfiguredHosts(t *testing.T) {
	cfg := config.Default()
	cfg.MitmPorts = []int{443, 8443}
	cfg.MitmBypassHosts = []string{"im1.ecqun.com", "*.ecqun.com"}
	p := &Proxy{opts: Options{Config: func() config.Config { return cfg }}}

	cases := []struct {
		host string
		want bool
	}{
		{"im1.ecqun.com:443", false},
		{"im1.ecqun.com:8443", false},
		{"im2.ecqun.com:443", false},
		{"workec.com:443", true},
	}
	for _, tc := range cases {
		if got := p.shouldIntercept(connectRequest(tc.host)); got != tc.want {
			t.Errorf("shouldIntercept(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
	if n := p.Tunneled(); n != 3 {
		t.Errorf("Tunneled() = %d, want 3", n)
	}

	// 即使端口列表为空（“解密所有端口”），Bypass 仍然优先。
	cfg.MitmPorts = nil
	if p.shouldIntercept(connectRequest("im1.ecqun.com:443")) {
		t.Error("bypassed host must not be decrypted even with empty MitmPorts")
	}
}

// TestBypassedHostKeepsEndToEndTLS 检查实际流量行为：位于
// 绕过列表中的主机带着自己的证书到达后端（而非我们的 CA），
// 并且不会产生记录。
func TestBypassedHostKeepsEndToEndTLS(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "bypass-ok")
	}))
	t.Cleanup(backend.Close)
	cfg := baseConfig(t)
	cfg.MitmPorts = []int{443, 8443}
	cfg.MitmBypassHosts = []string{"127.0.0.1"}
	records := make(chan model.Record, 4)
	p, addr := newProxy(t, cfg, records)
	defer p.Stop()

	resp, err := proxyClient(addr).Get(backend.URL + "/bypass")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		t.Fatal("no peer certificate")
	}
	if got, want := resp.TLS.PeerCertificates[0].Raw, backend.Certificate().Raw; string(got) != string(want) {
		t.Fatal("bypassed host was decrypted: client saw the MITM certificate instead of the backend certificate")
	}
	select {
	case rec := <-records:
		t.Fatalf("bypassed host should not be recorded: %+v", rec)
	case <-time.After(300 * time.Millisecond):
	}
	if n := p.Tunneled(); n < 1 {
		t.Errorf("Tunneled() = %d, want >= 1", n)
	}
}

func TestTunnelledConnectPassesBytesWithoutRecord(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		c, err := backend.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()

	cfg := baseConfig(t)
	cfg.MitmPorts = []int{443}
	records := make(chan model.Record, 4)
	p, addr := newProxy(t, cfg, records)
	defer p.Stop()

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", backend.Addr(), backend.Addr())
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(status, "200") {
		t.Fatalf("CONNECT status = %q", status)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}

	if _, err := io.WriteString(conn, "ping"); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "ping" {
		t.Errorf("echo = %q", got)
	}

	select {
	case rec := <-records:
		t.Fatalf("tunnelled connection should not be recorded: %+v", rec)
	case <-time.After(300 * time.Millisecond):
	}
	if n := p.Tunneled(); n != 1 {
		t.Errorf("Tunneled() = %d, want 1", n)
	}
}

func TestConnectTargetIsRemembered(t *testing.T) {
	cfg := config.Default()
	cfg.MitmPorts = []int{443}
	p := &Proxy{opts: Options{Config: func() config.Config { return cfg }}}

	req := connectRequest("html.workec.com:443")
	req.RemoteAddr = "127.0.0.1:61071"
	p.shouldIntercept(req)

	if got := p.ConnectTarget("127.0.0.1:61071"); got != "html.workec.com:443" {
		t.Fatalf("ConnectTarget = %q", got)
	}
	if got := p.ConnectTarget("127.0.0.1:1"); got != "" {
		t.Fatalf("unknown client = %q", got)
	}
}
