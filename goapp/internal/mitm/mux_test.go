package mitm

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ma-guo/ec-recorder/internal/model"
)

// socksDial 完成 SOCKS5 握手和 CONNECT 握手，返回可
// 直接传输应用数据的隧道。
func socksDial(t *testing.T, proxyAddr, host string, port int) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// 握手：版本 5、一种方法、"无认证"。
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("read greeting reply: %v", err)
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		t.Fatalf("greeting reply = %v", reply)
	}

	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host).To4(); ip != nil {
		req = append(req, 0x01)
		req = append(req, ip...)
	} else {
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write connect: %v", err)
	}
	head := make([]byte, 10)
	if _, err := io.ReadFull(conn, head); err != nil {
		t.Fatalf("read connect reply: %v", err)
	}
	if head[1] != 0x00 {
		t.Fatalf("connect reply = %v", head)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn
}

// TestNormalizeConnectLine 守护 CONNECT 请求行规范化。EC 的
// Rust WebSocket 层会发送全小写且省略端口的
// "connect econline.workec.com HTTP/1.1"；若不改写，
// go-mitmproxy 会把它当成普通 origin-form 请求并回复 400。
func TestNormalizeConnectLine(t *testing.T) {
	cases := []struct {
		name, in, wantHead, wantRest string
	}{
		{
			name:     "小写且缺少端口",
			in:       "connect econline.workec.com HTTP/1.1\r\nhost: econline.workec.com\r\nproxy-connection: keep-alive\r\n\r\n",
			wantHead: "CONNECT econline.workec.com:443 HTTP/1.1\r\n",
			wantRest: "host: econline.workec.com\r\nproxy-connection: keep-alive\r\n\r\n",
		},
		{
			name:     "大写但缺少端口",
			in:       "CONNECT example.test HTTP/1.0\r\n\r\n",
			wantHead: "CONNECT example.test:443 HTTP/1.0\r\n",
			wantRest: "\r\n",
		},
		{
			name:     "小写但带端口",
			in:       "connect example.test:8443 HTTP/1.1\r\nHost: example.test\r\n\r\n",
			wantHead: "CONNECT example.test:8443 HTTP/1.1\r\n",
			wantRest: "Host: example.test\r\n\r\n",
		},
		{
			name: "普通请求不消费",
			in:   "GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			go func() { _, _ = client.Write([]byte(tc.in)) }()

			br := bufio.NewReader(server)
			head := (&Proxy{}).normalizeConnectLine(server, br)
			if string(head) != tc.wantHead {
				t.Fatalf("规范化首行 = %q，期望 %q", head, tc.wantHead)
			}
			wantRest := tc.wantRest
			if wantRest == "" {
				wantRest = tc.in
			}
			rest := make([]byte, len(wantRest))
			if _, err := io.ReadFull(br, rest); err != nil {
				t.Fatalf("读取剩余字节: %v", err)
			}
			if string(rest) != wantRest {
				t.Fatalf("剩余字节 = %q，期望 %q", rest, wantRest)
			}
		})
	}
}

// TestEntryHeadSummaryOmitsCredentials 确保入口诊断日志不会把
// Cookie、Authorization 等凭据写进 httplog.log。
func TestEntryHeadSummaryOmitsCredentials(t *testing.T) {
	req := []byte("GET /x HTTP/1.1\r\nHost: example.test\r\nAuthorization: Bearer secret-token\r\nCookie: sid=abc\r\nUpgrade: websocket\r\n\r\n")
	got := entryHeadSummary(req)
	for _, want := range []string{"GET /x HTTP/1.1", "host: example.test", "upgrade: websocket"} {
		if !strings.Contains(got, want) {
			t.Fatalf("摘要缺少 %q：%s", want, got)
		}
	}
	for _, secret := range []string{"secret-token", "sid=abc", "Authorization", "Cookie"} {
		if strings.Contains(got, secret) {
			t.Fatalf("摘要泄露了 %q：%s", secret, got)
		}
	}
}

// TestLowercaseConnectTunnelsToBypassedHost 端到端复现 EC 的
// 故障现场：WebSocket 客户端用小写 connect 建立隧道，目标是
// “不解密”主机时应拿到 200、看到源站真实证书且不产生记录。
func TestLowercaseConnectTunnelsToBypassedHost(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "lower-ok %s", r.URL.Path)
	}))
	t.Cleanup(backend.Close)

	cfg := baseConfig(t)
	cfg.MitmPorts = nil
	cfg.MitmBypassHosts = []string{"127.0.0.1"}
	records := make(chan model.Record, 16)
	p, addr := newProxy(t, cfg, records)
	defer p.Stop()

	host, port, err := net.SplitHostPort(backend.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	req := fmt.Sprintf("connect %s:%s HTTP/1.1\r\nhost: %s\r\nproxy-connection: keep-alive\r\n\r\n", host, port, host)
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("write connect: %v", err)
	}

	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status: %v", err)
	}
	if !strings.Contains(status, " 200 ") {
		t.Fatalf("CONNECT 响应状态 = %q，期望 200", status)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read header: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}

	tc := tls.Client(&bufferedConn{Conn: conn, r: br}, &tls.Config{InsecureSkipVerify: true, ServerName: host})
	defer tc.Close()
	if err := tc.Handshake(); err != nil {
		t.Fatalf("tls handshake through lowercase connect: %v", err)
	}
	cs := tc.ConnectionState()
	if len(cs.PeerCertificates) == 0 {
		t.Fatal("no peer certificate")
	}
	if string(cs.PeerCertificates[0].Raw) != string(backend.Certificate().Raw) {
		t.Fatal("bypassed host was decrypted: client saw the MITM certificate instead of the backend certificate")
	}
	if _, err := fmt.Fprintf(tc, "GET /lower HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host); err != nil {
		t.Fatalf("write request: %v", err)
	}
	body, _ := io.ReadAll(tc)
	if !bytes.Contains(body, []byte("lower-ok /lower")) {
		t.Fatalf("response = %s", body)
	}
	select {
	case rec := <-records:
		t.Fatalf("bypassed host should not be recorded: %+v", rec)
	case <-time.After(300 * time.Millisecond):
	}
}

// bufferedConn 让 TLS 握手复用已缓冲的读取器。
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// TestSocks5SharesHTTPProxyPort 守护代理前的协议探测逻辑。
// 有些客户端只认简单的 "host:port" 代理设置，
// 因此会对它说 SOCKS5（EC 的 WebSocket 层就是如此）；在
// 多路复用器出现之前，它们会收到 HTTP 400，记录 "connection
// failed"，隧道在抓包日志里完全不出现。
func TestSocks5SharesHTTPProxyPort(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "socks-ok %s", r.URL.Path)
	}))
	t.Cleanup(backend.Close)

	cfg := baseConfig(t)
	cfg.MitmPorts = nil
	records := make(chan model.Record, 16)
	p, addr := newProxy(t, cfg, records)
	defer p.Stop()

	host, portText, err := net.SplitHostPort(backend.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	conn := socksDial(t, addr, host, port)

	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: "example.test"})
	defer tc.Close()
	if err := tc.Handshake(); err != nil {
		t.Fatalf("tls handshake through socks5: %v", err)
	}
	if _, err := fmt.Fprintf(tc, "GET /socks5 HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("write request: %v", err)
	}
	body, _ := io.ReadAll(tc)
	if !bytes.Contains(body, []byte("socks-ok /socks5")) {
		t.Fatalf("response = %s", body)
	}

	deadline := time.After(5 * time.Second)
	for {
		select {
		case rec := <-records:
			if strings.Contains(rec.URL, "/socks5") {
				if rec.Status != 200 {
					t.Fatalf("record status = %d", rec.Status)
				}
				return
			}
		case <-deadline:
			t.Fatal("SOCKS5 request was not recorded")
		}
	}
}

// TestSocks5BypassedHostKeepsEndToEndTLS 守护 SOCKS5 路径上的
// “不解密”列表：EC 的 Rust 客户端对我们的共享端口说 SOCKS5，
// 其 IM 主机必须原样隧道转发，让客户端自己的证书校验
// 继续通过。该主机不会产生记录。
func TestSocks5BypassedHostKeepsEndToEndTLS(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "bypass-ok %s", r.URL.Path)
	}))
	t.Cleanup(backend.Close)

	cfg := baseConfig(t)
	cfg.MitmPorts = nil
	cfg.MitmBypassHosts = []string{"127.0.0.1"}
	records := make(chan model.Record, 16)
	p, addr := newProxy(t, cfg, records)
	defer p.Stop()

	host, portText, err := net.SplitHostPort(backend.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
	}
	conn := socksDial(t, addr, host, port)

	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: host})
	defer tc.Close()
	if err := tc.Handshake(); err != nil {
		t.Fatalf("tls handshake through socks5 bypass: %v", err)
	}
	cs := tc.ConnectionState()
	if len(cs.PeerCertificates) == 0 {
		t.Fatal("no peer certificate")
	}
	if got, want := cs.PeerCertificates[0].Raw, backend.Certificate().Raw; string(got) != string(want) {
		t.Fatal("bypassed host was decrypted: client saw the MITM certificate instead of the backend certificate")
	}
	if _, err := fmt.Fprintf(tc, "GET /bypass HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", host); err != nil {
		t.Fatalf("write request: %v", err)
	}
	body, _ := io.ReadAll(tc)
	if !bytes.Contains(body, []byte("bypass-ok /bypass")) {
		t.Fatalf("response = %s", body)
	}
	select {
	case rec := <-records:
		t.Fatalf("bypassed host should not be recorded: %+v", rec)
	case <-time.After(300 * time.Millisecond):
	}
}
