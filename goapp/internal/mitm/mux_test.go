package mitm

import (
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
