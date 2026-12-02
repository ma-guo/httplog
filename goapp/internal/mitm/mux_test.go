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

// TestSocks5SharesHTTPProxyPort guards the protocol sniffer in front of the
// proxy. Some clients only understand a bare "host:port" proxy setting and
// therefore speak SOCKS5 to it (EC's WebSocket layer is one of them); before
// the multiplexer existed they received an HTTP 400, logged "connection
// failed", and the tunnel never showed up in the capture log at all.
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

	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// Greeting: version 5, one method, "no authentication".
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

	host, portText, err := net.SplitHostPort(backend.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatal(err)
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
