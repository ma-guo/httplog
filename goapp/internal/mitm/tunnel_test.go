package mitm

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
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
	p := &Proxy{opts: Options{Config: func() config.Config { return cfg }}}

	cases := []struct {
		host string
		want bool
	}{
		{"example.com:443", true},
		{"example.com:8443", true},
		// A CONNECT without an explicit port is not a private protocol marker.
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
	p := &Proxy{opts: Options{Config: func() config.Config { return cfg }}}

	if !p.shouldIntercept(connectRequest("im1.ecqun.com:1863")) {
		t.Error("empty MitmPorts should decrypt every port")
	}
	if n := p.Tunneled(); n != 0 {
		t.Errorf("Tunneled() = %d, want 0", n)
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
