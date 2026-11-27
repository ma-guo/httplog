package socks

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

func startServer(t *testing.T, proxyAddr string) string {
	t.Helper()
	addr := freeAddr(t)
	s := New(addr, proxyAddr)
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Stop)
	return addr
}

func socksConnect(t *testing.T, addr, host string, port int) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatal(err)
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		t.Fatalf("greeting reply = %v", reply)
	}

	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	req = append(req, host...)
	req = append(req, byte(port>>8), byte(port))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	head := make([]byte, 10)
	if _, err := io.ReadFull(c, head); err != nil {
		t.Fatal(err)
	}
	if head[1] != 0x00 {
		t.Fatalf("connect reply = %v", head)
	}
	return c
}

func TestPlainHTTPGoesThroughProxy(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()

	got := make(chan *http.Request, 1)
	go func() {
		c, err := upstream.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		got <- req
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok"))
	}()

	addr := startServer(t, upstream.Addr().String())
	c := socksConnect(t, addr, "example.test", 80)
	if _, err := c.Write([]byte("GET /x?y=1 HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	resp, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(resp), "200 OK") || !strings.Contains(string(resp), "ok") {
		t.Fatalf("response = %q", resp)
	}
	select {
	case req := <-got:
		if req.Method != "GET" || req.URL.String() != "http://example.test:80/x?y=1" {
			t.Errorf("upstream request = %s %s", req.Method, req.URL)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upstream did not see the request")
	}
}

func TestTLSGoesThroughProxy(t *testing.T) {
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()

	got := make(chan string, 1)
	go func() {
		c, err := upstream.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		got <- strings.TrimSpace(line)
		for {
			l, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if l == "\r\n" {
				break
			}
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		// Echo the tunneled bytes so the client can verify the tunnel.
		_, _ = io.Copy(c, br)
	}()

	addr := startServer(t, upstream.Addr().String())
	c := socksConnect(t, addr, "example.test", 443)
	payload := []byte{0x16, 0x03, 0x01, 0x00, 0x05, 'h', 'e', 'l', 'l', 'o'}
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len(payload))
	if _, err := io.ReadFull(c, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != string(payload) {
		t.Errorf("echo = %v", echo)
	}
	select {
	case line := <-got:
		if line != "CONNECT example.test:443 HTTP/1.1" {
			t.Errorf("CONNECT line = %q", line)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("upstream did not see CONNECT")
	}
}

func TestDirectRelayWithoutProxy(t *testing.T) {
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

	addr := startServer(t, "")
	host, portStr, _ := net.SplitHostPort(backend.Addr().String())
	port, _ := strconv.Atoi(portStr)
	c := socksConnect(t, addr, host, port)

	msg := []byte("ping")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(string(buf)) != "ping" {
		t.Errorf("echo = %q", buf)
	}
}
