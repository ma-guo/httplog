package socks

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Server is a minimal SOCKS5 inbound. CONNECT requests that look like TLS are
// relayed through the local HTTP proxy, so HTTPS is still decrypted and
// recorded by the same MITM engine. Plain TCP is relayed directly.
// Hooks lets the caller observe a SOCKS5 session. All fields are optional.
type Hooks struct {
	// Direct reports a target that is not TLS/HTTP and is relayed untouched.
	Direct func(host string, port int)
	// Upstream reports the loopback address the local HTTP proxy sees for a
	// connection, plus the real client address. It keeps process attribution
	// working when SOCKS5 is served behind the shared entry.
	Upstream func(localAddr, clientAddr string)
}

type Server struct {
	addr      string
	proxyAddr string
	ln        net.Listener
	once      sync.Once
	wg        sync.WaitGroup
	hooks     Hooks
}

// New creates a SOCKS5 server listening on addr. proxyAddr is the local HTTP
// proxy used for TLS connections.
func New(addr, proxyAddr string) *Server {
	return &Server{addr: addr, proxyAddr: proxyAddr}
}

// Start begins accepting connections.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}
	s.ln = ln
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				_ = s.handle(c)
			}()
		}
	}()
	return nil
}

// Stop closes the listener.
func (s *Server) Stop() {
	s.once.Do(func() {
		if s.ln != nil {
			_ = s.ln.Close()
		}
	})
	s.wg.Wait()
}

func (s *Server) handle(c net.Conn) error {
	defer c.Close()
	return Serve(c, nil, s.proxyAddr, s.hooks)
}

// Serve handles one SOCKS5 connection. br may hold bytes already read from c
// (the shared HTTP/SOCKS5 entry peeks at the first byte before dispatching),
// and may be nil. proxyAddr is the local recording HTTP proxy; TLS and plain
// HTTP are relayed through it so they are still decrypted and recorded, while
// everything else is tunnelled directly.
func Serve(c net.Conn, br *bufio.Reader, proxyAddr string, hooks Hooks) error {
	s := &Server{proxyAddr: proxyAddr, hooks: hooks}
	if br == nil {
		br = bufio.NewReader(c)
	}
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))

	// Greeting: VER NMETHODS METHODS...
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return err
	}
	if hdr[0] != 0x05 {
		return fmt.Errorf("not socks5")
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return err
	}
	// No authentication.
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return err
	}

	// Request: VER CMD RSV ATYP DST.ADDR DST.PORT
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil {
		return err
	}
	if req[0] != 0x05 || req[1] != 0x01 {
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return fmt.Errorf("unsupported command")
	}
	host, err := readAddr(br, req[3])
	if err != nil {
		return err
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(br, portBuf); err != nil {
		return err
	}
	port := int(binary.BigEndian.Uint16(portBuf))

	// Success with a zero bound address.
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return err
	}
	_ = c.SetDeadline(time.Time{})

	// Peek the first byte to tell TLS from plaintext.
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	first, err := br.Peek(1)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		return err
	}
	if s.proxyAddr != "" {
		if first[0] == 0x16 {
			if err := s.viaProxy(c, br, host, port); err == nil {
				return nil
			}
		} else if mayBeHTTPMethod(first[0]) {
			// Peek a little more with a short deadline: a non-HTTP protocol
			// must not wait for bytes that will never come.
			_ = c.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
			head, _ := br.Peek(8)
			_ = c.SetReadDeadline(time.Time{})
			if isHTTPMethod(head) {
				if err := s.viaHTTPProxy(c, br, host, port); err == nil {
					return nil
				}
			}
		}
	}
	return s.direct(c, br, host, port)
}

func mayBeHTTPMethod(b byte) bool {
	switch b {
	case 'G', 'P', 'D', 'H', 'O', 'T', 'C':
		return true
	}
	return false
}

func isHTTPMethod(head []byte) bool {
	for _, m := range []string{"GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS ", "TRACE ", "CONNECT "} {
		if len(head) >= len(m) && string(head[:len(m)]) == m {
			return true
		}
	}
	return false
}

// viaHTTPProxy relays plaintext HTTP through the local recording proxy. The
// request line is rewritten to the absolute form the proxy expects.
func (s *Server) viaHTTPProxy(client net.Conn, cr *bufio.Reader, host string, port int) error {
	up, err := net.DialTimeout("tcp", s.proxyAddr, 5*time.Second)
	if err != nil {
		return err
	}
	defer up.Close()
	s.reportUpstream(up, client)

	target := net.JoinHostPort(host, strconv.Itoa(port))
	upR := bufio.NewReader(up)
	for {
		req, err := http.ReadRequest(cr)
		if err != nil {
			return err
		}
		req.URL.Scheme = "http"
		req.URL.Host = target
		req.Host = target
		req.RequestURI = ""
		if err := req.WriteProxy(up); err != nil {
			req.Body.Close()
			return err
		}
		resp, err := http.ReadResponse(upR, req)
		if err != nil {
			req.Body.Close()
			return err
		}
		closeAfter := req.Close || resp.Close
		err = resp.Write(client)
		resp.Body.Close()
		req.Body.Close()
		if err != nil || closeAfter {
			return err
		}
	}
}

func (s *Server) reportUpstream(up, client net.Conn) {
	if s.hooks.Upstream == nil || up == nil || client == nil {
		return
	}
	s.hooks.Upstream(up.LocalAddr().String(), client.RemoteAddr().String())
}

func readAddr(br *bufio.Reader, atyp byte) (string, error) {
	switch atyp {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	case 0x03:
		n, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		b := make([]byte, int(n))
		if _, err := io.ReadFull(br, b); err != nil {
			return "", err
		}
		return string(b), nil
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return "", err
		}
		return net.IP(b).String(), nil
	default:
		return "", fmt.Errorf("unknown atyp %d", atyp)
	}
}

func (s *Server) viaProxy(client net.Conn, cr *bufio.Reader, host string, port int) error {
	up, err := net.DialTimeout("tcp", s.proxyAddr, 5*time.Second)
	if err != nil {
		return err
	}
	defer up.Close()
	s.reportUpstream(up, client)

	fmt.Fprintf(up, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", net.JoinHostPort(host, strconv.Itoa(port)), net.JoinHostPort(host, strconv.Itoa(port)))
	br := bufio.NewReader(up)
	resp, err := readHTTPHead(br)
	if err != nil {
		return err
	}
	if len(resp) < 12 || resp[9] != '2' {
		return fmt.Errorf("proxy connect failed: %s", firstLine(resp))
	}
	// Any bytes buffered after the CONNECT response belong to the tunnel.
	pipe(client, cr, up, br)
	return nil
}

func (s *Server) direct(client net.Conn, cr *bufio.Reader, host string, port int) error {
	if s.hooks.Direct != nil {
		s.hooks.Direct(host, port)
	}
	up, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 10*time.Second)
	if err != nil {
		return err
	}
	defer up.Close()
	pipe(client, cr, up, bufio.NewReader(up))
	return nil
}

func pipe(client net.Conn, clientR *bufio.Reader, up net.Conn, upR *bufio.Reader) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, clientR)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upR)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

func readHTTPHead(br *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		line, err := br.ReadBytes('\n')
		buf = append(buf, line...)
		if err != nil {
			return buf, err
		}
		if len(line) == 2 && line[0] == '\r' && line[1] == '\n' {
			return buf, nil
		}
		if len(buf) > 32*1024 {
			return buf, fmt.Errorf("response head too large")
		}
	}
}

func firstLine(b []byte) string {
	for i, c := range b {
		if c == '\n' {
			return string(b[:i])
		}
	}
	return string(b)
}
