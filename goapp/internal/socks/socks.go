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

// Server 是最简 SOCKS5 入口。形似 TLS 的 CONNECT 请求
// 会经本地 HTTP 代理转发，因此 HTTPS 仍由同一套 MITM 引擎
// 解密并记录。明文 TCP 直接转发。
// Hooks 让调用方观察 SOCKS5 会话。所有字段可选。
type Hooks struct {
	// Bypass 报告必须原样转发的目标，即使它看起来
	// 像 TLS 或 HTTP（配置的“不解密”主机列表）。
	Bypass func(host string, port int) bool
	// Direct 报告被原样转发的目标。命中 Bypass 列表
	// 而非非 TLS/HTTP 协议时 bypassed 为 true。
	Direct func(host string, port int, bypassed bool)
	// Upstream 报告本地 HTTP 代理看到的回环地址
	// 以及真实客户端地址。它让 SOCKS5 位于共享入口后面时
	// 进程归属仍然准确。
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

// New 创建监听 addr 的 SOCKS5 服务。proxyAddr 是用于 TLS
// 连接的本地 HTTP 代理。
func New(addr, proxyAddr string) *Server {
	return &Server{addr: addr, proxyAddr: proxyAddr}
}

// Start 开始接受连接。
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

// Stop 关闭监听。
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

// Serve 处理一条 SOCKS5 连接。br 可能已缓存从 c 读出的字节
// （共享的 HTTP/SOCKS5 入口在分发前已探测首字节），
// 也可以为 nil。proxyAddr 是本机录制用 HTTP 代理；TLS 和明文
// HTTP 经它转发，因此仍会被解密记录，
// 其余流量则直接隧道转发。
func Serve(c net.Conn, br *bufio.Reader, proxyAddr string, hooks Hooks) error {
	s := &Server{proxyAddr: proxyAddr, hooks: hooks}
	if br == nil {
		br = bufio.NewReader(c)
	}
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))

	// 握手：VER NMETHODS METHODS...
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
	// 无需认证。
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return err
	}

	// 请求：VER CMD RSV ATYP DST.ADDR DST.PORT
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

	// 返回成功和一个全零的绑定地址。
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return err
	}
	_ = c.SetDeadline(time.Time{})

	// “不解密”主机按字节直连目标，
	// 客户端自己的 TLS 会话（及其证书校验）保持端到端。
	if s.hooks.Bypass != nil && s.hooks.Bypass(host, port) {
		return s.direct(c, br, host, port, true)
	}

	// 探测首字节以区分 TLS 和明文。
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
			// 用很短的超时多探测几个字节：非 HTTP 协议
			// 不能等待永远不会到来的字节。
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
	return s.direct(c, br, host, port, false)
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

// viaHTTPProxy 经本机录制代理转发明文 HTTP。
// 请求行会重写为代理期望的绝对形式。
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
	// CONNECT 响应之后缓冲的字节都属于隧道。
	pipe(client, cr, up, br)
	return nil
}

func (s *Server) direct(client net.Conn, cr *bufio.Reader, host string, port int, bypassed bool) error {
	if s.hooks.Direct != nil {
		s.hooks.Direct(host, port, bypassed)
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
