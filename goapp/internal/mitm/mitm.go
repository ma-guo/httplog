package mitm

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/lqqyt2423/go-mitmproxy/cert"
	mp "github.com/lqqyt2423/go-mitmproxy/proxy"
	"golang.org/x/text/encoding/simplifiedchinese"

	"github.com/ma-guo/ec-recorder/internal/clientproc"
	"github.com/ma-guo/ec-recorder/internal/config"
	"github.com/ma-guo/ec-recorder/internal/model"
	"github.com/ma-guo/ec-recorder/internal/redact"
	"github.com/ma-guo/ec-recorder/internal/rules"
	"github.com/ma-guo/ec-recorder/internal/socks"
)

// maxWSMessages 限制每个连接保留的消息条数，避免长连接
// 无限占用内存。字节数仍按每条消息累计。
const maxWSMessages = 2000

// Options 配置录制型 MITM 代理。
type Options struct {
	Addr      string
	CaDir     string
	Config    func() config.Config
	OnRecord  func(model.Record)
	OnStatus  func()
	MaxBuffer int64
	// VerifyUpstream 校验上游源站证书。默认关闭，
	// 自签名或过期证书的主机仍可正常转发。
	VerifyUpstream bool
}

// Proxy 在 go-mitmproxy 之上封装规则过滤、脱敏与记录。
type Proxy struct {
	opts   Options
	p      *mp.Proxy
	ca     cert.CA
	caPath string

	// 只拿到 "host:port" 的客户端常会自行决定代理协议：
	// 有的说 HTTP CONNECT，有的默认按 SOCKS5 连接。公开
	// 监听端口（muxAddr）会识别协议，并把 HTTP 流量转发到
	// 仅回环可达的 go-mitmproxy 监听端口（innerAddr），两种协议因此共用
	// 同一个端口，无需在客户端做任何配置。
	muxAddr   string
	innerAddr string
	muxLn     net.Listener

	mu      sync.Mutex
	pending map[string]*pending
	stop    chan struct{}

	// tunnelMu 保护原始 TCP 直通与解密 CONNECT 的
	// 日志节流表和计数器。
	tunnelMu      sync.Mutex
	tunnelSeen    map[string]time.Time
	tunnelCount   int
	interceptSeen map[string]time.Time
	resultSeen    map[string]time.Time
	socksSeen     map[string]time.Time
	entrySeen     map[string]time.Time

	// connectMu 把客户端套接字（"127.0.0.1:61071"）映射到它请求的 CONNECT 目标。
	// TLS 握手错误只带客户端地址，因此有了这张表，
	// 日志才能写明真正失败的是哪个主机、哪个进程。
	connectMu sync.Mutex
	connectTo map[string]connectPeer
	connectAt map[string]time.Time

	// peerMu 把内部 HTTP 引擎看到的回环地址映射为
	// 真实客户端地址。流量经过协议多路复用器，
	// 没有它，进程归属会查到 Httplog 自己。
	peerMu    sync.Mutex
	peerAlias map[string]string
	peerAt    map[string]time.Time
}

// connectPeer 在 CONNECT 到达时记录，此时客户端套接字
// 仍然打开，可以映射到所属进程。
type connectPeer struct {
	target  string
	process string
}

type pending struct {
	rec       model.Record
	start     time.Time
	finalized bool
	stream    bool
}

// New 创建代理并生成（或加载）CA。
func New(opts Options) (*Proxy, error) {
	if opts.MaxBuffer <= 0 {
		opts.MaxBuffer = 20 << 20
	}
	ca, err := cert.NewSelfSignCA(opts.CaDir)
	if err != nil {
		return nil, fmt.Errorf("初始化 CA 失败: %w", err)
	}
	innerAddr, err := freeLoopbackAddr(opts.Addr)
	if err != nil {
		return nil, fmt.Errorf("分配内部监听端口失败: %w", err)
	}
	px := &Proxy{
		opts:          opts,
		ca:            ca,
		muxAddr:       opts.Addr,
		innerAddr:     innerAddr,
		pending:       make(map[string]*pending),
		stop:          make(chan struct{}),
		tunnelSeen:    make(map[string]time.Time),
		interceptSeen: make(map[string]time.Time),
		resultSeen:    make(map[string]time.Time),
		socksSeen:     make(map[string]time.Time),
		connectTo:     make(map[string]connectPeer),
		connectAt:     make(map[string]time.Time),
		peerAlias:     make(map[string]string),
		peerAt:        make(map[string]time.Time),
	}

	mpProxy, err := mp.NewProxy(&mp.Options{
		Addr:              innerAddr,
		CaRootPath:        opts.CaDir,
		NewCaFunc:         func() (cert.CA, error) { return ca, nil },
		StreamLargeBodies: opts.MaxBuffer,
		SslInsecure:       !opts.VerifyUpstream,
	})
	if err != nil {
		return nil, err
	}
	// 只解密承载 HTTP(S) 的端口。CONNECT 到其他端口
	// 通常是私有协议（1863 上的 IM、5342 上的数据库、
	// 8000 上的文件传输）。拦截它们意味着等待一个
	// 永远不会到来的 TLS ClientHello，客户端会看到连接无响应并报网络错误，
	// 而且也无法生成可读的 HTTP 记录。
	mpProxy.SetShouldInterceptRule(px.shouldIntercept)
	mpProxy.AddAddon(&addon{owner: px})
	px.p = mpProxy

	if err := px.publishCA(); err != nil {
		return nil, err
	}
	return px, nil
}

func (p *Proxy) publishCA() error {
	src := filepath.Join(p.opts.CaDir, "mitmproxy-ca-cert.pem")
	data, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("读取 CA 失败: %w", err)
	}
	der := data
	if blk, _ := pem.Decode(data); blk != nil {
		der = blk.Bytes
	}
	dirs := []string{
		filepath.Join(p.opts.CaDir, "certs"),
		p.opts.CaDir,
	}
	for _, dir := range dirs {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	dst := filepath.Join(p.opts.CaDir, "certs", "ca.pem")
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		return err
	}
	_ = os.WriteFile(filepath.Join(p.opts.CaDir, "ca.pem"), data, 0o644)
	// Windows 的证书导入对话框只列 .cer/.crt/.p7b，
	// 双击 .pem 会用文本编辑器打开而不是向导。因此额外发布
	// 一份 DER 编码、使用 Windows 扩展名的副本，作为手动安装的后备。
	_ = os.WriteFile(filepath.Join(p.opts.CaDir, "certs", "ca.cer"), der, 0o644)
	_ = os.WriteFile(filepath.Join(p.opts.CaDir, "ca.cer"), der, 0o644)
	p.caPath = dst
	return nil
}

// CERPath 返回 CA 的 DER 编码副本；未就绪时返回 ""。
// Windows 把 .cer 当作证书而认不出 .pem，界面因此使用
// 这个路径做手动安装。
func (p *Proxy) CERPath() string {
	if p.caPath == "" {
		return ""
	}
	cer := filepath.Join(filepath.Dir(p.caPath), "ca.cer")
	if _, err := os.Stat(cer); err != nil {
		return ""
	}
	return cer
}

// CAPath 返回 PEM 证书路径；CA 未就绪时返回 ""。
func (p *Proxy) CAPath() string {
	if p.caPath == "" {
		return ""
	}
	if _, err := os.Stat(p.caPath); err != nil {
		return ""
	}
	return p.caPath
}

// Start 开始监听。go-mitmproxy 的 Start 会阻塞，因此放到
// goroutine 里运行，Start 等待端口可接受连接后返回。
func (p *Proxy) Start() error {
	errCh := make(chan error, 1)
	go func() { errCh <- p.p.Start() }()

	if err := p.waitListening(errCh, p.innerAddr); err != nil {
		return err
	}
	ln, err := net.Listen("tcp", p.muxAddr)
	if err != nil {
		_ = p.p.Close()
		return fmt.Errorf("监听 %s 失败: %w", p.muxAddr, err)
	}
	p.muxLn = ln
	go p.acceptMux(ln)
	if err := p.waitListening(nil, p.muxAddr); err != nil {
		_ = ln.Close()
		_ = p.p.Close()
		return err
	}
	go p.sweep()
	return nil
}

// waitListening 轮询 addr 直到有连接可建立。errCh 可为 nil，
// 此时只观察地址。
func (p *Proxy) waitListening(errCh <-chan error, addr string) error {
	deadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case err := <-errCh:
			if err != nil {
				return fmt.Errorf("监听 %s 失败: %w", addr, err)
			}
			return fmt.Errorf("代理意外退出")
		default:
		}
		conn, err := net.DialTimeout("tcp", dialAddr(addr), 150*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("监听 %s 超时", addr)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// freeLoopbackAddr 为内部 HTTP 引擎预留一个临时端口并
// 立即释放。其他进程抢走该端口的窗口极小，
// 失败会表现为普通的“监听失败”错误。avoid 是公开入口地址：
// 同一端口号即使在不同网卡上也不能重复绑定。
func freeLoopbackAddr(avoid string) (string, error) {
	avoidPort := ""
	if _, port, err := net.SplitHostPort(avoid); err == nil {
		avoidPort = port
	}
	for i := 0; i < 8; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return "", err
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		if _, port, err := net.SplitHostPort(addr); err != nil || port != avoidPort {
			return addr, nil
		}
	}
	return "", fmt.Errorf("无法分配与入口 %s 不同的内部端口", avoid)
}

func (p *Proxy) acceptMux(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go p.handleEntry(c)
	}
}

// handleEntry 探测新连接的首字节。SOCKS5 一定以
// 版本号 0x05 开头；HTTP 请求以方法名字母开头。其他字节
// 仍会转发给 HTTP 引擎，以便沿用已有的诊断逻辑。
func (p *Proxy) handleEntry(c net.Conn) {
	br := bufio.NewReader(c)
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	first, err := br.Peek(1)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		_ = c.Close()
		return
	}
	if first[0] == 0x05 {
		p.noteSocks5(c.RemoteAddr().String())
		cfg := p.opts.Config()
		_ = socks.Serve(c, br, p.innerAddr, socks.Hooks{
			Bypass: func(host string, port int) bool {
				return rules.HostsAny(host, cfg.MitmBypassHosts)
			},
			Direct:   p.noteSocksDirect,
			Upstream: p.aliasPeer,
		})
		_ = c.Close()
		return
	}
	up, err := net.DialTimeout("tcp", p.innerAddr, 5*time.Second)
	if err != nil {
		_ = c.Close()
		return
	}
	p.aliasPeer(up.LocalAddr().String(), c.RemoteAddr().String())
	// 有些客户端会发大小写不规范或缺少端口的 CONNECT 请求行
	// （例如 EC 的 Rust WebSocket 通道发送
	// "connect econline.workec.com HTTP/1.1"）。Go 的 net/http
	// 原样保留方法名，go-mitmproxy 只识别大写的 CONNECT 和
	// host:port，因此要在进入内部引擎之前规范化。
	head := p.normalizeConnectLine(c, br)
	if len(head) > 0 {
		if _, err := up.Write(head); err != nil {
			_ = c.Close()
			_ = up.Close()
			return
		}
	}
	// 保留连接开头的一小段请求/响应字节：go-mitmproxy 和
	// net/http 都会在部分畸形请求上直接回 400 而不打日志，
	// 只有原始字节能说明客户端到底发了什么。
	reqHead := &headCapture{limit: 1024, buf: append([]byte(nil), head...)}
	respHead := &headCapture{limit: 512}
	p.pipe(c, io.TeeReader(br, reqHead), up, io.TeeReader(up, respHead))
	p.noteEntrySniff(c.RemoteAddr().String(), reqHead.Bytes(), respHead.Bytes())
}

// normalizeConnectLine 检查连接首行是否为 CONNECT 请求。如果
// 方法名不是全大写或目标缺少端口，就读取首行并返回规范化后的
// "CONNECT host:port HTTP/1.x\r\n"；普通请求返回 nil，不消费
// 任何字节（首行仍由内部的 HTTP 引擎解析）。
func (p *Proxy) normalizeConnectLine(c net.Conn, br *bufio.Reader) []byte {
	first, err := br.Peek(1)
	if err != nil || (first[0] != 'c' && first[0] != 'C') {
		return nil
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer c.SetReadDeadline(time.Time{})
	word, err := br.Peek(8)
	if err != nil || !strings.EqualFold(string(word), "connect ") {
		return nil
	}
	line, err := br.ReadString('\n')
	if err != nil || len(line) > 8192 {
		return nil
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return nil
	}
	target := fields[1]
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(strings.Trim(target, "[]"), "443")
	}
	proto := "HTTP/1.1"
	if len(fields) >= 3 {
		proto = fields[2]
	}
	if !strings.EqualFold(fields[0], "CONNECT") {
		return nil
	}
	return []byte("CONNECT " + target + " " + proto + "\r\n")
}

// aliasPeer 记录回环地址 <localAddr> 是多路复用器为真实客户端
// <clientAddr> 打开的套接字。recordConnect 用它查进程；
// CONNECT 映射本身仍以回环地址为键，
// 因为 HTTP 引擎在连接出错时报告的就是回环地址。
func (p *Proxy) aliasPeer(localAddr, clientAddr string) {
	if localAddr == "" || clientAddr == "" || localAddr == clientAddr {
		return
	}
	p.peerMu.Lock()
	defer p.peerMu.Unlock()
	if p.peerAlias == nil {
		p.peerAlias = make(map[string]string)
		p.peerAt = make(map[string]time.Time)
	}
	now := time.Now()
	p.peerAlias[localAddr] = clientAddr
	p.peerAt[localAddr] = now
	if len(p.peerAlias) <= 4096 {
		return
	}
	cutoff := now.Add(-10 * time.Minute)
	for addr, at := range p.peerAt {
		if at.Before(cutoff) {
			delete(p.peerAt, addr)
			delete(p.peerAlias, addr)
		}
	}
	if len(p.peerAlias) > 8192 {
		p.peerAlias = make(map[string]string)
		p.peerAt = make(map[string]time.Time)
	}
}

// realPeer 返回多路复用器套接字背后的真实客户端地址。
func (p *Proxy) realPeer(addr string) string {
	p.peerMu.Lock()
	defer p.peerMu.Unlock()
	if real, ok := p.peerAlias[addr]; ok {
		return real
	}
	return addr
}

// pipe 把客户端连接转发给内部 HTTP 引擎。upR 是上游响应
// 的可选观察副本（诊断用），生产路径传入 up 本身。
func (p *Proxy) pipe(client net.Conn, clientR io.Reader, up net.Conn, upR io.Reader) {
	defer client.Close()
	defer up.Close()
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

// headCapture 在内存里保留连接开头最多 limit 字节。
type headCapture struct {
	limit int
	buf   []byte
}

func (h *headCapture) Write(p []byte) (int, error) {
	if len(h.buf) < h.limit {
		n := h.limit - len(h.buf)
		if n > len(p) {
			n = len(p)
		}
		h.buf = append(h.buf, p[:n]...)
	}
	return len(p), nil
}

func (h *headCapture) Bytes() []byte { return h.buf }

// noteEntrySniff 在连接结束时检查入口数据：如果代理对请求回了
// 400，或者请求首行根本不像 HTTP，就写一条诊断日志。日志只
// 保留请求行和少量非敏感请求头，不输出 Cookie / Authorization
// 等可能携带凭据的内容。同一签名 30 秒内只写一次，避免客户端
// 重试刷屏。
func (p *Proxy) noteEntrySniff(clientAddr string, req, resp []byte) {
	if len(req) == 0 {
		return
	}
	first := req
	if i := bytes.IndexByte(first, '\n'); i >= 0 {
		first = first[:i]
	}
	first = bytes.TrimRight(first, "\r")
	bad := bytes.HasPrefix(resp, []byte("HTTP/1.1 400")) || bytes.HasPrefix(resp, []byte("HTTP/1.0 400")) ||
		!plausibleHTTPStart(first)
	if !bad {
		return
	}
	sig := string(first)
	if len(sig) > 80 {
		sig = sig[:80]
	}
	now := time.Now()
	p.tunnelMu.Lock()
	if p.entrySeen == nil {
		p.entrySeen = make(map[string]time.Time)
	}
	if last, ok := p.entrySeen[sig]; ok && now.Sub(last) < 30*time.Second {
		p.tunnelMu.Unlock()
		return
	}
	if len(p.entrySeen) > 256 {
		for k, at := range p.entrySeen {
			if now.Sub(at) >= 30*time.Second {
				delete(p.entrySeen, k)
			}
		}
	}
	p.entrySeen[sig] = now
	p.tunnelMu.Unlock()

	process := clientproc.Describe(p.realPeer(clientAddr))
	if process == "" {
		process = clientproc.Describe(clientAddr)
	}
	where := clientAddr
	if process != "" {
		where += "，" + process
	}
	respFirst := resp
	if i := bytes.IndexByte(respFirst, '\n'); i >= 0 {
		respFirst = respFirst[:i]
	}
	respFirst = bytes.TrimRight(respFirst, "\r")
	desc := "请求=" + entryHeadSummary(req)
	if !plausibleHTTPStart(first) {
		if sni := tlsSNI(req); sni != "" {
			desc += " tls_sni=" + sni
		}
	}
	log.Printf("入口诊断（%s）：%s；代理响应 %q", where, desc, string(respFirst))
}

// entryHeadSummary 把请求开头整理成一行诊断信息：首行原样保留，
// 后续头只保留与路由/升级有关的字段，其余（Cookie、
// Authorization、请求体等）一律略去，避免凭据进入运行日志。
func entryHeadSummary(req []byte) string {
	if i := bytes.Index(req, []byte("\r\n\r\n")); i >= 0 {
		req = req[:i]
	}
	lines := bytes.Split(req, []byte("\n"))
	var parts []string
	if len(lines) > 0 {
		parts = append(parts, sanitizePreview(bytes.TrimRight(lines[0], "\r"), 200))
	}
	keep := []string{"host", "upgrade", "connection", "proxy-connection", "origin", "user-agent"}
	for _, raw := range lines[1:] {
		line := string(bytes.TrimRight(raw, "\r"))
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		name = strings.ToLower(strings.TrimSpace(name))
		allowed := false
		for _, k := range keep {
			if name == k {
				allowed = true
				break
			}
		}
		if !allowed {
			continue
		}
		parts = append(parts, name+": "+sanitizePreview([]byte(strings.TrimSpace(value)), 120))
		if len(parts) >= 8 {
			break
		}
	}
	if len(parts) == 0 {
		return `(空)`
	}
	return strings.Join(parts, `\n`)
}

// plausibleHTTPStart 判断请求首行是否像合法的 HTTP 代理请求。
func plausibleHTTPStart(line []byte) bool {
	for _, m := range []string{"GET ", "POST ", "PUT ", "PATCH ", "DELETE ", "HEAD ", "OPTIONS ", "TRACE ", "CONNECT "} {
		if bytes.HasPrefix(line, []byte(m)) {
			return true
		}
	}
	return false
}

// sanitizePreview 把任意字节转为可读的单行预览。
func sanitizePreview(b []byte, max int) string {
	if len(b) > max {
		b = b[:max]
	}
	var sb strings.Builder
	for _, c := range b {
		switch {
		case c == '\r':
			sb.WriteString(`\r`)
		case c == '\n':
			sb.WriteString(`\n`)
		case c == '\t':
			sb.WriteString(`\t`)
		case c < 0x20 || c >= 0x7f:
			fmt.Fprintf(&sb, `\x%02x`, c)
		default:
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

// tlsSNI 从 TLS ClientHello 里取出 SNI 主机名（取不到返回 ""）。
func tlsSNI(b []byte) string {
	// record(5) + handshake header(4) + version(2) + random(32)
	if len(b) < 44 || b[0] != 0x16 || b[5] != 0x01 {
		return ""
	}
	pos := 43
	pos += 1 + int(b[pos]) // session id
	if pos+2 > len(b) {
		return ""
	}
	pos += 2 + int(b[pos])<<8 | int(b[pos+1]) // cipher suites
	if pos >= len(b) {
		return ""
	}
	pos += 1 + int(b[pos]) // compression methods
	if pos+2 > len(b) {
		return ""
	}
	end := pos + 2 + (int(b[pos])<<8 | int(b[pos+1]))
	pos += 2
	if end > len(b) {
		end = len(b)
	}
	for pos+4 <= end {
		typ := int(b[pos])<<8 | int(b[pos+1])
		l := int(b[pos+2])<<8 | int(b[pos+3])
		pos += 4
		if pos+l > end {
			return ""
		}
		if typ == 0 && l >= 5 {
			d := b[pos : pos+l]
			// list len(2) + name type(1) + name len(2) + name
			n := int(d[3])<<8 | int(d[4])
			if d[2] == 0 && 5+n <= len(d) {
				return string(d[5 : 5+n])
			}
			return ""
		}
		pos += l
	}
	return ""
}

// noteSocks5 解释为什么只认 "host:port" 的客户端也能突然工作。
// 每个进程每分钟最多一条，避免重试循环刷屏。
func (p *Proxy) noteSocks5(clientAddr string) {
	process := clientproc.Describe(clientAddr)
	key := process
	if key == "" {
		key = clientAddr
	}
	now := time.Now()
	p.tunnelMu.Lock()
	if p.socksSeen == nil {
		p.socksSeen = make(map[string]time.Time)
	}
	if last, seen := p.socksSeen[key]; seen && now.Sub(last) < time.Minute {
		p.tunnelMu.Unlock()
		return
	}
	p.socksSeen[key] = now
	p.tunnelMu.Unlock()

	if process != "" {
		log.Printf("检测到 SOCKS5 客户端（%s），已按 SOCKS5 转发；同一端口同时支持 HTTP 与 SOCKS5", process)
		return
	}
	log.Printf("检测到 SOCKS5 客户端 %s，已按 SOCKS5 转发；同一端口同时支持 HTTP 与 SOCKS5", clientAddr)
}

func dialAddr(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}

// shouldIntercept 决定是否解密 CONNECT 隧道。目标端口
// 不在 MitmPorts 内的连接按原始 TCP 转发：它们几乎都是
// 不会发送 TLS ClientHello 的私有 TCP 协议，中间人握手会
// 一直挂起直到客户端超时，应用随即报网络故障。
func (p *Proxy) shouldIntercept(req *http.Request) bool {
	if req == nil || p.opts.Config == nil {
		return true
	}
	peer := p.recordConnect(req.RemoteAddr, req.Host)
	cfg := p.opts.Config()
	// 配置为“不解密”的主机会先于端口列表判断，
	// 直接按原始 TCP 转发：它们的 TLS 必须端到端，
	// 这样使用自带证书库校验的客户端才能正常工作。
	if rules.HostsAny(req.Host, cfg.MitmBypassHosts) {
		p.noteBypass(req.Host, peer.process)
		return false
	}
	ports := cfg.MitmPorts
	if len(ports) == 0 {
		p.noteIntercept(req.Host, peer.process)
		return true
	}
	port, ok := hostPort(req.Host)
	if !ok {
		p.noteIntercept(req.Host, peer.process)
		return true
	}
	for _, cand := range ports {
		if cand == port {
			p.noteIntercept(req.Host, peer.process)
			return true
		}
	}
	p.noteTunnel(req.Host)
	return false
}

// noteIntercept 记录一次 CONNECT 已解密。没有它，运行日志
// 对正常隧道完全沉默：只有失败和直通可见，
// “程序根本没连到代理”和“连到了代理但没有规则匹配”
// 看起来一模一样。每个目标/进程每分钟最多一条。
func (p *Proxy) noteIntercept(target, process string) {
	now := time.Now()
	key := target + "|" + process
	p.tunnelMu.Lock()
	if p.interceptSeen == nil {
		p.interceptSeen = make(map[string]time.Time)
	}
	last, seen := p.interceptSeen[key]
	if seen && now.Sub(last) < time.Minute {
		p.tunnelMu.Unlock()
		return
	}
	p.interceptSeen[key] = now
	if len(p.interceptSeen) > 4096 {
		cutoff := now.Add(-10 * time.Minute)
		for k, at := range p.interceptSeen {
			if at.Before(cutoff) {
				delete(p.interceptSeen, k)
			}
		}
	}
	p.tunnelMu.Unlock()

	note := ""
	if cfg := p.opts.Config(); !rules.HostsMatch(cfg.Rules, target) {
		note = "，主机不在捕获规则内，不会出现在记录中"
	}
	if process != "" {
		log.Printf("解密 %s（%s%s）", target, process, note)
		return
	}
	log.Printf("解密 %s%s", target, note)
}

// recordConnect 记住客户端套接字请求的目标。HTTP
// 服务器给 CONNECT 请求的地址正是客户端地址，也就是
// go-mitmproxy 在 TLS 握手失败时记录的 "host" 字段。
func (p *Proxy) recordConnect(clientAddr, target string) connectPeer {
	peer := connectPeer{target: target}
	if clientAddr == "" || target == "" {
		return peer
	}
	now := time.Now()
	// 先在加锁前解析所属进程：它会执行两次
	// Windows API 调用，不能因此串行化其他 CONNECT。
	peer.process = clientproc.Describe(p.realPeer(clientAddr))
	p.connectMu.Lock()
	defer p.connectMu.Unlock()
	if p.connectTo == nil {
		p.connectTo = make(map[string]connectPeer)
		p.connectAt = make(map[string]time.Time)
	}
	p.connectTo[clientAddr] = peer
	p.connectAt[clientAddr] = now
	if len(p.connectTo) <= 2048 {
		return peer
	}
	// 繁忙的浏览器会打开大量短命隧道。淘汰超过几分钟的条目，
	// 而不是让这张表在整个会话中持续增长。
	cutoff := now.Add(-10 * time.Minute)
	for addr, at := range p.connectAt {
		if at.Before(cutoff) {
			delete(p.connectAt, addr)
			delete(p.connectTo, addr)
		}
	}
	if len(p.connectTo) > 8192 {
		// 出现异常（或客户端把套接字保持了数小时）；
		// 直接重置比让表无限增长更划算。
		p.connectTo = make(map[string]connectPeer)
		p.connectAt = make(map[string]time.Time)
	}
	return peer
}

// ConnectTarget 返回客户端地址最近一次请求的 CONNECT 目标。
func (p *Proxy) ConnectTarget(clientAddr string) string {
	target, _ := p.ConnectPeer(clientAddr)
	return target
}

// ConnectPeer 返回客户端连接的 CONNECT 目标及所属进程，
// 例如 ("html.workec.com:443", "Ec.exe pid 1234")。
func (p *Proxy) ConnectPeer(clientAddr string) (string, string) {
	p.connectMu.Lock()
	defer p.connectMu.Unlock()
	peer := p.connectTo[clientAddr]
	return peer.target, peer.process
}

func hostPort(hostport string) (int, bool) {
	_, raw, err := net.SplitHostPort(hostport)
	if err != nil {
		return 0, false
	}
	port, err := strconv.Atoi(raw)
	if err != nil {
		return 0, false
	}
	return port, true
}

// noteTunnel 统计直通连接，同一目标每分钟最多写一行日志，
// 这样繁忙的 IM 通道不会刷爆运行日志，
// 用户又能看到哪些端点被跳过以及原因。
func (p *Proxy) noteTunnel(target string) {
	now := time.Now()
	p.tunnelMu.Lock()
	p.tunnelCount++
	if p.tunnelSeen == nil {
		p.tunnelSeen = make(map[string]time.Time)
	}
	last, seen := p.tunnelSeen[target]
	if seen && now.Sub(last) < time.Minute {
		p.tunnelMu.Unlock()
		return
	}
	p.tunnelSeen[target] = now
	p.tunnelMu.Unlock()
	log.Printf("直通 %s：端口不在解密列表内，按原始 TCP 转发，内容不会出现在记录中", target)
}

// noteBypass 报告一个被配置为“不解密”的主机。应用
// 通过端到端隧道继续工作，但调用方应看到该主机
// 为何从不出现在记录列表里。
func (p *Proxy) noteBypass(target, process string) {
	now := time.Now()
	key := "bypass|" + target + "|" + process
	p.tunnelMu.Lock()
	p.tunnelCount++
	if p.tunnelSeen == nil {
		p.tunnelSeen = make(map[string]time.Time)
	}
	last, seen := p.tunnelSeen[key]
	if seen && now.Sub(last) < time.Minute {
		p.tunnelMu.Unlock()
		return
	}
	p.tunnelSeen[key] = now
	p.tunnelMu.Unlock()
	who := ""
	if process != "" {
		who = "（" + process + "）"
	}
	log.Printf("直通 %s%s：已配置为不解密该主机，按原始 TCP 转发（TLS 端到端，内容不会出现在记录中）", target, who)
}

// noteSocksDirect 报告一个未经检查直接转发的 SOCKS5 目标。
// 没有这行日志，一个无法按 HTTP 解析的正常 IM 通道，
// 和一个根本没连到代理的通道无法区分。
// 目标命中“不解密”主机列表时 bypassed 为 true。
func (p *Proxy) noteSocksDirect(host string, port int, bypassed bool) {
	target := net.JoinHostPort(host, strconv.Itoa(port))
	now := time.Now()
	key := target
	if bypassed {
		key = "bypass|" + target
	}
	p.tunnelMu.Lock()
	p.tunnelCount++
	if p.tunnelSeen == nil {
		p.tunnelSeen = make(map[string]time.Time)
	}
	last, seen := p.tunnelSeen[key]
	if seen && now.Sub(last) < time.Minute {
		p.tunnelMu.Unlock()
		return
	}
	p.tunnelSeen[key] = now
	p.tunnelMu.Unlock()
	if bypassed {
		log.Printf("直通（SOCKS5，不解密）%s：已配置为不解密该主机，按原始 TCP 转发（TLS 端到端）", target)
		return
	}
	log.Printf("直通（SOCKS5）%s：不是 TLS/HTTP，按原始 TCP 转发，内容不会出现在记录中", target)
}

// Tunneled 返回未解密直接转发的 CONNECT 隧道数量。
func (p *Proxy) Tunneled() int {
	p.tunnelMu.Lock()
	defer p.tunnelMu.Unlock()
	return p.tunnelCount
}

// noteResult 为每个主机每分钟记录一次首个完成的请求。没有它，
// 运行日志只有失败，导致“EC 正常”和“EC 根本没连到
// 代理”在记录列表为空时看起来一样。每个主机一条，
// 避免繁忙页面刷满有大小上限的日志。
func (p *Proxy) noteResult(rec model.Record, process string, elapsed time.Duration) {
	if rec.Host == "" || rec.Status == 0 {
		return
	}
	now := time.Now()
	key := rec.Host
	if process != "" {
		// EC.exe 与 ECPhone.exe 共用 scrmgw.workec.com。按进程区分，
		// 避免一个正常的客户端把同门兄弟的故障掩盖一分钟。
		key += ":" + process
	}
	p.tunnelMu.Lock()
	if p.resultSeen == nil {
		p.resultSeen = make(map[string]time.Time)
	}
	if last, seen := p.resultSeen[key]; seen && now.Sub(last) < time.Minute {
		p.tunnelMu.Unlock()
		return
	}
	p.resultSeen[key] = now
	p.pruneSeenLocked(now)
	p.tunnelMu.Unlock()

	where := ""
	if process != "" {
		where = "（" + process + "）"
	}
	proto := rec.HTTPVersion
	if proto == "" {
		proto = "HTTP"
	}
	// 耗时测量到上游响应体完整接收为止。
	// 它用来区分源站慢和回传失败：
	// 回传本身由 noteSent 单独报告。
	log.Printf("捕获成功 %s %s → %d（%s，%d B，%s）%s", rec.Method, p.logURL(rec.URL), rec.Status, proto, rec.RespSize, shortDuration(elapsed), where)
}

// noteSent 报告响应体已完整写到客户端一侧。
// go-mitmproxy 在向客户端写入任何内容之前就触发 Response 钩子，
// 所以单凭“捕获成功”无法判断 EC 是否真的收到了
// 响应。成功回传按 主机+进程 节流；回传不完整
// 总是报告，因为那是真正的写回失败。
func (p *Proxy) noteSent(method, rawURL, host, process string, status int, sent, expected int64, bodyless bool, elapsed time.Duration) {
	if host == "" {
		return
	}
	now := time.Now()
	short := !bodyless && expected >= 0 && sent != expected
	if !short {
		key := "sent:" + host + ":" + process
		p.tunnelMu.Lock()
		if p.resultSeen == nil {
			p.resultSeen = make(map[string]time.Time)
		}
		if last, seen := p.resultSeen[key]; seen && now.Sub(last) < time.Minute {
			p.tunnelMu.Unlock()
			return
		}
		p.resultSeen[key] = now
		p.pruneSeenLocked(now)
		p.tunnelMu.Unlock()
	}

	where := ""
	if process != "" {
		where = "（" + process + "）"
	}
	url := p.logURL(rawURL)
	if short {
		log.Printf("响应回传不完整 %s %s → %d，已发送 %d/%d B%s", method, url, status, sent, expected, where)
		return
	}
	size := formatBytes(sent)
	if expected < 0 && !bodyless {
		size += "，分块"
	}
	log.Printf("响应已回传 %s %s → %d（%s，%s）%s", method, url, status, size, shortDuration(elapsed), where)
}

// logURL 在把 URL 写入运行日志前应用配置的查询参数脱敏。
// 记录条目稍后在 finalizeRecord 中脱敏，
// 而这些诊断日志打印得更早。
func (p *Proxy) logURL(rawURL string) string {
	if rawURL == "" || p.opts.Config == nil {
		return rawURL
	}
	cfg := p.opts.Config()
	if cfg.Rules.Redact {
		return redact.Query(rawURL, cfg.RedactKeys)
	}
	return rawURL
}

func (p *Proxy) pruneSeenLocked(now time.Time) {
	if len(p.resultSeen) <= 4096 {
		return
	}
	cutoff := now.Add(-10 * time.Minute)
	for k, at := range p.resultSeen {
		if at.Before(cutoff) {
			delete(p.resultSeen, k)
		}
	}
}

func shortDuration(d time.Duration) string {
	if d < time.Millisecond {
		return "<1ms"
	}
	if d < time.Second {
		return strconv.FormatInt(d.Milliseconds(), 10) + "ms"
	}
	return strconv.FormatFloat(d.Seconds(), 'f', 1, 64) + "s"
}

func formatBytes(n int64) string {
	switch {
	case n < 1024:
		return strconv.FormatInt(n, 10) + " B"
	case n < 1024*1024:
		return strconv.FormatFloat(float64(n)/1024, 'f', 1, 64) + " KB"
	default:
		return strconv.FormatFloat(float64(n)/(1024*1024), 'f', 1, 64) + " MB"
	}
}

// noteWS 在捕获到 WebSocket 建立时写日志。这类流程不经过
// Response，因此没有它，只维持套接字的主机会在日志里
// 完全沉默（EC 的手机插件就是这种）。
func (p *Proxy) noteWS(rec model.Record, process string) {
	if rec.Host == "" {
		return
	}
	now := time.Now()
	key := "ws:" + rec.Host
	p.tunnelMu.Lock()
	if p.resultSeen == nil {
		p.resultSeen = make(map[string]time.Time)
	}
	if last, seen := p.resultSeen[key]; seen && now.Sub(last) < time.Minute {
		p.tunnelMu.Unlock()
		return
	}
	p.resultSeen[key] = now
	p.tunnelMu.Unlock()

	where := ""
	if process != "" {
		where = "（" + process + "）"
	}
	log.Printf("WebSocket 已建立 %s%s", rec.URL, where)
}

// Stop 关闭监听并刷出待处理记录。
func (p *Proxy) Stop() error {
	select {
	case <-p.stop:
	default:
		close(p.stop)
	}
	if p.muxLn != nil {
		_ = p.muxLn.Close()
	}
	err := p.p.Close()
	p.mu.Lock()
	items := make([]model.Record, 0, len(p.pending))
	for _, st := range p.pending {
		if !st.finalized {
			st.finalized = true
			items = append(items, st.rec)
		}
	}
	p.pending = make(map[string]*pending)
	p.mu.Unlock()
	for _, rec := range items {
		p.emit(rec)
	}
	return err
}

// Pending 返回尚未完成的流程数量。
func (p *Proxy) Pending() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, st := range p.pending {
		if !st.finalized {
			n++
		}
	}
	return n
}

func (p *Proxy) sweep() {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-p.stop:
			return
		case now := <-t.C:
			var done []model.Record
			p.mu.Lock()
			for id, st := range p.pending {
				if st.rec.Kind == "ws" {
					continue
				}
				if now.Sub(st.start) > 45*time.Second {
					st.finalized = true
					log.Printf("请求超时 %s %s：45 秒内没有收到响应", st.rec.Method, st.rec.URL)
					done = append(done, st.rec)
					delete(p.pending, id)
				}
			}
			p.mu.Unlock()
			for _, rec := range done {
				p.emit(rec)
			}
		}
	}
}

func (p *Proxy) emit(rec model.Record) {
	if p.opts.OnRecord != nil {
		p.opts.OnRecord(rec)
	}
}

type addon struct {
	mp.BaseAddon
	owner *Proxy
}

// AccessProxyServer 只在请求不是标准代理格式时被调用（例如
// 缺少绝对 URI 的 origin-form 请求）。go-mitmproxy 随后会直接
// 回 400，且默认不写任何日志；这里补一条诊断，写明方法、路径、
// Host 和客户端进程，方便定位把代理端口当源站直连的客户端。
func (a *addon) AccessProxyServer(req *http.Request, res http.ResponseWriter) {
	if req == nil {
		return
	}
	process := ""
	if peer := a.owner.realPeer(req.RemoteAddr); peer != "" {
		process = clientproc.Describe(peer)
	}
	target := req.Host
	if target == "" {
		target = "(空)"
	}
	where := ""
	if process != "" {
		where = "，进程 " + process
	}
	extra := ""
	if up := req.Header.Get("Upgrade"); up != "" {
		extra += "，Upgrade: " + up
	}
	log.Printf("收到非代理格式请求 %s %s %s（Host: %s%s）%s：代理端口不能直接当源站访问，已返回 400 Bad Request",
		req.Method, req.URL.RequestURI(), req.Proto, target, extra, where)
}

func (a *addon) Requestheaders(f *mp.Flow) {
	if f.Request == nil || f.Request.Method == http.MethodConnect {
		// CONNECT 流程只是隧道本身：隧道里的真实请求会在
		// 解密后作为独立流程记录。直通（未解密）的连接
		// 没有任何 HTTP 内容可展示。
		return
	}
	if raw := f.Request.Raw(); raw != nil && raw.ProtoMajor == 2 {
		// go-mitmproxy 默认把下游 HTTP/2 连接的请求绑定到该连接
		// 预连接出的单条上游 tlsConn；上游一旦断开（空闲回收、
		// GOAWAY 或并发写失败），同一条连接上的后续请求无法
		// 重新拨号，只会持续 502。改走共享 http.Transport 后由
		// 标准连接池负责重建，并配合上游幂等重试，浏览器侧连接
		// 不再被单条上游连接的寿命拖垮。
		f.UseSeparateClient = true
	}
	cfg := a.owner.opts.Config()
	rawURL := flowURL(f)
	host := flowHost(f, rawURL)
	path := flowPath(f, rawURL)
	if !rules.Match(cfg.Rules, f.Request.Method, rawURL, host) {
		return
	}
	rec := model.Record{
		UUID:        f.Id.String(),
		Ts:          f.StartTime.UnixMilli(),
		Kind:        "http",
		Method:      f.Request.Method,
		URL:         rawURL,
		Host:        host,
		Path:        path,
		HTTPVersion: f.Request.Proto,
		ReqHeaders:  headerMap(f.Request.Header),
	}
	a.owner.mu.Lock()
	a.owner.pending[rec.UUID] = &pending{rec: rec, start: time.Now()}
	a.owner.mu.Unlock()
	if f.StartTime.IsZero() {
		a.setTs(rec.UUID, time.Now().UnixMilli())
	}
}

func (a *addon) Request(f *mp.Flow) {
	if f.Request == nil {
		return
	}
	body := f.Request.Body
	if dec, err := f.Request.DecodedBody(); err == nil {
		body = dec
	}
	size := int64(len(f.Request.Body))
	ct := f.Request.Header.Get("Content-Type")
	text := string(body)
	a.mutate(f, func(st *pending) {
		st.rec.ReqSize = size
		st.rec.ReqContentType = ct
		st.rec.ReqBody = text
	})
}

func (a *addon) Responseheaders(f *mp.Flow) {
	if f.Response == nil {
		return
	}
	status := f.Response.StatusCode
	headers := headerMap(f.Response.Header)
	ct := f.Response.Header.Get("Content-Type")
	st := a.mutate(f, func(st *pending) {
		st.rec.Status = status
		st.rec.StatusText = http.StatusText(status)
		st.rec.RespHeaders = headers
		st.rec.RespContentType = ct
	})
	if f.Stream {
		a.finalize(f, st, true)
	}
}

func (a *addon) Response(f *mp.Flow) {
	var status int
	var body string
	var size int64
	if f.Response != nil {
		decoded := f.Response.Body
		if dec, err := f.Response.DecodedBody(); err == nil {
			decoded = dec
		}
		status = f.Response.StatusCode
		body = string(decoded)
		size = int64(len(f.Response.Body))
	}
	st := a.mutate(f, func(st *pending) {
		if f.Response == nil {
			return
		}
		st.rec.RespSize = size
		st.rec.RespBody = body
		if st.rec.Status == 0 {
			st.rec.Status = status
			st.rec.StatusText = http.StatusText(status)
		}
	})
	if st != nil {
		_, process := a.peerOf(f)
		a.owner.noteResult(st.rec, process, time.Since(st.start))
		if f.Response != nil && f.Response.BodyReader == nil {
			// go-mitmproxy 对所有钩子跑完后，会用普通的
			// res.Write 写小体积缓冲体，我们没机会看到结果。
			// 把同样的字节移到 BodyReader，就会走它的
			// copyStream 循环，sentBody 因此可以报告回传情况。
			body := f.Response.Body
			f.Response.Body = nil
			f.Response.BodyReader = a.wrapSent(f, bytes.NewReader(body))
		}
	}
	a.finalize(f, st, true)
}

// StreamResponseModifier 包装 go-mitmproxy 即将写给客户端的
// 响应体。此时 Response 钩子已经触发，因此这里是唯一能区分
// “源站回了 200”和“EC 收到了这个
// 200”的地方。被截断的响应体（客户端关闭、写入失败）永远到不了
// EOF，而这正是我们要找的回传失败。
func (a *addon) StreamResponseModifier(f *mp.Flow, r io.Reader) io.Reader {
	if r == nil || f == nil || f.Request == nil || f.Response == nil {
		return r
	}
	cfg := a.owner.opts.Config()
	rawURL := flowURL(f)
	host := flowHost(f, rawURL)
	if !rules.Match(cfg.Rules, f.Request.Method, rawURL, host) {
		return r
	}
	return a.wrapSent(f, r)
}

// wrapSent 统计正在写给客户端的响应体字节数，
// 并在响应体结束时报告回传情况。
func (a *addon) wrapSent(f *mp.Flow, r io.Reader) io.Reader {
	rawURL := flowURL(f)
	host := flowHost(f, rawURL)
	_, process := a.peerOf(f)
	// HEAD、1xx、204 和 304 永远没有响应体；它们的 Content-Length
	// （如果有）描述的是资源本身而非实际写出的内容，拿它来比较
	// 会误报回传不完整。
	bodyless := f.Request.Method == http.MethodHead || f.Response.StatusCode < 200 ||
		f.Response.StatusCode == http.StatusNoContent || f.Response.StatusCode == http.StatusNotModified
	expected := int64(-1)
	if !bodyless {
		if v := f.Response.Header.Get("Content-Length"); v != "" {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
				expected = n
			}
		}
	}
	return &sentBody{
		r:        r,
		owner:    a.owner,
		method:   f.Request.Method,
		url:      rawURL,
		host:     host,
		process:  process,
		status:   f.Response.StatusCode,
		expected: expected,
		bodyless: bodyless,
		start:    time.Now(),
	}
}

// sentBody 统计交给客户端的响应字节数，
// 并在响应体结束时报告计数。
type sentBody struct {
	r        io.Reader
	owner    *Proxy
	method   string
	url      string
	host     string
	process  string
	status   int
	expected int64
	bodyless bool
	start    time.Time
	n        int64
	logged   bool
}

func (b *sentBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.n += int64(n)
	if err == io.EOF && !b.logged {
		b.logged = true
		b.owner.noteSent(b.method, b.url, b.host, b.process, b.status, b.n, b.expected, b.bodyless, time.Since(b.start))
	}
	return n, err
}

func (a *addon) RequestError(f *mp.Flow, err error) {
	msg := err.Error()
	st := a.mutate(f, func(st *pending) { st.rec.Error = msg })
	if st != nil {
		// 只有被捕获的流程会到这里，因此共用代理的
		// 无关应用不会产生日志。看到目标和进程，
		// 才能把 EC 自己的失败和 VS Code 的失败区分开。
		target, process := a.peerOf(f)
		where := ""
		if target != "" {
			where = "（目标 " + target
			if process != "" {
				where += "，进程 " + process
			}
			where += "）"
		}
		note := clientCancelNote(err)
		verb := "请求失败"
		if note != "" {
			verb = "请求未完成"
		}
		log.Printf("%s %s %s: %v%s%s", verb, st.rec.Method, st.rec.URL, err, where, note)
	}
	a.finalize(f, st, true)
}

// clientCancelNote 识别由客户端主动断开导致的错误
// （页面刷新、跳转或取消的请求）。HTTP 客户端会把它们
// 报告得像上游失败，导致一次普通刷新
// 看上去像代理故障。
func clientCancelNote(err error) string {
	if err == nil {
		return ""
	}
	lower := strings.ToLower(err.Error())
	for _, marker := range []string{
		"use of closed network connection",
		"context canceled",
		"client disconnected",
		"connection force closed",
		"wsarecv:",
	} {
		if strings.Contains(lower, marker) {
			return "（客户端已断开，通常是页面刷新或切换，不是上游失败）"
		}
	}
	return ""
}

// peerOf 返回流程客户端连接的 CONNECT 目标及所属进程，
// 未知时返回空。
func (a *addon) peerOf(f *mp.Flow) (string, string) {
	if f == nil || f.ConnContext == nil || f.ConnContext.ClientConn == nil || f.ConnContext.ClientConn.Conn == nil {
		return "", ""
	}
	return a.owner.ConnectPeer(f.ConnContext.ClientConn.Conn.RemoteAddr().String())
}

func (a *addon) WebSocketStart(f *mp.Flow) {
	cfg := a.owner.opts.Config()
	rawURL := websocketURL(f)
	host := flowHost(f, rawURL)
	if !rules.Match(cfg.Rules, "GET", rawURL, host) {
		// 把此流程标记为 ignored，避免 WebSocketMessage/End 又创建它。
		a.owner.mu.Lock()
		a.owner.pending[f.Id.String()] = &pending{finalized: true}
		a.owner.mu.Unlock()
		return
	}
	rec := model.Record{
		UUID: f.Id.String(), Ts: f.StartTime.UnixMilli(), Kind: "ws", Method: "WS",
		URL: rawURL, Host: host, Path: flowPath(f, rawURL), HTTPVersion: "WebSocket",
		ReqHeaders: model.HeaderMap{}, RespHeaders: model.HeaderMap{},
	}
	a.owner.mu.Lock()
	a.owner.pending[rec.UUID] = &pending{rec: rec, start: time.Now()}
	a.owner.mu.Unlock()
	_, process := a.peerOf(f)
	a.owner.noteWS(rec, process)
}

func (a *addon) WebSocketMessage(f *mp.Flow) {
	if f.WebSocket == nil || len(f.WebSocket.Messages) == 0 {
		return
	}
	msg := f.WebSocket.Messages[len(f.WebSocket.Messages)-1]
	wm := model.WSMessage{Ts: msg.Timestamp.UnixMilli(), Size: len(msg.Content), Dir: "client"}
	if !msg.FromClient {
		wm.Dir = "server"
	}
	if msg.Type == 1 {
		text := string(msg.Content)
		if len(text) > 8192 {
			text = text[:8192]
		}
		wm.Text = model.ToValidUTF8(text)
	} else {
		wm.Binary = true
		wm.Text = base64.StdEncoding.EncodeToString(msg.Content)
		if len(wm.Text) > 8192 {
			wm.Text = wm.Text[:8192]
		}
	}
	st := a.mutate(f, func(st *pending) {
		if len(st.rec.WSMessages) < maxWSMessages {
			st.rec.WSMessages = append(st.rec.WSMessages, wm)
		}
		if msg.FromClient {
			st.rec.ReqSize += int64(wm.Size)
		} else {
			st.rec.RespSize += int64(wm.Size)
		}
	})
	// 套接字保持打开期间，让列表行持续增长。
	a.finalize(f, st, false)
}

func (a *addon) WebSocketEnd(f *mp.Flow) {
	a.owner.mu.Lock()
	st := a.owner.pending[f.Id.String()]
	if st != nil && st.finalized {
		// 未匹配的套接字只带 "ignore" 标记。
		delete(a.owner.pending, f.Id.String())
	}
	a.owner.mu.Unlock()
	a.finalize(f, st, true)
}

// mutate 在持锁状态下对 f 的待处理状态执行 fn。
// 流程未被记录或已经定稿时返回 nil。
func (a *addon) mutate(f *mp.Flow, fn func(st *pending)) *pending {
	a.owner.mu.Lock()
	defer a.owner.mu.Unlock()
	st := a.owner.pending[f.Id.String()]
	if st == nil || st.finalized {
		return nil
	}
	fn(st)
	return st
}

func (a *addon) get(f *mp.Flow) *pending {
	a.owner.mu.Lock()
	defer a.owner.mu.Unlock()
	return a.owner.pending[f.Id.String()]
}

func (a *addon) setTs(id string, ts int64) {
	a.owner.mu.Lock()
	defer a.owner.mu.Unlock()
	if st := a.owner.pending[id]; st != nil {
		st.rec.Ts = ts
	}
}

func (a *addon) finalize(f *mp.Flow, st *pending, final bool) {
	if st == nil {
		return
	}
	a.owner.mu.Lock()
	if st.finalized {
		a.owner.mu.Unlock()
		return
	}
	if final {
		st.finalized = true
		delete(a.owner.pending, st.rec.UUID)
	}
	rec := st.rec
	a.owner.mu.Unlock()

	cfg := a.owner.opts.Config()
	rec = finalizeRecord(cfg, rec)
	rec.Partial = !final
	a.owner.emit(rec)
}

func finalizeRecord(cfg config.Config, rec model.Record) model.Record {
	if rec.Ts == 0 {
		rec.Ts = time.Now().UnixMilli()
	}
	if rec.DurationMs == 0 && rec.Kind != "ws" {
		rec.DurationMs = time.Now().UnixMilli() - rec.Ts
	}
	max := cfg.Rules.MaxBodyBytes
	if max <= 0 {
		max = 262144
	}
	if !cfg.Rules.SaveBody {
		rec.ReqBody, rec.RespBody = "", ""
	} else {
		rec.ReqBody = bodyForView(rec.ReqBody, rec.ReqContentType, rec.ReqHeaders)
		rec.RespBody = bodyForView(rec.RespBody, rec.RespContentType, rec.RespHeaders)
		rec.ReqBody = truncate(rec.ReqBody, max)
		rec.RespBody = truncate(rec.RespBody, max)
	}
	if cfg.Rules.Redact {
		beforeBody := rec.ReqBody + rec.RespBody
		beforeURL := rec.URL
		reqHeaders, respHeaders := rec.ReqHeaders, rec.RespHeaders
		rec.ReqBody = redact.Body(rec.ReqBody, rec.ReqContentType, cfg.RedactKeys)
		rec.RespBody = redact.Body(rec.RespBody, rec.RespContentType, cfg.RedactKeys)
		rec.ReqHeaders = redact.Headers(rec.ReqHeaders, cfg.RedactKeys)
		rec.RespHeaders = redact.Headers(rec.RespHeaders, cfg.RedactKeys)
		rec.URL = redact.Query(rec.URL, cfg.RedactKeys)
		rec.Redacted = beforeBody != rec.ReqBody+rec.RespBody ||
			beforeURL != rec.URL ||
			!headerMapsEqual(reqHeaders, rec.ReqHeaders) ||
			!headerMapsEqual(respHeaders, rec.RespHeaders)
	}
	if rec.ReqHeaders == nil {
		rec.ReqHeaders = model.HeaderMap{}
	}
	if rec.RespHeaders == nil {
		rec.RespHeaders = model.HeaderMap{}
	}
	return rec
}

func truncate(s string, max int64) string {
	if int64(len(s)) <= max {
		return s
	}
	cut := int(max)
	for cut > 0 && !utf8Start(s[cut]) {
		cut--
	}
	return s[:cut] + fmt.Sprintf("\n...[截断，共 %d 字节]", len(s))
}

// bodyForView 把原始响应体字节转成界面可显示的字符串。
//
// 响应体以字符串保存，但并非所有响应体都是文本：图片、protobuf
// 和压缩数据都不是合法 UTF-8。IPC 层（encoding/json/v2）
// 拒绝编码非法 UTF-8，一个二进制响应体就会让 GetFlow 失败，
// 详情面板看起来像卡死。这里尝试按 GBK 解码文本（中文服务常见），
// 其余内容标明类型，而不是原样透传字节。
func bodyForView(body, contentType string, headers model.HeaderMap) string {
	if body == "" || utf8.ValidString(body) {
		return body
	}
	if enc := strings.ToLower(strings.TrimSpace(headers["content-encoding"])); enc != "" && enc != "identity" {
		return fmt.Sprintf("[压缩内容 %d 字节，未解码]", len(body))
	}
	if isTextView(contentType) {
		if out, err := simplifiedchinese.GB18030.NewDecoder().Bytes([]byte(body)); err == nil && utf8.Valid(out) {
			return string(out)
		}
	}
	return fmt.Sprintf("[二进制内容 %d 字节，未以文本显示]", len(body))
}

func isTextView(contentType string) bool {
	ct := strings.ToLower(contentType)
	for _, s := range []string{"text", "json", "xml", "javascript", "x-www-form-urlencoded"} {
		if strings.Contains(ct, s) {
			return true
		}
	}
	return false
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

func headerMap(h http.Header) model.HeaderMap {
	out := make(model.HeaderMap, len(h))
	for k, vs := range h {
		out[strings.ToLower(k)] = strings.Join(vs, ", ")
	}
	return out
}

func flowURL(f *mp.Flow) string {
	if f.Request == nil {
		return ""
	}
	if f.Request.URL != nil {
		u := *f.Request.URL
		if u.Scheme == "" {
			u.Scheme = "http"
			if f.ConnContext != nil && f.ConnContext.Intercept {
				u.Scheme = "https"
			}
		}
		if u.Host == "" {
			u.Host = f.Request.Header.Get("Host")
		}
		return u.String()
	}
	return ""
}

func flowHost(f *mp.Flow, rawURL string) string {
	if f.Request != nil && f.Request.URL != nil && f.Request.URL.Host != "" {
		return f.Request.URL.Host
	}
	if u, err := url.Parse(rawURL); err == nil && u.Host != "" {
		return u.Host
	}
	return f.Request.Header.Get("Host")
}

func flowPath(f *mp.Flow, rawURL string) string {
	if u, err := url.Parse(rawURL); err == nil {
		p := u.EscapedPath()
		if u.RawQuery != "" {
			p += "?" + u.RawQuery
		}
		return p
	}
	return rawURL
}

func headerMapsEqual(a, b model.HeaderMap) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// websocketURL 推导 WebSocket 流程的 ws:// 或 wss:// 地址。
//
// 明文 ws:// 经代理隧道转发时，go-mitmproxy 交给 WebSocketStart
// 的是 CONNECT 流程，因此拿不到握手的路径。
// 这种情况下仍会记录主机。
func websocketURL(f *mp.Flow) string {
	if f.Request == nil {
		return ""
	}
	if strings.EqualFold(f.Request.Method, "CONNECT") {
		secure := f.ConnContext != nil && f.ConnContext.ClientConn != nil && f.ConnContext.ClientConn.Tls
		scheme := "ws"
		if secure {
			scheme = "wss"
		}
		host := ""
		if f.Request.URL != nil {
			host = f.Request.URL.Host
		}
		if host == "" && f.Request.Raw() != nil {
			host = f.Request.Raw().Host
		}
		return scheme + "://" + host + "/"
	}
	raw := flowURL(f)
	if u, err := url.Parse(raw); err == nil {
		switch strings.ToLower(u.Scheme) {
		case "http", "":
			u.Scheme = "ws"
		case "https":
			u.Scheme = "wss"
		}
		return u.String()
	}
	return raw
}
