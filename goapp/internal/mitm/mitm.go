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

// maxWSMessages bounds the messages kept per socket so a long-lived stream
// cannot grow memory without limit. Sizes still count every message.
const maxWSMessages = 2000

// Options configures the recording MITM proxy.
type Options struct {
	Addr      string
	CaDir     string
	Config    func() config.Config
	OnRecord  func(model.Record)
	OnStatus  func()
	MaxBuffer int64
	// VerifyUpstream checks the origin's certificate. It is off by default so
	// hosts with self-signed or expired certificates still forward.
	VerifyUpstream bool
}

// Proxy wraps go-mitmproxy with rule filtering, redaction and recording.
type Proxy struct {
	opts   Options
	p      *mp.Proxy
	ca     cert.CA
	caPath string

	// Clients that were told only "host:port" often pick their own proxy
	// protocol: some speak HTTP CONNECT, others assume SOCKS5. The public
	// listener (muxAddr) detects which one it is and forwards HTTP traffic to
	// the loopback-only go-mitmproxy listener (innerAddr), so both work on the
	// same port without any client-side configuration.
	muxAddr   string
	innerAddr string
	muxLn     net.Listener

	mu      sync.Mutex
	pending map[string]*pending
	stop    chan struct{}

	// tunnelMu guards the log throttle maps and counters for raw-TCP
	// passthrough and decrypted CONNECTs.
	tunnelMu      sync.Mutex
	tunnelSeen    map[string]time.Time
	tunnelCount   int
	interceptSeen map[string]time.Time
	resultSeen    map[string]time.Time
	socksSeen     map[string]time.Time

	// connectMu maps a client socket ("127.0.0.1:61071") to the CONNECT target
	// it asked for. TLS handshake errors only carry the client address, so this
	// is what lets the log say which host and process actually failed.
	connectMu sync.Mutex
	connectTo map[string]connectPeer
	connectAt map[string]time.Time

	// peerMu maps the loopback address the internal HTTP engine sees to the
	// real client address. Traffic passes through the protocol multiplexer, so
	// without this the process lookup would resolve to Httplog itself.
	peerMu    sync.Mutex
	peerAlias map[string]string
	peerAt    map[string]time.Time
}

// connectPeer is remembered when the CONNECT arrives, while the client socket
// is still open and can be mapped to its owning process.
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

// New creates the proxy and generates (or loads) the CA.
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
	// Only decrypt ports that carry HTTP(S). A CONNECT to any other port is
	// usually a private protocol (IM on 1863, database on 5342, file transfer
	// on 8000). Intercepting those means waiting for a TLS ClientHello that
	// never arrives, so the client sees a dead connection and reports a network
	// error; it also cannot produce a readable HTTP record.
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
	// Windows' certificate import dialog only lists .cer/.crt/.p7b, so a
	// double-clicked .pem opens in a text editor instead of the wizard. Publish
	// a DER copy with the Windows extension as the manual-install fallback.
	_ = os.WriteFile(filepath.Join(p.opts.CaDir, "certs", "ca.cer"), der, 0o644)
	_ = os.WriteFile(filepath.Join(p.opts.CaDir, "ca.cer"), der, 0o644)
	p.caPath = dst
	return nil
}

// CERPath returns the DER-encoded copy of the CA, or "" if it is not ready.
// Windows treats .cer as a certificate while .pem is unknown, so the UI uses
// this path for manual installation.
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

// CAPath returns the PEM certificate path, or "" if the CA is not ready.
func (p *Proxy) CAPath() string {
	if p.caPath == "" {
		return ""
	}
	if _, err := os.Stat(p.caPath); err != nil {
		return ""
	}
	return p.caPath
}

// Start begins listening. go-mitmproxy's Start blocks, so it runs in a
// goroutine and Start waits until the port accepts connections.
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

// waitListening polls addr until something accepts. errCh may be nil, in which
// case only the address is watched.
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

// freeLoopbackAddr reserves an ephemeral port for the internal HTTP engine and
// releases it immediately. The window for another process to take it is tiny
// and a failure surfaces as a normal "listen failed" error. avoid is the public
// port: the same number cannot be bound twice, even on another interface.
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

// handleEntry sniffs the first byte of a new connection. SOCKS5 always starts
// with version 0x05; HTTP requests start with a method letter. Anything else
// is still relayed to the HTTP engine so the existing diagnostics apply.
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
		_ = socks.Serve(c, br, p.innerAddr, socks.Hooks{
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
	p.pipe(c, br, up)
}

// aliasPeer remembers that loopback address <localAddr> is the multiplexer's
// socket for the real client <clientAddr>. recordConnect uses it for the
// process lookup; the CONNECT map itself stays keyed by the loopback address
// because that is what the HTTP engine reports on connection errors.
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

// realPeer returns the client address behind a multiplexer socket.
func (p *Proxy) realPeer(addr string) string {
	p.peerMu.Lock()
	defer p.peerMu.Unlock()
	if real, ok := p.peerAlias[addr]; ok {
		return real
	}
	return addr
}

// pipe relays a client connection to the internal HTTP engine.
func (p *Proxy) pipe(client net.Conn, clientR io.Reader, up net.Conn) {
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
		_, _ = io.Copy(client, up)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

// noteSocks5 explains why a client that only knows "host:port" suddenly works.
// One line per process per minute keeps a retry loop from flooding the log.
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

// shouldIntercept decides whether a CONNECT tunnel is decrypted. Tunnels to a
// port outside MitmPorts are relayed untouched: they are almost always private
// TCP protocols that never send a TLS ClientHello, so a MITM handshake would
// hang until the client times out and the app reports a network failure.
func (p *Proxy) shouldIntercept(req *http.Request) bool {
	if req == nil || p.opts.Config == nil {
		return true
	}
	peer := p.recordConnect(req.RemoteAddr, req.Host)
	ports := p.opts.Config().MitmPorts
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

// noteIntercept records that a CONNECT was decrypted. Without it the runtime
// log is silent for a healthy tunnel: only failures and passthroughs are
// visible, so "the app never reached the proxy" and "it reached the proxy but
// no rule matched" look identical. One line per target/process per minute.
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

// recordConnect remembers which target a client socket asked for. The HTTP
// server gives a CONNECT request the client's address, which is exactly the
// "host" field that go-mitmproxy logs when the TLS handshake later fails.
func (p *Proxy) recordConnect(clientAddr, target string) connectPeer {
	peer := connectPeer{target: target}
	if clientAddr == "" || target == "" {
		return peer
	}
	now := time.Now()
	// Resolve the owning process before taking the lock: it performs two
	// Windows API calls and must not serialize other CONNECTs.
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
	// A busy browser opens many short-lived tunnels. Drop entries older than a
	// few minutes instead of letting the map grow for the whole session.
	cutoff := now.Add(-10 * time.Minute)
	for addr, at := range p.connectAt {
		if at.Before(cutoff) {
			delete(p.connectAt, addr)
			delete(p.connectTo, addr)
		}
	}
	if len(p.connectTo) > 8192 {
		// Something is wrong (or the client keeps sockets open for hours);
		// resetting is cheaper than an unbounded map.
		p.connectTo = make(map[string]connectPeer)
		p.connectAt = make(map[string]time.Time)
	}
	return peer
}

// ConnectTarget returns the CONNECT target last seen for a client address.
func (p *Proxy) ConnectTarget(clientAddr string) string {
	target, _ := p.ConnectPeer(clientAddr)
	return target
}

// ConnectPeer returns the CONNECT target and the owning process of a client
// connection, e.g. ("html.workec.com:443", "Ec.exe pid 1234").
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

// noteTunnel counts passthrough connections and writes at most one log line per
// target per minute, so a busy IM channel cannot flood the runtime log while the
// user still sees which endpoints were skipped and why.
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

// noteSocksDirect reports a SOCKS5 target that is not TLS/HTTP, so it is
// relayed without inspection. Without this line a working IM channel that
// cannot be parsed as HTTP is indistinguishable from a channel that never
// reached the proxy at all.
func (p *Proxy) noteSocksDirect(host string, port int) {
	target := net.JoinHostPort(host, strconv.Itoa(port))
	now := time.Now()
	p.tunnelMu.Lock()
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
	log.Printf("直通（SOCKS5）%s：不是 TLS/HTTP，按原始 TCP 转发，内容不会出现在记录中", target)
}

// Tunneled returns how many CONNECT tunnels were relayed without decryption.
func (p *Proxy) Tunneled() int {
	p.tunnelMu.Lock()
	defer p.tunnelMu.Unlock()
	return p.tunnelCount
}

// noteResult logs the first completed request for a host each minute. Without
// it the runtime log only shows failures, so "EC works" and "EC never reaches
// the proxy" look the same when the capture list is empty. One line per host
// keeps a busy page from flooding the size-capped log.
func (p *Proxy) noteResult(rec model.Record, process string, elapsed time.Duration) {
	if rec.Host == "" || rec.Status == 0 {
		return
	}
	now := time.Now()
	key := rec.Host
	if process != "" {
		// EC.exe and ECPhone.exe share scrmgw.workec.com. Keying by process
		// keeps one healthy client from hiding a broken sibling for a minute.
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
	// The elapsed time is measured until the upstream body has been fully
	// received. It is what tells a slow origin apart from a delivery failure:
	// the delivery itself is reported separately by noteSent.
	log.Printf("捕获成功 %s %s → %d（%s，%d B，%s）%s", rec.Method, p.logURL(rec.URL), rec.Status, proto, rec.RespSize, shortDuration(elapsed), where)
}

// noteSent reports that the response body was read through to the client side
// of the proxy. go-mitmproxy fires the Response hook before it writes anything
// to the client, so "捕获成功" alone cannot tell whether EC actually received
// the answer. Successful deliveries are throttled per host+process; a short
// body is always reported because that is a real write-back failure.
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

// logURL applies the configured query redaction to a URL before it is written
// to the runtime log. Record entries are redacted later in finalizeRecord, but
// these diagnostics are printed earlier.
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

// noteWS logs when a captured WebSocket is established. Those flows never go
// through Response, so without this the log is silent for a host that only
// holds a socket (EC's phone helper behaves like that).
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

// Stop closes the listener and flushes pending records.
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

// Pending reports how many flows have not finalized yet.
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

func (a *addon) Requestheaders(f *mp.Flow) {
	if f.Request == nil || f.Request.Method == http.MethodConnect {
		// A CONNECT flow is only the tunnel: the real requests inside it are
		// recorded as their own flows after decryption. Tunnelled (undecrypted)
		// connections have no HTTP content to show at all.
		return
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
			// go-mitmproxy writes a small buffered body with a plain
			// res.Write after all hooks have run, which gives us no chance to
			// see the result. Moving the same bytes to BodyReader routes them
			// through its copyStream loop, so sentBody can report delivery.
			body := f.Response.Body
			f.Response.Body = nil
			f.Response.BodyReader = a.wrapSent(f, bytes.NewReader(body))
		}
	}
	a.finalize(f, st, true)
}

// StreamResponseModifier wraps the body that go-mitmproxy is about to write to
// the client. The Response hook has already fired by then, so this is the only
// place that can tell "the origin answered 200" apart from "EC received the
// 200". A body that is cut short (client closed, write failed) never reaches
// EOF, which is exactly the delivery failure this is looking for.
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

// wrapSent counts the bytes of a response body that is being written to the
// client and reports delivery when the body ends.
func (a *addon) wrapSent(f *mp.Flow, r io.Reader) io.Reader {
	rawURL := flowURL(f)
	host := flowHost(f, rawURL)
	_, process := a.peerOf(f)
	// HEAD, 1xx, 204 and 304 never carry a body; their Content-Length (when
	// present) describes the resource, not what is written, so comparing it
	// would report a false short write.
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

// sentBody counts the response bytes handed to the client and reports the
// count once the body ends.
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
		// Only captured flows reach here, so this stays quiet for the
		// unrelated apps that share the proxy. Seeing the target and process
		// is what tells EC's own failures apart from VS Code's.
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

// clientCancelNote recognises errors caused by the client dropping the
// connection (a page reload, navigation, or a cancelled fetch). They are
// reported by the HTTP client as if the upstream failed, which made a normal
// reload look like a proxy bug.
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

// peerOf returns the CONNECT target and owning process of the flow's client
// connection, when they are known.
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
		// Mark this flow as ignored so WebSocketMessage/End do not create it.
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
	// Keep the list row growing while the socket is open.
	a.finalize(f, st, false)
}

func (a *addon) WebSocketEnd(f *mp.Flow) {
	a.owner.mu.Lock()
	st := a.owner.pending[f.Id.String()]
	if st != nil && st.finalized {
		// Unmatched sockets only carry the "ignore" marker.
		delete(a.owner.pending, f.Id.String())
	}
	a.owner.mu.Unlock()
	a.finalize(f, st, true)
}

// mutate runs fn on the pending state of f while holding the lock. It returns
// nil when the flow is not recorded or already finalized.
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

// bodyForView turns raw body bytes into a string the UI can show.
//
// Bodies are stored as strings, but not every body is text: images, protobuf
// and compressed payloads are not valid UTF-8. The IPC layer (encoding/json/v2)
// refuses to encode invalid UTF-8, so a single binary body made GetFlow fail
// and the detail panel appear frozen. Decode GBK text (common for Chinese
// services) and label anything else instead of passing the bytes through.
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

// websocketURL derives the ws:// or wss:// URL of a WebSocket flow.
//
// go-mitmproxy hands WebSocketStart the CONNECT flow when a plain ws://
// connection is tunnelled through the proxy, so the path of the handshake is
// not available in that case. The host is still recorded.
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
