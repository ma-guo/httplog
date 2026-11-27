package mitm

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/lqqyt2423/go-mitmproxy/cert"
	mp "github.com/lqqyt2423/go-mitmproxy/proxy"

	"github.com/ma-guo/ec-recorder/internal/config"
	"github.com/ma-guo/ec-recorder/internal/model"
	"github.com/ma-guo/ec-recorder/internal/redact"
	"github.com/ma-guo/ec-recorder/internal/rules"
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

	mu      sync.Mutex
	pending map[string]*pending
	stop    chan struct{}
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
	px := &Proxy{opts: opts, ca: ca, pending: make(map[string]*pending), stop: make(chan struct{})}

	mpProxy, err := mp.NewProxy(&mp.Options{
		Addr:              opts.Addr,
		CaRootPath:        opts.CaDir,
		NewCaFunc:         func() (cert.CA, error) { return ca, nil },
		StreamLargeBodies: opts.MaxBuffer,
		SslInsecure:       !opts.VerifyUpstream,
	})
	if err != nil {
		return nil, err
	}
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
	p.caPath = dst
	return nil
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

	deadline := time.Now().Add(5 * time.Second)
	for {
		select {
		case err := <-errCh:
			if err != nil {
				return fmt.Errorf("监听 %s 失败: %w", p.opts.Addr, err)
			}
			return fmt.Errorf("代理意外退出")
		default:
		}
		conn, err := net.DialTimeout("tcp", dialAddr(p.opts.Addr), 150*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("监听 %s 超时", p.opts.Addr)
		}
		time.Sleep(20 * time.Millisecond)
	}
	go p.sweep()
	return nil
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

// Stop closes the listener and flushes pending records.
func (p *Proxy) Stop() error {
	select {
	case <-p.stop:
	default:
		close(p.stop)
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
	a.finalize(f, st, true)
}

func (a *addon) RequestError(f *mp.Flow, err error) {
	msg := err.Error()
	st := a.mutate(f, func(st *pending) { st.rec.Error = msg })
	a.finalize(f, st, true)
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
		wm.Text = text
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
