package caserver

import (
	"fmt"
	"html/template"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// Server serves the CA certificate, a PAC file and a small install page so
// phones and other computers can join.
type Server struct {
	port       int
	listenHost string
	proxyPort  int
	caPath     func() string
	srv        *http.Server
	url        string
}

// New creates the server. proxyPort is the HTTP proxy that phones should use.
func New(listenHost string, port, proxyPort int, caPath func() string) *Server {
	return &Server{listenHost: listenHost, port: port, proxyPort: proxyPort, caPath: caPath}
}

// Start begins serving and returns the URL reachable from this machine.
func (s *Server) Start() error {
	host := "127.0.0.1"
	if s.listenHost == "0.0.0.0" || s.listenHost == "::" {
		host = "0.0.0.0"
	}
	addr := net.JoinHostPort(host, fmt.Sprint(s.port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.page)
	mux.HandleFunc("/ca.pem", s.cert)
	mux.HandleFunc("/ca.crt", s.cert)
	mux.HandleFunc("/proxy.pac", s.pac)
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	s.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = s.srv.Serve(ln) }()
	s.url = "http://" + net.JoinHostPort(hostForURL(s.listenHost), fmt.Sprint(s.port)) + "/"
	return nil
}

func hostForURL(h string) string {
	if h == "" || h == "0.0.0.0" || h == "::" {
		return "127.0.0.1"
	}
	return h
}

// URL returns the local install page URL.
func (s *Server) URL() string { return s.url }

// Stop shuts the server down.
func (s *Server) Stop() {
	if s.srv != nil {
		_ = s.srv.Close()
		s.srv = nil
	}
}

func (s *Server) cert(w http.ResponseWriter, _ *http.Request) {
	p := s.caPath()
	if p == "" {
		http.Error(w, "CA 尚未生成", http.StatusNotFound)
		return
	}
	data, err := os.ReadFile(p)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="ec-recorder-ca.pem"`)
	_, _ = w.Write(data)
}

func (s *Server) pac(w http.ResponseWriter, r *http.Request) {
	host := hostForURL(s.listenHost)
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		host = h
	}
	if host == "" {
		host = "127.0.0.1"
	}
	proxy := net.JoinHostPort(host, fmt.Sprint(s.proxyPort))
	w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
	fmt.Fprintf(w, `function FindProxyForURL(url, host) {
  if (isPlainHostName(host) || host == "localhost" || host == "127.0.0.1" || host == "::1") return "DIRECT";
  return "PROXY %s; DIRECT";
}
`, proxy)
}

func (s *Server) page(w http.ResponseWriter, r *http.Request) {
	host := hostForURL(s.listenHost)
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		host = h
	}
	proxyAddr := net.JoinHostPort(host, fmt.Sprint(s.proxyPort))
	caURL := "/ca.pem"
	pacURL := "/proxy.pac"
	data := map[string]any{
		"Proxy": proxyAddr,
		"CA":    caURL,
		"PAC":   pacURL,
		"Host":  host,
		"Port":  s.port,
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = pageTemplate.Execute(w, data)
}

var pageTemplate = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Httplog · 接入本机代理</title>
<style>
body{font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;max-width:720px;margin:40px auto;padding:0 20px;color:#1c1e21}
h1{font-size:22px}code{background:#f2f3f5;padding:2px 6px;border-radius:4px}
.card{border:1px solid #e3e5e8;border-radius:10px;padding:16px 20px;margin:16px 0}
a.btn{display:inline-block;background:#2f6feb;color:#fff;text-decoration:none;padding:9px 16px;border-radius:8px}
ol{padding-left:22px}li{margin:6px 0}.muted{color:#6b7280}
</style></head><body>
<h1>Httplog 接入页</h1>
<p class="muted">当前代理：<code>{{.Proxy}}</code></p>
<div class="card">
  <h2>1. 安装 CA 证书</h2>
  <p><a class="btn" href="{{.CA}}">下载 CA 证书</a></p>
  <p>下载后在系统设置里安装并<b>设为信任</b>。证书只用于解密 HTTPS，请勿外传。</p>
</div>
<div class="card">
  <h2>2. 设置代理</h2>
  <p>Wi-Fi 设置里把 HTTP / HTTPS 代理都指向 <code>{{.Proxy}}</code>，或使用 PAC：<code>http://{{.Host}}:{{.Port}}{{.PAC}}</code></p>
</div>
<div class="card">
  <h2>3. 按平台安装</h2>
  <ol>
    <li><b>iOS</b>：Safari 打开本页下载描述文件 → 设置 → 通用 → VPN 与设备管理 → 安装 → 关于本机 → 证书信任设置 → 打开完全信任。</li>
    <li><b>Android</b>：设置 → 安全 → 加密与凭据 → 安装证书 → CA 证书；Android 7+ 部分 App 仍不信任用户证书。</li>
    <li><b>macOS</b>：双击证书 → 钥匙串访问 → 系统/登录 → 始终信任。</li>
    <li><b>Windows</b>：双击证书 → 安装证书 → 本地计算机 → 受信任的根证书颁发机构。</li>
  </ol>
</div>
<p class="muted">Httplog · 本机 MITM 抓包</p>
</body></html>`))

// ParseHostPort is a small helper for callers that only have a listen host.
func ParseHostPort(hostport string) (string, string) {
	h, p, err := net.SplitHostPort(hostport)
	if err != nil {
		return hostport, ""
	}
	return strings.Trim(h, "[]"), p
}
