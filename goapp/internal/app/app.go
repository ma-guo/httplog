package app

import (
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ma-guo/ec-recorder/internal/caserver"
	"github.com/ma-guo/ec-recorder/internal/config"
	"github.com/ma-guo/ec-recorder/internal/installca"
	"github.com/ma-guo/ec-recorder/internal/logging"
	"github.com/ma-guo/ec-recorder/internal/mitm"
	"github.com/ma-guo/ec-recorder/internal/model"
	"github.com/ma-guo/ec-recorder/internal/rules"
	"github.com/ma-guo/ec-recorder/internal/socks"
	"github.com/ma-guo/ec-recorder/internal/store"
	"github.com/ma-guo/ec-recorder/internal/sysproxy"
	"github.com/ma-guo/ec-recorder/internal/upload"
	"github.com/ma-guo/ec-recorder/internal/webhook"
)

// App owns the proxy, store, CA page, SOCKS listener and system proxy state.
// It has no UI dependency so it can run headless in tests.
type App struct {
	cfgMu   sync.Mutex
	cfg     config.Config
	cfgPath string

	lifeMu  sync.Mutex
	store   *store.Store
	proxy   *mitm.Proxy
	sys     *sysproxy.Manager
	caSrv   *caserver.Server
	socks   *socks.Server
	up      *upload.Server
	hook    *webhook.Sender
	running bool
	lastErr string

	OnRecord  func(model.Record)
	OnStatus  func(model.Status)
	OnUpload  func(model.UploadStatus)
	OnWebhook func(model.WebhookStatus)
	OnClear   func()

	caTrustMu    sync.Mutex
	caTrustPath  string
	caTrusted    bool
	caTrustKnown bool
	caTrustAt    time.Time
}

// New loads configuration from cfgPath.
func New(cfgPath string) (*App, error) {
	if cfgPath == "" {
		cfgPath = config.DefaultPath()
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}
	a := &App{cfg: cfg, cfgPath: cfgPath}
	a.store = store.New(cfg.OutputDir, cfg.MaxRecordsInMemory, func(rec model.Record) {
		if a.OnRecord != nil {
			a.OnRecord(rec)
		}
	})
	a.store.OnClear(func() {
		if a.OnClear != nil {
			a.OnClear()
		}
	})
	a.sys = sysproxy.New(filepath.Join(filepath.Dir(cfgPath), "system-proxy.json"))
	a.up = upload.New(upload.Options{
		Config:   a.Config,
		Snapshot: a.store.SnapshotArchives,
		Stats:    a.store.ArchiveStats,
		Remove:   a.store.RemoveArchives,
		OnStatus: func(st model.UploadStatus) {
			if a.OnUpload != nil {
				a.OnUpload(st)
			}
		},
	})
	a.hook = webhook.New(webhook.Options{
		Config: a.Config,
		OnStatus: func(st model.WebhookStatus) {
			if a.OnWebhook != nil {
				a.OnWebhook(st)
			}
		},
	})
	return a, nil
}

// Config returns a copy of the current configuration.
func (a *App) Config() config.Config {
	a.cfgMu.Lock()
	defer a.cfgMu.Unlock()
	return a.cfg
}

// ConfigPath returns where config.json lives.
func (a *App) ConfigPath() string { return a.cfgPath }

// Store exposes the capture store.
func (a *App) Store() *store.Store { return a.store }

// Status returns the current status snapshot.
func (a *App) Status() model.Status {
	a.cfgMu.Lock()
	cfg := a.cfg
	a.cfgMu.Unlock()

	a.lifeMu.Lock()
	running := a.running
	errMsg := a.lastErr
	proxy := a.proxy
	socksOn := a.socks != nil
	a.lifeMu.Unlock()

	pending := 0
	tunnels := 0
	caPath := ""
	if proxy != nil {
		pending = proxy.Pending()
		tunnels = proxy.Tunneled()
		caPath = proxy.CAPath()
	}
	if caPath == "" {
		p := filepath.Join(cfg.SslCaDir, "certs", "ca.pem")
		if _, err := os.Stat(p); err == nil {
			caPath = p
		}
	}
	caCerPath := ""
	if proxy != nil {
		caCerPath = proxy.CERPath()
	}
	if caCerPath == "" && caPath != "" {
		p := strings.TrimSuffix(caPath, filepath.Ext(caPath)) + ".cer"
		if _, err := os.Stat(p); err == nil {
			caCerPath = p
		}
	}
	st := model.Status{
		Running: running, Port: cfg.Port, Host: cfg.ListenHost,
		CaPath: caPath, CaCerPath: caCerPath, CaReady: caPath != "", Error: errMsg, Pending: pending,
		Tunnels:     tunnels,
		SystemProxy: a.sys.Enabled(), SocksRunning: socksOn, SocksPort: cfg.SocksPort,
		Transparent: cfg.TransparentEnabled, ListenHost: cfg.ListenHost,
		Platform: config.PlatformName(), ConfigPath: a.cfgPath, OutputDir: cfg.OutputDir,
		TLSRejects: logging.TLSRejects(),
	}
	if caPath != "" {
		st.CaTrusted, st.CaTrustKnown = a.caTrust(caPath)
	}
	if running {
		st.InterfaceAddr = firstIPv4()
	}
	if cfg.CaServerEnabled {
		if running {
			st.CaServerURL = fmt.Sprintf("http://127.0.0.1:%d/", cfg.CaServerPort)
			if cfg.ListenHost == "0.0.0.0" && st.InterfaceAddr != "" {
				st.LANURL = fmt.Sprintf("http://%s:%d/", st.InterfaceAddr, cfg.CaServerPort)
				st.CaServerURL = st.LANURL
			}
			st.PACURL = st.CaServerURL + "proxy.pac"
		}
	}
	return st
}

func (a *App) notifyStatus() {
	if a.OnStatus != nil {
		a.OnStatus(a.Status())
	}
}

// caTrust reports whether the CA is trusted by the OS user store. The answer is
// cached briefly because the UI polls Status, and on macOS the check spawns a
// `security` process.
func (a *App) caTrust(caPath string) (bool, bool) {
	a.caTrustMu.Lock()
	defer a.caTrustMu.Unlock()
	if a.caTrustPath == caPath && time.Since(a.caTrustAt) < 30*time.Second {
		return a.caTrusted, a.caTrustKnown
	}
	trusted, known := installca.Trusted(caPath)
	a.caTrustPath, a.caTrusted, a.caTrustKnown, a.caTrustAt = caPath, trusted, known, time.Now()
	return trusted, known
}

// Start starts the MITM proxy and optional services. When the configuration
// asks for it, the system proxy is pointed at the new listener as well.
func (a *App) Start() error {
	a.lifeMu.Lock()
	err := a.startLocked()
	a.lifeMu.Unlock()
	a.notifyStatus()
	if err == nil && a.Config().SystemProxyOnStart && !a.sys.Enabled() {
		err = a.SetSystemProxy(true)
	}
	return err
}

func (a *App) startLocked() error {
	if a.running {
		return nil
	}
	cfg := a.Config()
	logRules(cfg)

	addr := net.JoinHostPort(listenHostForBind(cfg.ListenHost), fmt.Sprint(cfg.Port))
	p, err := mitm.New(mitm.Options{
		Addr:           addr,
		CaDir:          cfg.SslCaDir,
		Config:         a.Config,
		OnRecord:       a.handleRecord,
		VerifyUpstream: cfg.VerifyUpstream,
	})
	if err != nil {
		a.lastErr = err.Error()
		return err
	}
	logging.SetConnTargetResolver(p.ConnectPeer)
	logging.SetCaptureHostFilter(func(host string) bool {
		return rules.HostsMatch(a.Config().Rules, host)
	})
	logging.SetProxyDisplayAddr(addr)
	if err := p.Start(); err != nil {
		logging.SetConnTargetResolver(nil)
		logging.SetCaptureHostFilter(nil)
		a.lastErr = fmt.Sprintf("启动代理失败: %v", err)
		return err
	}
	a.proxy = p
	a.running = true
	a.lastErr = ""
	if ca := p.CAPath(); ca != "" {
		trusted, known := installca.Trusted(ca)
		trust := "未知"
		if known {
			if trusted {
				trust = "是"
			} else {
				trust = "否"
			}
		}
		log.Printf("CA 证书 %s，SHA-1 %s，受信任根证书库=%s", ca, installca.Fingerprint(ca), trust)
	}

	if cfg.CaServerEnabled {
		srv := caserver.New(cfg.ListenHost, cfg.CaServerPort, cfg.Port, p.CAPath)
		if err := srv.Start(); err != nil {
			a.lastErr = fmt.Sprintf("CA 页面启动失败: %v", err)
		} else {
			a.caSrv = srv
		}
	}
	if cfg.SocksEnabled {
		a.startSocksLocked(cfg)
	}
	return nil
}

// Stop stops services, restoring the system proxy first. If the system proxy
// belongs to this app and cannot be restored, the proxy keeps running so the
// machine does not lose connectivity.
func (a *App) Stop() error {
	a.lifeMu.Lock()
	err := a.stopLocked(true)
	a.lifeMu.Unlock()
	a.notifyStatus()
	return err
}

func (a *App) stopLocked(restoreProxy bool) error {
	if restoreProxy && a.sys.Enabled() {
		if err := a.sys.Disable(); err != nil {
			a.lastErr = "还原系统代理失败: " + err.Error()
			return err
		}
	}
	if a.socks != nil {
		a.socks.Stop()
		a.socks = nil
	}
	if a.caSrv != nil {
		a.caSrv.Stop()
		a.caSrv = nil
	}
	if a.proxy != nil {
		_ = a.proxy.Stop()
		a.proxy = nil
	}
	logging.SetConnTargetResolver(nil)
	logging.SetCaptureHostFilter(nil)
	a.running = false
	return nil
}

// Restart applies configuration changes that need a new listener. When the
// system proxy is ours, it is re-applied after the listeners restart so the
// user is not asked for authorization twice.
func (a *App) Restart() error {
	a.lifeMu.Lock()
	err := a.restartLocked()
	a.lifeMu.Unlock()
	a.notifyStatus()
	return err
}

func (a *App) restartLocked() error {
	wasRunning := a.running
	if !wasRunning {
		// Configuration changes apply the next time the proxy starts.
		return nil
	}
	sysOn := a.sys.Enabled()
	if err := a.stopLocked(false); err != nil {
		return err
	}
	if err := a.startLocked(); err != nil {
		return err
	}
	if sysOn {
		cfg := a.Config()
		host := cfg.ListenHost
		if host == "0.0.0.0" || host == "" {
			host = "127.0.0.1"
		}
		if err := a.sys.Enable(host, cfg.Port); err != nil {
			a.lastErr = "重新应用系统代理失败: " + err.Error()
			return err
		}
	}
	return nil
}

// SetConfig merges a patch, saves it and restarts listeners as needed.
func (a *App) SetConfig(patch map[string]any) (config.Config, error) {
	a.cfgMu.Lock()
	old := a.cfg
	merged, err := config.Merge(old, patch)
	a.cfgMu.Unlock()
	if err != nil {
		return old, err
	}
	return a.applyConfig(merged)
}

// ReplaceConfig replaces the whole configuration, as when importing a settings
// file, and applies it like SetConfig.
func (a *App) ReplaceConfig(cfg config.Config) (config.Config, error) {
	return a.applyConfig(cfg)
}

func (a *App) applyConfig(cfg config.Config) (config.Config, error) {
	a.cfgMu.Lock()
	old := a.cfg
	a.cfg = cfg
	a.cfgMu.Unlock()

	if err := config.Save(a.cfgPath, cfg); err != nil {
		return cfg, err
	}
	if !reflect.DeepEqual(old.Rules, cfg.Rules) {
		logRules(cfg)
	}
	a.store.SetOutputDir(cfg.OutputDir)

	needsRestart := old.Port != cfg.Port || old.ListenHost != cfg.ListenHost ||
		old.SocksEnabled != cfg.SocksEnabled || old.SocksPort != cfg.SocksPort ||
		old.CaServerEnabled != cfg.CaServerEnabled || old.CaServerPort != cfg.CaServerPort ||
		old.SslCaDir != cfg.SslCaDir
	var err error
	if needsRestart {
		a.lifeMu.Lock()
		err = a.restartLocked()
		a.lifeMu.Unlock()
	}
	if a.up != nil {
		a.up.Kick()
	}
	a.notifyStatus()
	return cfg, err
}

// StartUploader begins the background log reporter.
func (a *App) StartUploader() {
	if a.up != nil {
		a.up.Start()
	}
}

// StartWebhook begins the background webhook worker.
func (a *App) StartWebhook() {
	if a.hook != nil {
		a.hook.Start()
	}
}

// WebhookStatus returns the push counters for the settings page.
func (a *App) WebhookStatus() model.WebhookStatus {
	if a.hook == nil {
		return model.WebhookStatus{}
	}
	return a.hook.Status()
}

// UploadStatus returns the reporting state for the settings page.
func (a *App) UploadStatus() model.UploadStatus {
	if a.up == nil {
		return model.UploadStatus{}
	}
	return a.up.Status()
}

// UploadNow reports the local archives immediately.
func (a *App) UploadNow() model.UploadResult {
	if a.up == nil {
		return model.UploadResult{OK: false, Message: "上报尚未就绪"}
	}
	return a.up.ReportNow()
}

// SetSystemProxy turns the OS-wide proxy on or off.
func (a *App) SetSystemProxy(on bool) error {
	if on {
		a.lifeMu.Lock()
		if !a.running {
			a.lifeMu.Unlock()
			return fmt.Errorf("请先启动代理")
		}
		host := a.Config().ListenHost
		if host == "0.0.0.0" || host == "" {
			host = "127.0.0.1"
		}
		port := a.Config().Port
		a.lifeMu.Unlock()
		if err := a.sys.Enable(host, port); err != nil {
			a.notifyStatus()
			return err
		}
	} else {
		if err := a.sys.Disable(); err != nil {
			a.notifyStatus()
			return err
		}
	}
	a.notifyStatus()
	return nil
}

// RestoreSystemProxyIfNeeded recovers from a crash that left the system proxy
// pointing at us.
func (a *App) RestoreSystemProxyIfNeeded() error {
	err := a.sys.RestoreIfNeeded()
	if err != nil {
		a.lifeMu.Lock()
		a.lastErr = "恢复上次的系统代理失败: " + err.Error()
		a.lifeMu.Unlock()
	}
	a.notifyStatus()
	return err
}

// Shutdown restores the system proxy and stops everything.
func (a *App) Shutdown() error {
	a.lifeMu.Lock()
	err := a.stopLocked(true)
	a.lifeMu.Unlock()
	if a.up != nil {
		a.up.Stop()
	}
	if a.hook != nil {
		a.hook.Stop()
	}
	if err == nil {
		a.store.Close()
	}
	a.notifyStatus()
	return err
}

func (a *App) startSocksLocked(cfg config.Config) {
	host := listenHostForBind(cfg.ListenHost)
	addr := net.JoinHostPort(host, fmt.Sprint(cfg.SocksPort))
	proxyHost := "127.0.0.1"
	if cfg.ListenHost != "0.0.0.0" && cfg.ListenHost != "" {
		proxyHost = cfg.ListenHost
	}
	s := socks.New(addr, net.JoinHostPort(proxyHost, fmt.Sprint(cfg.Port)))
	if err := s.Start(); err != nil {
		a.lastErr = fmt.Sprintf("SOCKS5 启动失败: %v", err)
		return
	}
	a.socks = s
}

// logRules writes the effective capture rules, so the runtime log shows what
// the proxy is filtering by.
func logRules(cfg config.Config) {
	r := cfg.Rules
	log.Printf("捕获规则: enabled=%v hosts=%v urlInclude=%v urlExclude=%d项 methods=%v",
		r.Enabled, r.Hosts, r.URLInclude, len(r.URLExclude), r.Methods)
	if len(cfg.MitmPorts) == 0 {
		log.Printf("解密端口: 全部 CONNECT 端口")
	} else {
		log.Printf("解密端口: %v（其余端口按原始 TCP 直通）", cfg.MitmPorts)
	}
}

func (a *App) handleRecord(rec model.Record) {
	// The proxy filters before recording; re-checking here keeps the list,
	// archives and uploads consistent even when the rules changed while a
	// flow was in flight.
	method := rec.Method
	if strings.EqualFold(method, "WS") {
		method = "GET"
	}
	if !rules.Match(a.Config().Rules, method, rec.URL, rec.Host) {
		return
	}
	a.store.Add(rec)
	if a.hook != nil {
		a.hook.Send(rec)
	}
}

// InstallCA trusts the generated CA.
func (a *App) InstallCA() model.InstallResult {
	a.lifeMu.Lock()
	proxy := a.proxy
	a.lifeMu.Unlock()
	caPath := ""
	if proxy != nil {
		caPath = proxy.CAPath()
	}
	if caPath == "" {
		caPath = filepath.Join(a.Config().SslCaDir, "certs", "ca.pem")
		if _, err := os.Stat(caPath); err != nil {
			caPath = ""
		}
	}
	res := installca.Install(caPath)
	if res.OK {
		// Rejections seen before the install are no longer actionable.
		logging.ResetTLSRejects()
	}
	a.caTrustMu.Lock()
	a.caTrustAt = time.Time{}
	a.caTrustMu.Unlock()
	return model.InstallResult{OK: res.OK, Message: res.Message}
}

// Export writes the in-memory capture to JSONL or HAR.
func (a *App) Export(format string) (string, error) {
	if format == "har" {
		return a.store.ExportHAR("")
	}
	return a.store.ExportJSONL("")
}

// NetworkInfo describes how other devices reach this machine.
func (a *App) NetworkInfo() model.NetworkInfo {
	cfg := a.Config()
	ips := localIPv4s()
	proxyAddr := net.JoinHostPort(firstIPv4(), fmt.Sprint(cfg.Port))
	if cfg.ListenHost != "0.0.0.0" {
		proxyAddr = net.JoinHostPort("127.0.0.1", fmt.Sprint(cfg.Port))
	}
	caURL := fmt.Sprintf("http://%s:%d/", firstIPv4(), cfg.CaServerPort)
	if cfg.ListenHost != "0.0.0.0" {
		caURL = fmt.Sprintf("http://127.0.0.1:%d/", cfg.CaServerPort)
	}
	return model.NetworkInfo{
		LocalIPs:     ips,
		ProxyAddress: proxyAddr,
		CaServerURL:  caURL,
		PACURL:       caURL + "proxy.pac",
		SocksAddress: net.JoinHostPort(firstIPv4(), fmt.Sprint(cfg.SocksPort)),
	}
}

func listenHostForBind(h string) string {
	if h == "" {
		return "127.0.0.1"
	}
	return h
}

func firstIPv4() string {
	ips := localIPv4s()
	if len(ips) > 0 {
		return ips[0]
	}
	return "127.0.0.1"
}

func localIPv4s() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() || ip.To4() == nil {
				continue
			}
			out = append(out, ip.String())
		}
	}
	sort.Strings(out)
	return out
}

// WaitForCA blocks until the CA file exists (or the timeout expires).
func (a *App) WaitForCA(timeout time.Duration) string {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if a.proxy != nil {
			if p := a.proxy.CAPath(); p != "" {
				return p
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return ""
}
