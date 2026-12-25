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

// App 持有代理、存储、CA 下载页、SOCKS 监听和系统代理状态。
// 它不依赖界面，因此可以在测试中无头运行。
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

// New 从 cfgPath 加载配置。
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
		Config:      a.Config,
		Snapshot:    a.store.SnapshotArchives,
		Stats:       a.store.ArchiveStats,
		Remove:      a.store.RemoveArchives,
		HistoryPath: filepath.Join(filepath.Dir(cfgPath), "upload-history.jsonl"),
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

// Config 返回当前配置的副本。
func (a *App) Config() config.Config {
	a.cfgMu.Lock()
	defer a.cfgMu.Unlock()
	return a.cfg
}

// ConfigPath 返回 config.json 所在位置。
func (a *App) ConfigPath() string { return a.cfgPath }

// Store 暴露抓包存储。
func (a *App) Store() *store.Store { return a.store }

// Status 返回当前状态快照。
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

// caTrust 报告 CA 是否被操作系统用户证书库信任。结果会短暂缓存，
// 因为界面会轮询 Status，而在 macOS 上每次检查都要启动一个
// `security` 进程。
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

// Start 启动 MITM 代理及可选服务。当配置要求时，
// 系统代理也会指向新的监听地址。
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

// Stop 停止各项服务，先还原系统代理。如果系统代理
// 属于本应用却无法还原，代理会继续运行，
// 以免机器断网。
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

// Restart 应用需要新监听地址的配置变更。当
// 系统代理归本应用时，会在监听重启后重新接管，
// 避免用户被要求授权两次。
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
		// 配置变更在下次启动代理时生效。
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

// SetConfig 合并补丁、保存并按需重启监听。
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

// ReplaceConfig 替换整份配置（如导入设置文件时），
// 并像 SetConfig 一样应用。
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

// StartUploader 启动后台日志上报。
func (a *App) StartUploader() {
	if a.up != nil {
		a.up.Start()
	}
}

// StartWebhook 启动后台 Webhook 推送任务。
func (a *App) StartWebhook() {
	if a.hook != nil {
		a.hook.Start()
	}
}

// WebhookStatus 返回设置页用的推送计数。
func (a *App) WebhookStatus() model.WebhookStatus {
	if a.hook == nil {
		return model.WebhookStatus{}
	}
	return a.hook.Status()
}

// UploadStatus 返回设置页用的上报状态。
func (a *App) UploadStatus() model.UploadStatus {
	if a.up == nil {
		return model.UploadStatus{}
	}
	return a.up.Status()
}

// UploadNow 立即上报本地归档。
func (a *App) UploadNow() model.UploadResult {
	if a.up == nil {
		return model.UploadResult{OK: false, Message: "上报尚未就绪"}
	}
	return a.up.ReportNow()
}

// UploadRecords 返回分页后的上报行为记录，最新在前。
func (a *App) UploadRecords(page, pageSize int) model.UploadRecordsResult {
	if a.up == nil {
		return model.UploadRecordsResult{
			OK:       true,
			Records:  []model.UploadRecord{},
			Page:     1,
			PageSize: pageSize,
		}
	}
	return a.up.RecordsPage(page, pageSize)
}

// ClearUploadRecord 清除单条上报记录。
func (a *App) ClearUploadRecord(id int64) model.UploadClearResult {
	if a.up == nil {
		return model.UploadClearResult{OK: true}
	}
	removed, err := a.up.ClearRecord(id)
	if err != nil {
		return model.UploadClearResult{OK: false, Removed: removed, Message: err.Error()}
	}
	return model.UploadClearResult{OK: true, Removed: removed}
}

// ClearUploadRecords 清除全部上报记录。
func (a *App) ClearUploadRecords() model.UploadClearResult {
	if a.up == nil {
		return model.UploadClearResult{OK: true}
	}
	removed, err := a.up.ClearRecords()
	if err != nil {
		return model.UploadClearResult{OK: false, Removed: removed, Message: err.Error()}
	}
	return model.UploadClearResult{OK: true, Removed: removed}
}

// SetSystemProxy 开启或关闭系统级代理。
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

// RestoreSystemProxyIfNeeded 从崩溃后残留的
// 系统代理中恢复。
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

// Shutdown 还原系统代理并停止所有服务。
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

// logRules 写出当前生效的捕获规则，便于运行日志查看
// 代理按什么过滤。
func logRules(cfg config.Config) {
	r := cfg.Rules
	log.Printf("捕获规则: enabled=%v hosts=%v urlInclude=%v urlExclude=%d项 methods=%v",
		r.Enabled, r.Hosts, r.URLInclude, len(r.URLExclude), r.Methods)
	if len(cfg.MitmPorts) == 0 {
		log.Printf("解密端口: 全部 CONNECT 端口")
	} else {
		log.Printf("解密端口: %v（其余端口按原始 TCP 直通）", cfg.MitmPorts)
	}
	if len(cfg.MitmBypassHosts) > 0 {
		log.Printf("不解密主机: %v（始终按原始 TCP 直通，TLS 端到端）", cfg.MitmBypassHosts)
	}
}

func (a *App) handleRecord(rec model.Record) {
	// 代理在记录前已过滤；这里再检查一次，确保记录列表、
	// 归档和上报保持一致，即使规则在流程
	// 进行期间发生了变化。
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

// InstallCA 信任生成的 CA。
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
		// 安装之前的拒绝记录已不再有参考意义。
		logging.ResetTLSRejects()
	}
	a.caTrustMu.Lock()
	a.caTrustAt = time.Time{}
	a.caTrustMu.Unlock()
	return model.InstallResult{OK: res.OK, Message: res.Message}
}

// Export 把内存中的抓包结果写成 JSONL 或 HAR。
func (a *App) Export(format string) (string, error) {
	if format == "har" {
		return a.store.ExportHAR("")
	}
	return a.store.ExportJSONL("")
}

// NetworkInfo 描述其他设备如何连接到本机。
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

// WaitForCA 阻塞直到 CA 文件存在（或超时）。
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
