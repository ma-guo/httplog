package main

import (
	"embed"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/egoist/mygo"

	"github.com/ma-guo/ec-recorder/internal/app"
	"github.com/ma-guo/ec-recorder/internal/config"
	"github.com/ma-guo/ec-recorder/internal/logging"
	"github.com/ma-guo/ec-recorder/internal/model"
)

//go:embed frontend
var frontendFS embed.FS

var (
	flowEvent    = mygo.NewEvent[model.Summary]("flow:new")
	statusEvent  = mygo.NewEvent[model.Status]("proxy:status")
	clearedEvent = mygo.NewEvent[struct{}]("flows:cleared")
	uploadEvent  = mygo.NewEvent[model.UploadStatus]("upload:status")
	webhookEvent = mygo.NewEvent[model.WebhookStatus]("webhook:status")
)

// Recorder is the service the page calls as Recorder.<Method>.
type Recorder struct {
	app *app.App
}

// ConfigResult is the config payload the UI reads at startup.
type ConfigResult struct {
	Config     config.Config `json:"config"`
	ConfigPath string        `json:"configPath"`
	LogDir     string        `json:"logDir"`
}

func (r *Recorder) configResult(cfg config.Config) ConfigResult {
	return ConfigResult{Config: cfg, ConfigPath: r.app.ConfigPath(), LogDir: config.LogDir()}
}

// SettingsResult is returned by the settings import and export actions.
type SettingsResult struct {
	OK       bool          `json:"ok"`
	Canceled bool          `json:"canceled,omitempty"`
	Path     string        `json:"path,omitempty"`
	Message  string        `json:"message,omitempty"`
	Config   *ConfigResult `json:"config,omitempty"`
}

// GetConfig returns the saved configuration.
func (r *Recorder) GetConfig() ConfigResult {
	return r.configResult(r.app.Config())
}

// SetConfig merges a patch into the configuration and applies it.
func (r *Recorder) SetConfig(patch map[string]any) (ConfigResult, error) {
	cfg, err := r.app.SetConfig(patch)
	return r.configResult(cfg), err
}

// ExportSettings writes the whole configuration to a YAML file.
func (r *Recorder) ExportSettings() SettingsResult {
	cfg := r.app.Config()
	name := fmt.Sprintf("ec-recorder-settings-%s.yaml", time.Now().Format("2006-01-02"))
	path, err := mygo.Dialog.Save(mygo.SaveDialogOptions{
		Title:       "导出设置",
		DefaultPath: filepath.Join(cfg.OutputDir, name),
		Filters:     []mygo.FileFilter{{Name: "YAML 文件", Extensions: []string{"yaml", "yml"}}},
	})
	if err != nil {
		return SettingsResult{OK: false, Message: err.Error()}
	}
	if path == "" {
		return SettingsResult{OK: false, Canceled: true}
	}

	data, err := config.MarshalYAML(cfg)
	if err != nil {
		return SettingsResult{OK: false, Message: err.Error()}
	}
	data = append([]byte("# EC Recorder 设置\n"), data...)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return SettingsResult{OK: false, Message: err.Error()}
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return SettingsResult{OK: false, Message: err.Error()}
	}
	return SettingsResult{OK: true, Path: path}
}

// ImportSettings replaces the configuration with a YAML file's contents and
// applies it immediately.
func (r *Recorder) ImportSettings() SettingsResult {
	paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
		Title:   "导入设置",
		Filters: []mygo.FileFilter{{Name: "YAML 文件", Extensions: []string{"yaml", "yml"}}},
	})
	if err != nil {
		return SettingsResult{OK: false, Message: err.Error()}
	}
	if len(paths) == 0 {
		return SettingsResult{OK: false, Canceled: true}
	}

	data, err := os.ReadFile(paths[0])
	if err != nil {
		return SettingsResult{OK: false, Message: err.Error()}
	}
	cfg, err := config.ParseYAML(data)
	if err != nil {
		return SettingsResult{OK: false, Message: err.Error()}
	}
	// The CA directory is machine-specific and never imported.
	cfg.SslCaDir = r.app.Config().SslCaDir
	cfg, err = r.app.ReplaceConfig(cfg)
	res := SettingsResult{OK: err == nil, Path: paths[0]}
	if err != nil {
		res.Message = err.Error()
		return res
	}
	result := r.configResult(cfg)
	res.Config = &result
	return res
}

// ChooseCADir asks for a new CA directory, moves the existing certificate
// there and restarts the proxy.
func (r *Recorder) ChooseCADir() SettingsResult {
	dirs, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
		Title:             "选择 CA 证书目录",
		Directory:         true,
		CreateDirectories: true,
		DefaultPath:       r.app.Config().SslCaDir,
	})
	if err != nil {
		return SettingsResult{OK: false, Message: err.Error()}
	}
	if len(dirs) == 0 {
		return SettingsResult{OK: false, Canceled: true}
	}
	cfg, err := r.app.SetCADir(dirs[0])
	res := SettingsResult{OK: err == nil, Path: cfg.SslCaDir}
	if err != nil {
		res.OK = false
		res.Message = err.Error()
		return res
	}
	result := r.configResult(cfg)
	res.Config = &result
	return res
}

// StartProxy starts the recording proxy.
func (r *Recorder) StartProxy() (model.Status, error) {
	err := r.app.Start()
	if err != nil {
		log.Printf("启动代理失败: %v", err)
	} else {
		st := r.app.Status()
		log.Printf("代理已启动: %s:%d", st.Host, st.Port)
	}
	return r.app.Status(), err
}

// StopProxy stops the recording proxy and restores the system proxy.
func (r *Recorder) StopProxy() (model.Status, error) {
	err := r.app.Stop()
	if err != nil {
		log.Printf("停止代理失败: %v", err)
	} else {
		log.Printf("代理已停止")
	}
	return r.app.Status(), err
}

// ProxyStatus returns the current status.
func (r *Recorder) ProxyStatus() model.Status {
	return r.app.Status()
}

// SetSystemProxy turns the OS-wide proxy on or off.
func (r *Recorder) SetSystemProxy(on bool) (model.Status, error) {
	err := r.app.SetSystemProxy(on)
	return r.app.Status(), err
}

// InstallCA trusts the generated CA certificate.
func (r *Recorder) InstallCA() model.InstallResult {
	return r.app.InstallCA()
}

// RevealCA shows the CA directory in the file manager.
func (r *Recorder) RevealCA() model.ExportResult {
	dir := r.app.Config().SslCaDir
	if _, err := os.Stat(dir); err != nil {
		return model.ExportResult{OK: false, Message: "CA 目录尚未生成，请先启动代理。"}
	}
	if err := mygo.Shell.OpenPath(dir); err != nil {
		return model.ExportResult{OK: false, Message: err.Error()}
	}
	return model.ExportResult{OK: true, Path: dir}
}

// OpenLogs shows the runtime log directory in the file manager, creating it
// on first use so the button always works.
func (r *Recorder) OpenLogs() model.ExportResult {
	dir := config.LogDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return model.ExportResult{OK: false, Message: err.Error()}
	}
	if err := mygo.Shell.OpenPath(dir); err != nil {
		return model.ExportResult{OK: false, Message: err.Error()}
	}
	return model.ExportResult{OK: true, Path: dir}
}

// SeedMockFlows fills the in-memory list with n synthetic records for
// worst-case list testing. Nothing is written to disk.
func (r *Recorder) SeedMockFlows(n int) model.Stats {
	if n <= 0 {
		n = 100000
	}
	r.app.Store().SeedMock(n)
	return r.app.Store().Stats()
}

// ListFlows returns filtered summaries.
func (r *Recorder) ListFlows(q model.FlowQuery) model.ListResult {
	return r.app.Store().List(q)
}

// GetFlow returns a full record.
func (r *Recorder) GetFlow(id int64) *model.Record {
	return r.app.Store().Get(id)
}

// Stats returns totals for the list footer.
func (r *Recorder) Stats() model.Stats {
	return r.app.Store().Stats()
}

// ClearFlows empties the in-memory list.
func (r *Recorder) ClearFlows() model.ExportResult {
	r.app.Store().Clear()
	return model.ExportResult{OK: true}
}

// ExportFlows writes the capture as JSONL or HAR.
func (r *Recorder) ExportFlows(format string) model.ExportResult {
	path, err := r.app.Export(format)
	if err != nil {
		return model.ExportResult{OK: false, Message: err.Error()}
	}
	return model.ExportResult{OK: true, Path: path}
}

// OpenPath opens a file or directory with the system's default application.
func (r *Recorder) OpenPath(path string) model.ExportResult {
	if path == "" {
		return model.ExportResult{OK: false, Message: "路径为空"}
	}
	if err := mygo.Shell.OpenPath(path); err != nil {
		return model.ExportResult{OK: false, Message: err.Error()}
	}
	return model.ExportResult{OK: true, Path: path}
}

// OpenExternal opens a URL in the default browser.
func (r *Recorder) OpenExternal(url string) model.ExportResult {
	if url == "" {
		return model.ExportResult{OK: false, Message: "URL 为空"}
	}
	if err := mygo.Shell.OpenExternal(url); err != nil {
		return model.ExportResult{OK: false, Message: err.Error()}
	}
	return model.ExportResult{OK: true, Path: url}
}

// NetworkInfo describes how phones and other computers can join.
func (r *Recorder) NetworkInfo() model.NetworkInfo {
	return r.app.NetworkInfo()
}

// UploadStatus returns the log reporting state.
func (r *Recorder) UploadStatus() model.UploadStatus {
	return r.app.UploadStatus()
}

// UploadNow reports the local logs immediately.
func (r *Recorder) UploadNow() model.UploadResult {
	return r.app.UploadNow()
}

// WebhookStatus returns the webhook push counters.
func (r *Recorder) WebhookStatus() model.WebhookStatus {
	return r.app.WebhookStatus()
}

// RestoreSystemProxy recovers from a crash that left the system proxy set.
func (r *Recorder) RestoreSystemProxy() (model.Status, error) {
	err := r.app.RestoreSystemProxyIfNeeded()
	return r.app.Status(), err
}

type session struct {
	*Recorder

	mu        sync.Mutex
	stopped   bool
	quit      atomic.Bool
	forceQuit atomic.Bool
	win       *mygo.Window
	tray      *mygo.Tray
}

// shutdown restores the system proxy and stops everything. A failed restore
// leaves the proxy running so the machine keeps its network; the caller may
// retry.
func (s *session) shutdown() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return nil
	}
	if err := s.app.Shutdown(); err != nil {
		return err
	}
	s.stopped = true
	return nil
}

func main() {
	sub, err := fs.Sub(frontendFS, "frontend")
	if err != nil {
		log.Fatal(err)
	}
	mygo.App.SetName("Httplog")
	mygo.SetFrontend(sub)

	// A second launch hands its command line to the running instance, so two
	// copies never fight over the proxy port or show different settings.
	if !mygo.App.RequestSingleInstanceLock() {
		return
	}

	if err := config.MigrateLegacyDir(); err != nil {
		log.Printf("迁移旧配置目录失败: %v", err)
	}

	logWriter, err := logging.Setup(config.LogDir())
	if err != nil {
		log.Printf("初始化运行日志失败: %v", err)
	} else {
		defer logWriter.Close()
	}
	log.Printf("Httplog 启动 (pid=%d)，配置 %s，日志目录 %s", os.Getpid(), config.DefaultPath(), config.LogDir())

	a, err := app.New(config.DefaultPath())
	if err != nil {
		log.Fatal(err)
	}
	s := &session{Recorder: &Recorder{app: a}}
	mygo.BindAs("Recorder", s.Recorder)
	mygo.App.SetMenu(mygo.NewMenu([]*mygo.MenuItem{
		{Role: mygo.RoleAppMenu},
		{Role: mygo.RoleEditMenu},
		{Role: mygo.RoleViewMenu},
		{Role: mygo.RoleWindowMenu},
	}))

	// Only the window's close button hides to the tray (when the setting asks
	// for it). An explicit quit — Cmd+Q, the Dock menu or the tray's own
	// "退出程序" — always exits, so the Dock icon cannot stay behind.
	mygo.App.OnBeforeQuit(func(e *mygo.QuitEvent) {
		if e.SessionEnding {
			_ = s.shutdown()
			return
		}
		if s.quit.Load() {
			return
		}
		e.PreventDefault()
		log.Printf("收到退出请求，正在还原系统代理并停止服务")
		go func() {
			if err := s.shutdown(); err != nil {
				s.forceQuit.Store(false)
				log.Printf("退出失败，无法还原系统代理: %v", err)
				mygo.Dialog.Error("无法还原系统代理", err.Error()+
					"\n\n为避免断网，代理仍在运行。请重新尝试退出，或在系统设置中手动关闭代理。")
				return
			}
			s.quit.Store(true)
			mygo.App.Quit()
		}()
	})

	// A closed window must not end the process: the tray stays available.
	mygo.App.OnWindowAllClosed(func() {
		if a.Config().QuitKeepsRunning && !s.forceQuit.Load() {
			s.enterBackground()
			return
		}
		mygo.App.Quit()
	})

	mygo.App.WhenReady(func() {
		s.win = mygo.NewWindow(mygo.WindowOptions{
			Title:     "Httplog",
			URL:       "/",
			Width:     600,
			Height:    400,
			MinWidth:  480,
			MinHeight: 320,
		})
		s.win.OnClose(func(e *mygo.CloseEvent) {
			if s.forceQuit.Load() || s.quit.Load() {
				return
			}
			if s.app.Config().QuitKeepsRunning {
				e.PreventDefault()
				s.enterBackground()
				s.win.Hide()
			}
		})

		a.OnRecord = func(rec model.Record) {
			_ = flowEvent.Broadcast(rec.Summary())
		}
		a.OnStatus = func(st model.Status) {
			_ = statusEvent.Broadcast(st)
			s.syncTray(st)
		}
		a.OnClear = func() {
			_ = clearedEvent.Broadcast(struct{}{})
		}
		a.OnUpload = func(st model.UploadStatus) {
			if st.LastAt > 0 && !st.LastOK {
				log.Printf("日志上报失败: %s", st.Message)
			}
			_ = uploadEvent.Broadcast(st)
		}
		a.OnWebhook = func(st model.WebhookStatus) {
			if st.LastAt > 0 && !st.LastOK {
				log.Printf("Webhook 推送失败: %s", st.Message)
			}
			_ = webhookEvent.Broadcast(st)
		}
		s.setupTray()
		a.StartUploader()
		a.StartWebhook()

		go func() {
			if err := a.RestoreSystemProxyIfNeeded(); err != nil {
				log.Printf("恢复上次的系统代理失败: %v", err)
			}
			cfg := a.Config()
			if !cfg.AutoStart {
				return
			}
			if err := a.Start(); err != nil {
				log.Printf("启动代理失败: %v", err)
			}
		}()
	})

	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}
