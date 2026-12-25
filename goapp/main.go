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

// Recorder 是页面以 Recorder.<Method> 形式调用的服务。
type Recorder struct {
	app *app.App
}

// ConfigResult 是界面启动时读取的配置数据。
type ConfigResult struct {
	Config     config.Config `json:"config"`
	ConfigPath string        `json:"configPath"`
	LogDir     string        `json:"logDir"`
}

func (r *Recorder) configResult(cfg config.Config) ConfigResult {
	return ConfigResult{Config: cfg, ConfigPath: r.app.ConfigPath(), LogDir: config.LogDir()}
}

// SettingsResult 是设置导入、导出操作的返回值。
type SettingsResult struct {
	OK       bool          `json:"ok"`
	Canceled bool          `json:"canceled,omitempty"`
	Path     string        `json:"path,omitempty"`
	Message  string        `json:"message,omitempty"`
	Config   *ConfigResult `json:"config,omitempty"`
}

// GetConfig 返回已保存的配置。
func (r *Recorder) GetConfig() ConfigResult {
	return r.configResult(r.app.Config())
}

// SetConfig 把补丁合并进配置并立即应用。
func (r *Recorder) SetConfig(patch map[string]any) (ConfigResult, error) {
	cfg, err := r.app.SetConfig(patch)
	return r.configResult(cfg), err
}

// ExportSettings 把完整配置写入 YAML 文件。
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

// ImportSettings 用 YAML 文件内容替换配置并
// 立即应用。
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
	// CA 目录与机器相关，永不导入。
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

// ChooseCADir 询问新的 CA 目录，把现有证书迁移过去，
// 然后重启代理。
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

// StartProxy 启动录制代理。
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

// StopProxy 停止录制代理并还原系统代理。
func (r *Recorder) StopProxy() (model.Status, error) {
	err := r.app.Stop()
	if err != nil {
		log.Printf("停止代理失败: %v", err)
	} else {
		log.Printf("代理已停止")
	}
	return r.app.Status(), err
}

// ProxyStatus 返回当前状态。
func (r *Recorder) ProxyStatus() model.Status {
	return r.app.Status()
}

// SetSystemProxy 开启或关闭系统级代理。
func (r *Recorder) SetSystemProxy(on bool) (model.Status, error) {
	err := r.app.SetSystemProxy(on)
	return r.app.Status(), err
}

// InstallCA 信任生成的 CA 证书。
func (r *Recorder) InstallCA() model.InstallResult {
	return r.app.InstallCA()
}

// RevealCA 在文件管理器中打开 CA 目录。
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

// OpenLogs 在文件管理器中打开运行日志目录，
// 首次使用时自动创建，确保按钮始终可用。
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

// SeedMockFlows 用 n 条合成记录填充内存列表，用于
// 列表最坏情况测试。不写入磁盘。
func (r *Recorder) SeedMockFlows(n int) model.Stats {
	if n <= 0 {
		n = 100000
	}
	r.app.Store().SeedMock(n)
	return r.app.Store().Stats()
}

// ListFlows 返回过滤后的摘要。
func (r *Recorder) ListFlows(q model.FlowQuery) model.ListResult {
	return r.app.Store().List(q)
}

// GetFlow 返回完整记录。
func (r *Recorder) GetFlow(id int64) *model.Record {
	return r.app.Store().Get(id)
}

// Stats 返回列表底部的统计信息。
func (r *Recorder) Stats() model.Stats {
	return r.app.Store().Stats()
}

// ClearFlows 清空内存列表。
func (r *Recorder) ClearFlows() model.ExportResult {
	r.app.Store().Clear()
	return model.ExportResult{OK: true}
}

// ExportFlows 把抓包结果导出为 JSONL 或 HAR。
func (r *Recorder) ExportFlows(format string) model.ExportResult {
	path, err := r.app.Export(format)
	if err != nil {
		return model.ExportResult{OK: false, Message: err.Error()}
	}
	return model.ExportResult{OK: true, Path: path}
}

// OpenOutputDir 在文件管理器中打开抓包日志（归档）目录，
// 供上报日志记录弹窗查看待上报和已归档文件。
func (r *Recorder) OpenOutputDir() model.ExportResult {
	dir := r.app.Config().OutputDir
	if dir == "" {
		return model.ExportResult{OK: false, Message: "日志文件夹路径为空"}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return model.ExportResult{OK: false, Message: err.Error()}
	}
	return r.OpenPath(dir)
}

// OpenPath 用系统默认程序打开文件或目录。
func (r *Recorder) OpenPath(path string) model.ExportResult {
	if path == "" {
		return model.ExportResult{OK: false, Message: "路径为空"}
	}
	if err := mygo.Shell.OpenPath(path); err != nil {
		return model.ExportResult{OK: false, Message: err.Error()}
	}
	return model.ExportResult{OK: true, Path: path}
}

// OpenExternal 用默认浏览器打开 URL。
func (r *Recorder) OpenExternal(url string) model.ExportResult {
	if url == "" {
		return model.ExportResult{OK: false, Message: "URL 为空"}
	}
	if err := mygo.Shell.OpenExternal(url); err != nil {
		return model.ExportResult{OK: false, Message: err.Error()}
	}
	return model.ExportResult{OK: true, Path: url}
}

// NetworkInfo 描述手机和其他电脑如何接入。
func (r *Recorder) NetworkInfo() model.NetworkInfo {
	return r.app.NetworkInfo()
}

// UploadStatus 返回日志上报状态。
func (r *Recorder) UploadStatus() model.UploadStatus {
	return r.app.UploadStatus()
}

// UploadNow 立即上报本地日志。
func (r *Recorder) UploadNow() model.UploadResult {
	return r.app.UploadNow()
}

// UploadRecords 返回分页后的上报行为记录。
func (r *Recorder) UploadRecords(page, pageSize int) model.UploadRecordsResult {
	return r.app.UploadRecords(page, pageSize)
}

// ClearUploadRecord 清除单条上报记录。
func (r *Recorder) ClearUploadRecord(id int64) model.UploadClearResult {
	return r.app.ClearUploadRecord(id)
}

// ClearUploadRecords 清除全部上报记录。
func (r *Recorder) ClearUploadRecords() model.UploadClearResult {
	return r.app.ClearUploadRecords()
}

// WebhookStatus 返回 Webhook 推送计数器。
func (r *Recorder) WebhookStatus() model.WebhookStatus {
	return r.app.WebhookStatus()
}

// RestoreSystemProxy 从残留系统代理的崩溃中恢复。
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

// shutdown 还原系统代理并停止所有服务。还原失败时
// 会让代理继续运行，以免机器断网；调用方可以
// 重试。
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

	// 第二次启动会把命令行交给已运行的实例，
	// 避免两个实例争抢代理端口或显示不同设置。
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

	// 只有窗口关闭按钮会隐藏到托盘（需要设置开启）；
	// 明确退出（Cmd+Q、Dock 菜单或托盘里的
	// “退出程序”）总会结束进程，避免 Dock 图标残留。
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

	// 关闭窗口不能结束进程：托盘需要继续可用。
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
