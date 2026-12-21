// upload 包把 JSONL 归档上报到远程收集端。它按定时器
// 运行，本地日志超过大小阈值时也会立即触发，
// 并且只有收集端接受后才删除已上传文件。
package upload

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ma-guo/ec-recorder/internal/bearer"
	"github.com/ma-guo/ec-recorder/internal/config"
	"github.com/ma-guo/ec-recorder/internal/model"
)

const (
	// tickInterval 是上报器检查本地日志的间隔。它是
	// 轮询间隔，不是配置的上报周期。
	tickInterval = 15 * time.Second
	// defaultRequestTimeout 在配置未设置 timeoutSeconds 时生效。
	// 一次上报可能包含大量积压，因此要容忍慢速上行。
	defaultRequestTimeout = 300 * time.Second
	// singleUploadThreshold 用于隔离大归档：超过它的文件
	// 单独 POST，避免一个慢文件拖住其余积压。
	singleUploadThreshold = 1 << 20 // 1 MiB
	userAgent             = "httplog/0.1.4"
)

// Options 把上报器接到抓包存储。
type Options struct {
	// Config 返回实时配置，配置变更无需重启即可生效。
	Config func() config.Config
	// Snapshot 刷新并关闭当前归档，然后列出所有日志文件。
	Snapshot func() ([]string, int64, error)
	// Stats 报告等待上报的文件数和字节数。
	Stats func() (int, int64)
	// Remove 删除已成功上报的文件。
	Remove func([]string) error
	// 上报状态变化时调用 OnStatus。
	OnStatus func(model.UploadStatus)
}

// Server 是日志上报器。
type Server struct {
	opts   Options
	client *http.Client

	mu      sync.Mutex
	last    model.UploadStatus
	lastRun time.Time
	started bool

	reportMu sync.Mutex
	kick     chan struct{}
	stop     chan struct{}
}

// New 创建上报器。调用 Start 开始后台循环。
func New(opts Options) *Server {
	return &Server{
		opts:   opts,
		client: &http.Client{},
		kick:   make(chan struct{}, 1),
		stop:   make(chan struct{}),
	}
}

// Start 开始轮询归档。
func (s *Server) Start() {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return
	}
	s.started = true
	s.lastRun = time.Now()
	s.mu.Unlock()
	go s.loop()
}

// Stop 结束后台循环，不改动日志。
func (s *Server) Stop() {
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()
		return
	}
	s.started = false
	close(s.stop)
	s.mu.Unlock()
}

// Kick 立即重新评估条件，例如设置页保存了新的
// 上报地址之后。
func (s *Server) Kick() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

func (s *Server) loop() {
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-s.kick:
		case <-ticker.C:
		}
		s.maybeReport()
	}
}

func (s *Server) maybeReport() {
	cfg := s.opts.Config().Upload
	if !cfg.Enabled || strings.TrimSpace(cfg.URL) == "" {
		return
	}
	if cfg.Methods != nil && len(cfg.Methods) == 0 {
		return
	}
	if s.opts.Stats == nil || s.opts.Snapshot == nil {
		return
	}
	files, bytes := s.opts.Stats()
	if files == 0 {
		return
	}
	s.mu.Lock()
	lastRun := s.lastRun
	s.mu.Unlock()

	interval := time.Duration(cfg.IntervalMinutes) * time.Minute
	sizeLimit := int64(cfg.SizeMB) << 20
	if time.Since(lastRun) < interval && bytes < sizeLimit {
		return
	}
	s.report(cfg)
}

// report 上传当前归档，成功后删除。
func (s *Server) report(cfg config.Upload) model.UploadResult {
	s.reportMu.Lock()
	defer s.reportMu.Unlock()

	s.mu.Lock()
	s.lastRun = time.Now()
	s.mu.Unlock()

	files, bytes, err := s.opts.Snapshot()
	if err != nil {
		return s.finish(model.UploadResult{OK: false, Message: fmt.Sprintf("读取日志失败: %v", err)}, model.UploadStatus{})
	}
	if len(files) == 0 {
		s.publish()
		return model.UploadResult{OK: true, Message: "没有待上报的日志"}
	}

	var sentFiles int
	var sentBytes int64
	var skippedFiles int
	for _, batch := range makeBatches(files) {
		res, err := s.post(batch.files, cfg)
		if err != nil {
			if sentFiles == 0 {
				return s.finish(model.UploadResult{OK: false, Files: len(files), Bytes: bytes, Message: err.Error()},
					model.UploadStatus{LastFiles: len(files), LastBytes: bytes})
			}
			return s.finish(model.UploadResult{
				OK:      false,
				Files:   sentFiles,
				Bytes:   sentBytes,
				Message: fmt.Sprintf("已上报 %d 个文件，后续失败: %v", sentFiles, err),
			}, model.UploadStatus{LastFiles: sentFiles, LastBytes: sentBytes})
		}
		if err := s.opts.Remove(batch.files); err != nil {
			return s.finish(model.UploadResult{
				OK:      false,
				Files:   sentFiles,
				Bytes:   sentBytes,
				Message: fmt.Sprintf("已上报 %d 个文件，但删除本地日志失败: %v", sentFiles, err),
			}, model.UploadStatus{LastFiles: sentFiles, LastBytes: sentBytes})
		}
		sentFiles += res.files
		sentBytes += res.bytes
		skippedFiles += res.skipped
	}

	msg := ""
	if sentFiles == 0 {
		msg = fmt.Sprintf("没有符合所选请求方法的日志，已清理 %d 个本地归档", skippedFiles)
	}
	return s.finish(model.UploadResult{OK: true, Files: sentFiles, Bytes: sentBytes, Message: msg},
		model.UploadStatus{LastFiles: sentFiles, LastBytes: sentBytes})
}

func (s *Server) finish(res model.UploadResult, st model.UploadStatus) model.UploadResult {
	cfg := s.opts.Config().Upload
	s.mu.Lock()
	s.last = model.UploadStatus{
		Enabled:   cfg.Enabled,
		URL:       cfg.URL,
		LastAt:    time.Now().UnixMilli(),
		LastOK:    res.OK,
		LastFiles: st.LastFiles,
		LastBytes: st.LastBytes,
		Message:   res.Message,
	}
	s.mu.Unlock()
	s.publish()
	return res
}

func (s *Server) publish() {
	if s.opts.OnStatus == nil {
		return
	}
	s.opts.OnStatus(s.Status())
}

// Status 返回当前上报状态快照以及仍在等待的内容。
func (s *Server) Status() model.UploadStatus {
	cfg := s.opts.Config().Upload
	st := model.UploadStatus{Enabled: cfg.Enabled, URL: cfg.URL}
	s.mu.Lock()
	last := s.last
	s.mu.Unlock()
	if last.LastAt > 0 {
		st.LastAt = last.LastAt
		st.LastOK = last.LastOK
		st.LastFiles = last.LastFiles
		st.LastBytes = last.LastBytes
		st.Message = last.Message
	}
	if s.opts.Stats != nil {
		st.PendingFiles, st.PendingBytes = s.opts.Stats()
	}
	return st
}

// ReportNow 立即上传归档，忽略定时计划。
func (s *Server) ReportNow() model.UploadResult {
	cfg := s.opts.Config().Upload
	if strings.TrimSpace(cfg.URL) == "" {
		return model.UploadResult{OK: false, Message: "请先填写上报地址"}
	}
	if cfg.Methods != nil && len(cfg.Methods) == 0 {
		return model.UploadResult{OK: false, Message: "未选择任何要上报的请求方法"}
	}
	return s.report(cfg)
}

// postResult 描述一次 POST 实际发送的内容；skipped 是过滤后
// 没有任何符合方法记录、因而不上传的归档数。
type postResult struct {
	files   int
	bytes   int64
	skipped int
}

func (s *Server) post(files []string, cfg config.Upload) (postResult, error) {
	allowed := uploadMethodSet(cfg.Methods)
	includePaths := uploadPathPatterns(cfg.IncludePaths)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	var res postResult
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			return res, fmt.Errorf("读取 %s 失败: %w", filepath.Base(name), err)
		}
		if allowed != nil || len(includePaths) > 0 {
			data = filterArchiveLines(data, allowed, includePaths)
		}
		if len(data) == 0 {
			res.skipped++
			continue
		}
		part, err := mw.CreateFormFile("files", filepath.Base(name))
		if err != nil {
			return res, err
		}
		if _, err := part.Write(data); err != nil {
			return res, err
		}
		res.files++
		res.bytes += int64(len(data))
	}
	if res.files == 0 {
		return res, nil
	}
	if err := mw.Close(); err != nil {
		return res, err
	}

	req, err := http.NewRequest(http.MethodPost, cfg.URL, &buf)
	if err != nil {
		return res, fmt.Errorf("上报地址无效: %w", err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("User-Agent", userAgent)
	if strings.TrimSpace(cfg.Token) != "" {
		req.Header.Set("Authorization", bearer.Header(cfg.Token))
	}

	timeout := requestTimeout(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	resp, err := s.client.Do(req.WithContext(ctx))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return res, fmt.Errorf("上报请求超时（%d 秒）: %w", int(timeout/time.Second), err)
		}
		return res, fmt.Errorf("上报请求失败: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if ok, reason := successResponse(resp.StatusCode, body); !ok {
		return res, fmt.Errorf("上报未被确认（本地日志已保留）: %s", reason)
	}
	return res, nil
}

// uploadMethodSet 把配置的方法列表转成大写集合。nil 表示旧配置
// 未设置 methods 字段，按“不过滤”处理；显式空列表返回空集合。
func uploadMethodSet(methods []string) map[string]bool {
	if methods == nil {
		return nil
	}
	set := make(map[string]bool, len(methods))
	for _, m := range methods {
		m = strings.ToUpper(strings.TrimSpace(m))
		if m != "" {
			set[m] = true
		}
	}
	return set
}

// uploadPathPatterns 清理“包含路径”列表：去掉空白与空行。
func uploadPathPatterns(paths []string) []string {
	var out []string
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// filterArchiveLines 只保留 method 在 allowed 中（allowed 为 nil
// 表示不限制方法）且路径包含 includePaths 任一项（为空表示不限制
// 路径）的 JSONL 行；无法解析或未命中的行会被丢弃，确保它们不
// 离开本机。
func filterArchiveLines(data []byte, allowed map[string]bool, includePaths []string) []byte {
	out := make([]byte, 0, len(data))
	for len(data) > 0 {
		line := data
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			data = nil
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var meta struct {
			Method string `json:"method"`
			Path   string `json:"path"`
			URL    string `json:"url"`
		}
		if err := json.Unmarshal(line, &meta); err != nil {
			continue
		}
		if allowed != nil && !allowed[strings.ToUpper(strings.TrimSpace(meta.Method))] {
			continue
		}
		if len(includePaths) > 0 && !pathContainsAny(meta.Path, meta.URL, includePaths) {
			continue
		}
		out = append(out, line...)
		out = append(out, '\n')
	}
	return out
}

// pathContainsAny 判断记录路径是否包含任一配置路径。记录缺少
// path 字段时退回到从 URL 解析路径；包含匹配不区分前缀位置，
// 配置 B 时 ABC 也匹配。
func pathContainsAny(recordPath, rawURL string, patterns []string) bool {
	target := strings.TrimSpace(recordPath)
	if target == "" {
		if u, err := url.Parse(rawURL); err == nil && u.Path != "" {
			target = u.EscapedPath()
			if u.RawQuery != "" {
				target += "?" + u.RawQuery
			}
		} else {
			target = rawURL
		}
	}
	for _, p := range patterns {
		if p != "" && strings.Contains(target, p) {
			return true
		}
	}
	return false
}

// uploadBatch 是一次 POST：要么是超过
// singleUploadThreshold 的单个归档，要么是一组较小的归档。
type uploadBatch struct {
	files []string
	bytes int64
}

// makeBatches 把小归档合并成批，但每个大于 1 MiB 的
// 归档单独发送，避免慢上传阻塞无关文件。
func makeBatches(files []string) []uploadBatch {
	var (
		small      []string
		smallBytes int64
		large      []uploadBatch
	)
	for _, name := range files {
		info, err := os.Stat(name)
		if err != nil {
			// 报告该文件的读取错误，但不阻塞其他文件。
			large = append(large, uploadBatch{files: []string{name}})
			continue
		}
		if info.Size() > singleUploadThreshold {
			large = append(large, uploadBatch{files: []string{name}, bytes: info.Size()})
			continue
		}
		small = append(small, name)
		smallBytes += info.Size()
	}
	var batches []uploadBatch
	if len(small) > 0 {
		batches = append(batches, uploadBatch{files: small, bytes: smallBytes})
	}
	return append(batches, large...)
}

// requestTimeout 返回配置的单次上报超时，
// 未设置或无效时回落到默认值。
func requestTimeout(cfg config.Upload) time.Duration {
	seconds := cfg.TimeoutSeconds
	if seconds <= 0 {
		seconds = int(defaultRequestTimeout / time.Second)
	}
	return time.Duration(seconds) * time.Second
}

// successResponse 报告收集端是否确认收到。只有
// 端点返回字面量 "success" 字符串时（整个响应体，
// 或 JSON "success" 字段的值），才删除本地日志。其他
// 任何响应都保留文件，避免被拒绝或丢失的上传造成
// 数据丢失。
//
// 接受：  success        {"success":"success"}
// 拒绝：  {"ok":true}    {"success":true}    {"code":200}    <html>…
func successResponse(status int, body []byte) (bool, string) {
	if status == http.StatusRequestEntityTooLarge {
		return false, "HTTP 413（请求体过大，检查反向代理 client_max_body_size）"
	}
	if status < 200 || status >= 300 {
		return false, fmt.Sprintf("HTTP %d", status)
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return false, "响应为空"
	}
	if isSuccessString(trimmed) {
		return true, ""
	}
	var obj map[string]any
	if err := json.Unmarshal(body, &obj); err != nil {
		return false, "响应未返回 success: " + snippet(trimmed)
	}
	v, ok := obj["success"]
	if !ok {
		return false, "响应缺少 success 字段"
	}
	s, ok := v.(string)
	if ok && isSuccessString(s) {
		return true, ""
	}
	return false, fmt.Sprintf("success=%v", v)
}

func isSuccessString(s string) bool {
	s = strings.Trim(strings.TrimSpace(s), `"`)
	return strings.EqualFold(s, "success")
}

func snippet(s string) string {
	if len(s) > 160 {
		return s[:160] + "…"
	}
	return s
}
