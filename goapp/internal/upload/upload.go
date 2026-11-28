// Package upload reports the JSONL archives to a remote collector. It runs on
// a timer, also fires as soon as the local logs pass a size threshold, and
// deletes the uploaded files only after the collector accepts them.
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
	// tickInterval is how often the reporter checks the local logs. It is a
	// poll interval, not the configured upload cadence.
	tickInterval = 15 * time.Second
	// defaultRequestTimeout applies when the config leaves timeoutSeconds
	// unset. One report may be a large backlog, so allow a slow uplink.
	defaultRequestTimeout = 300 * time.Second
	// singleUploadThreshold isolates big archives: anything larger is sent in
	// its own POST so one slow file cannot hold up the rest of the backlog.
	singleUploadThreshold = 1 << 20 // 1 MiB
	userAgent             = "ec-recorder/0.2.0"
)

// Options wires the reporter to the capture store.
type Options struct {
	// Config returns the live configuration, so changes apply without a restart.
	Config func() config.Config
	// Snapshot flushes and closes the active archive, then lists every log file.
	Snapshot func() ([]string, int64, error)
	// Stats reports how many files and bytes are waiting.
	Stats func() (int, int64)
	// Remove deletes the files that were reported successfully.
	Remove func([]string) error
	// OnStatus is called whenever the reporting state changes.
	OnStatus func(model.UploadStatus)
}

// Server is the log reporter.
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

// New creates a reporter. Call Start to begin the background loop.
func New(opts Options) *Server {
	return &Server{
		opts:   opts,
		client: &http.Client{},
		kick:   make(chan struct{}, 1),
		stop:   make(chan struct{}),
	}
}

// Start begins polling the archives.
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

// Stop ends the background loop. Logs are left untouched.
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

// Kick re-evaluates the conditions right away, for example after the settings
// page saved a new endpoint.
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

// report uploads the current archives and deletes them on success.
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
	for _, batch := range makeBatches(files) {
		if err := s.post(batch.files, cfg); err != nil {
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
		sentFiles += len(batch.files)
		sentBytes += batch.bytes
	}

	return s.finish(model.UploadResult{OK: true, Files: sentFiles, Bytes: sentBytes},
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

// Status returns the current reporting snapshot plus what is still waiting.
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

// ReportNow uploads the archives immediately, ignoring the schedule.
func (s *Server) ReportNow() model.UploadResult {
	cfg := s.opts.Config().Upload
	if strings.TrimSpace(cfg.URL) == "" {
		return model.UploadResult{OK: false, Message: "请先填写上报地址"}
	}
	return s.report(cfg)
}

func (s *Server) post(files []string, cfg config.Upload) error {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			return fmt.Errorf("读取 %s 失败: %w", filepath.Base(name), err)
		}
		part, err := mw.CreateFormFile("files", filepath.Base(name))
		if err != nil {
			return err
		}
		if _, err := part.Write(data); err != nil {
			return err
		}
	}
	if err := mw.Close(); err != nil {
		return err
	}

	req, err := http.NewRequest(http.MethodPost, cfg.URL, &buf)
	if err != nil {
		return fmt.Errorf("上报地址无效: %w", err)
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
			return fmt.Errorf("上报请求超时（%d 秒）: %w", int(timeout/time.Second), err)
		}
		return fmt.Errorf("上报请求失败: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if ok, reason := successResponse(resp.StatusCode, body); !ok {
		return fmt.Errorf("上报未被确认（本地日志已保留）: %s", reason)
	}
	return nil
}

// uploadBatch is one POST: either a single archive above
// singleUploadThreshold or a group of smaller archives.
type uploadBatch struct {
	files []string
	bytes int64
}

// makeBatches groups small archives together but sends every archive larger
// than 1 MiB alone, so a slow upload cannot block unrelated files.
func makeBatches(files []string) []uploadBatch {
	var (
		small      []string
		smallBytes int64
		large      []uploadBatch
	)
	for _, name := range files {
		info, err := os.Stat(name)
		if err != nil {
			// Surface the read error for this file without blocking others.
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

// requestTimeout returns the configured per-report deadline, falling back to
// the default when the option is unset or invalid.
func requestTimeout(cfg config.Upload) time.Duration {
	seconds := cfg.TimeoutSeconds
	if seconds <= 0 {
		seconds = int(defaultRequestTimeout / time.Second)
	}
	return time.Duration(seconds) * time.Second
}

// successResponse reports whether the collector confirmed receipt. Local logs
// are deleted only when the endpoint returns the literal "success" string,
// either as the whole body or as the value of a JSON "success" field. Any
// other response keeps the files so a rejected or lost upload cannot cause
// data loss.
//
// Accepted:   success        {"success":"success"}
// Rejected:   {"ok":true}    {"success":true}    {"code":200}    <html>…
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
