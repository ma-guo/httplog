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
	// maxBatchFiles/maxBatchBytes 限制一个并发批次的大小，
	// 让多天的积压日志可以拆成多个 POST 并行上传。
	maxBatchFiles = 16
	maxBatchBytes = 8 << 20 // 8 MiB
	// defaultUploadWorkers 是一次上报中并发的 HTTP POST 数量。
	defaultUploadWorkers = 4
	// uploadRetryDelay 是上报失败后再次尝试的间隔。
	uploadRetryDelay = 10 * time.Second
	// maxUploadRetries 是一次失败后最多自动重试的次数（不含首次上报）。
	maxUploadRetries = 10
	userAgent        = "httplog/0.1.4"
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
	// HistoryPath 是上报行为记录文件（JSONL）。为空时只保存在内存中。
	HistoryPath string
}

// Server 是日志上报器。
type Server struct {
	opts    Options
	client  *http.Client
	history *history

	mu             sync.Mutex
	last           model.UploadStatus
	lastRun        time.Time
	started        bool
	uploading      bool
	uploadingFiles int
	retryCount     int
	retryAt        time.Time
	retryBlocked   bool

	reportMu sync.Mutex

	// schedMu 协调后台上报任务：同一时刻只执行一个上报周期，
	// 手动上报在周期进行中最多排队一次。
	schedMu       sync.Mutex
	active        bool
	pendingManual bool

	kick chan struct{}
	stop chan struct{}
}

// New 创建上报器。调用 Start 开始后台循环。
func New(opts Options) *Server {
	return &Server{
		opts:    opts,
		client:  &http.Client{},
		history: newHistory(opts.HistoryPath),
		kick:    make(chan struct{}, 1),
		stop:    make(chan struct{}),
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
	for {
		wait := tickInterval
		if at := s.retryAtTime(); !at.IsZero() {
			if d := time.Until(at); d < wait {
				if d < 0 {
					if s.scheduleActive() {
						d = tickInterval
					} else {
						d = 0
					}
				}
				wait = d
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-s.stop:
			timer.Stop()
			return
		case <-s.kick:
			timer.Stop()
		case <-timer.C:
		}
		s.maybeReportAsync()
	}
}

func (s *Server) retryAtTime() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.retryAt
}

func (s *Server) scheduleActive() bool {
	s.schedMu.Lock()
	defer s.schedMu.Unlock()
	return s.active
}

func (s *Server) clearRetryState() {
	s.mu.Lock()
	s.retryCount = 0
	s.retryAt = time.Time{}
	s.retryBlocked = false
	s.mu.Unlock()
}

// handleReportOutcome 根据本次上报结果维护失败重试状态：失败后
// 每 10 秒重试一次，最多重试 maxUploadRetries 次；成功或新的
// 正常触发会重置重试计数。
func (s *Server) handleReportOutcome(ok bool) {
	s.mu.Lock()
	if ok {
		s.retryCount = 0
		s.retryAt = time.Time{}
		s.retryBlocked = false
		s.mu.Unlock()
		return
	}
	if s.retryCount < maxUploadRetries {
		s.retryCount++
		s.retryAt = time.Now().Add(uploadRetryDelay)
	} else {
		// 连续重试耗尽：清除待重试时间并阻止大小阈值继续触发，
		// 等下一个正常时间周期或手动上报再开启新的尝试。
		s.retryAt = time.Time{}
		s.retryBlocked = true
	}
	s.mu.Unlock()
	s.Kick()
}

// evaluateReport 检查定时/大小阈值条件；满足时返回当前配置和触发原因。
func (s *Server) evaluateReport() (config.Upload, string, bool) {
	cfg := s.opts.Config().Upload
	if !cfg.Enabled || strings.TrimSpace(cfg.URL) == "" ||
		(cfg.Methods != nil && len(cfg.Methods) == 0) {
		s.clearRetryState()
		return cfg, "", false
	}
	if s.opts.Stats == nil || s.opts.Snapshot == nil {
		return cfg, "", false
	}
	files, bytes := s.opts.Stats()
	now := time.Now()
	s.mu.Lock()
	lastRun := s.lastRun
	retryAt := s.retryAt
	retryBlocked := s.retryBlocked
	s.mu.Unlock()

	if !retryAt.IsZero() {
		if now.Before(retryAt) {
			return cfg, "", false
		}
		if files == 0 {
			// 待重试的日志已不存在，结束本次重试序列。
			s.clearRetryState()
			return cfg, "", false
		}
		return cfg, model.UploadTriggerRetry, true
	}

	interval := time.Duration(cfg.IntervalMinutes) * time.Minute
	sizeLimit := int64(cfg.SizeMB) << 20
	// 定时到点即使没有任何归档也要触发一次，由 report 写入一条
	// “没有待上报的日志”的上报记录并重置倒计时。
	timeDue := interval > 0 && now.Sub(lastRun) >= interval
	sizeDue := files > 0 && bytes >= sizeLimit
	if retryBlocked && !timeDue {
		// 重试耗尽后不再按大小阈值每 15 秒重复触发。
		return cfg, "", false
	}
	if !timeDue && !sizeDue {
		return cfg, "", false
	}
	trigger := model.UploadTriggerInterval
	switch {
	case timeDue && sizeDue:
		trigger = model.UploadTriggerIntervalSize
	case sizeDue:
		trigger = model.UploadTriggerSize
	}
	return cfg, trigger, true
}

// maybeReport 同步执行一次条件检查与上报，供内部测试和需要
// 等待结果的调用方使用。后台循环使用 maybeReportAsync。
func (s *Server) maybeReport() {
	cfg, trigger, ok := s.evaluateReport()
	if !ok {
		return
	}
	s.report(cfg, trigger)
}

// maybeReportAsync 检查条件并在后台异步上报，不阻塞轮询循环。
// 已有上报任务进行时忽略本次自动触发，等任务结束后的下一次轮询再评估。
func (s *Server) maybeReportAsync() {
	_, trigger, ok := s.evaluateReport()
	if !ok {
		return
	}
	s.scheduleAsync(trigger)
}

// scheduleAsync 启动或排队一次后台上报。返回是否立即启动了
// 一个新任务；已有任务进行时，自动触发会被忽略，手动触发最多
// 排队一次，等当前任务结束后再执行。
func (s *Server) scheduleAsync(trigger string) (started bool) {
	s.schedMu.Lock()
	if s.active {
		if trigger == model.UploadTriggerManual {
			s.pendingManual = true
		}
		s.schedMu.Unlock()
		return false
	}
	s.active = true
	s.schedMu.Unlock()
	go s.runScheduled(trigger)
	return true
}

func (s *Server) runScheduled(trigger string) {
	for {
		cfg := s.opts.Config().Upload
		if trigger == model.UploadTriggerManual ||
			(cfg.Enabled && strings.TrimSpace(cfg.URL) != "" &&
				!(cfg.Methods != nil && len(cfg.Methods) == 0)) {
			s.report(cfg, trigger)
		} else if trigger == model.UploadTriggerRetry {
			// 配置在重试排队期间被关闭或清空，结束本次重试序列。
			s.clearRetryState()
		}
		s.schedMu.Lock()
		if s.pendingManual {
			s.pendingManual = false
			trigger = model.UploadTriggerManual
			s.schedMu.Unlock()
			continue
		}
		s.active = false
		s.schedMu.Unlock()
		return
	}
}

type uploadFileResult struct {
	id         int64
	name       string
	size       int64
	sentBytes  int64
	status     string
	ok         bool
	message    string
	durationMs int64
}

type uploadBatchOutcome struct {
	batch     uploadBatch
	res       postResult
	postErr   error
	removeErr error
	at        int64
}

// report 并发上传当前归档，成功后删除。每个本地归档文件都会
// 写入一条独立的上报行为记录：开始上报时先写入「上报中」，
// 完成后再更新为成功或失败并记录耗时。
func (s *Server) report(cfg config.Upload, trigger string) (result model.UploadResult) {
	s.reportMu.Lock()
	defer s.reportMu.Unlock()

	started := time.Now()
	startedAt := started.UnixMilli()
	s.mu.Lock()
	if trigger != model.UploadTriggerRetry {
		// 新的正常触发或手动上报开启一轮新的失败重试序列。
		s.retryCount = 0
		s.retryAt = time.Time{}
		s.retryBlocked = false
	}
	s.lastRun = started
	s.uploading = true
	s.uploadingFiles = 0
	s.mu.Unlock()
	defer func() { s.handleReportOutcome(result.OK) }()
	s.publish()

	files, bytes, err := s.opts.Snapshot()
	if err != nil {
		msg := fmt.Sprintf("读取日志失败: %v", err)
		rec := model.UploadRecord{
			At:              startedAt,
			Trigger:         trigger,
			Status:          model.UploadRecordStateFailed,
			DurationMs:      time.Now().UnixMilli() - startedAt,
			OK:              false,
			Files:           []model.UploadRecordFile{},
			Message:         msg,
			IntervalMinutes: cfg.IntervalMinutes,
			SizeMB:          cfg.SizeMB,
		}
		if s.history != nil {
			s.history.add(rec)
		}
		return s.finishReport(cfg,
			model.UploadResult{OK: false, Message: msg}, model.UploadStatus{})
	}
	if len(files) == 0 {
		// 时间倒计时到点但没有可上报内容时同样写一条上报记录，
		// 让用户能看到本次定时检查的结果。
		if s.history != nil {
			s.history.add(model.UploadRecord{
				At:              startedAt,
				Trigger:         trigger,
				Status:          model.UploadRecordStateSuccess,
				DurationMs:      time.Now().UnixMilli() - startedAt,
				OK:              true,
				Files:           []model.UploadRecordFile{},
				Message:         "没有待上报的日志",
				IntervalMinutes: cfg.IntervalMinutes,
				SizeMB:          cfg.SizeMB,
			})
		}
		return s.finishReport(cfg,
			model.UploadResult{OK: true, Message: "没有待上报的日志"}, model.UploadStatus{})
	}

	results := make([]uploadFileResult, len(files))
	idx := make(map[string]int, len(files))
	for i, name := range files {
		size := int64(0)
		if info, err := os.Stat(name); err == nil {
			size = info.Size()
		}
		idx[name] = i
		results[i] = uploadFileResult{
			name:   filepath.Base(name),
			size:   size,
			status: model.UploadRecordStateUploading,
		}
	}

	// 开始上报即写入「上报中」记录，列表可立即看到进行中的任务。
	initial := make([]model.UploadRecord, 0, len(results))
	order := make([]int, 0, len(results))
	for i := len(results) - 1; i >= 0; i-- {
		r := results[i]
		initial = append(initial, model.UploadRecord{
			At:              startedAt,
			Trigger:         trigger,
			Status:          model.UploadRecordStateUploading,
			OK:              false,
			ArchiveFiles:    1,
			ArchiveBytes:    r.size,
			Files:           []model.UploadRecordFile{{Name: r.name, Size: r.size, Status: model.UploadRecordStateUploading}},
			IntervalMinutes: cfg.IntervalMinutes,
			SizeMB:          cfg.SizeMB,
		})
		order = append(order, i)
	}
	if s.history != nil {
		ids := s.history.addMany(initial)
		for j, id := range ids {
			results[order[j]].id = id
		}
	}
	s.mu.Lock()
	s.uploadingFiles = len(files)
	s.mu.Unlock()
	s.publish()

	batches := makeBatches(files)
	outcomes := make([]uploadBatchOutcome, len(batches))
	workers := defaultUploadWorkers
	if len(batches) < workers {
		workers = len(batches)
	}
	jobs := make(chan int, len(batches))
	for i := range batches {
		jobs <- i
	}
	close(jobs)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				batch := batches[i]
				out := uploadBatchOutcome{batch: batch}
				out.res, out.postErr = s.post(batch.files, cfg)
				if out.postErr == nil {
					out.removeErr = s.opts.Remove(batch.files)
				}
				out.at = time.Now().UnixMilli()
				outcomes[i] = out
			}
		}()
	}
	wg.Wait()

	var sentFiles, skippedFiles int
	var sentBytes int64
	var errs []string
	// 按批次顺序合并结果，错误信息和统计不随并发完成顺序变化。
	for _, out := range outcomes {
		if out.postErr != nil {
			errs = append(errs, out.postErr.Error())
			for _, p := range out.batch.files {
				i, ok := idx[p]
				if !ok {
					continue
				}
				results[i].status = model.UploadFileStateFailed
				results[i].ok = false
				results[i].message = out.postErr.Error()
				results[i].durationMs = elapsedMillis(startedAt, out.at)
			}
			continue
		}
		if out.removeErr != nil {
			errs = append(errs, fmt.Sprintf("删除本地日志失败: %v", out.removeErr))
		}
		for _, p := range out.batch.files {
			i, ok := idx[p]
			if !ok {
				continue
			}
			r := &results[i]
			r.durationMs = elapsedMillis(startedAt, out.at)
			if b, ok := out.res.sent[p]; ok && b > 0 {
				r.status = model.UploadFileStateSent
				r.sentBytes = b
				r.ok = out.removeErr == nil
				sentFiles++
				sentBytes += b
				if out.removeErr != nil {
					r.message = fmt.Sprintf("已上报，但删除本地日志失败: %v", out.removeErr)
				}
			} else if out.res.skippedFiles[p] {
				r.status = model.UploadFileStateFiltered
				r.ok = out.removeErr == nil
				skippedFiles++
				if out.removeErr != nil {
					r.message = fmt.Sprintf("已过滤，但删除本地日志失败: %v", out.removeErr)
				} else {
					r.message = "没有符合过滤条件的日志，已清理本地归档"
				}
			} else {
				r.status = model.UploadFileStateFailed
				r.ok = false
				r.message = "未发送"
			}
		}
	}

	// 每个文件一条记录；按文件顺序倒序更新，列表最新在前时
	// 同一次上报仍按归档文件名顺序展示。
	records := make([]model.UploadRecord, 0, len(results))
	for i := len(results) - 1; i >= 0; i-- {
		r := results[i]
		fileStatus := r.status
		ok := r.ok
		if fileStatus == "" || fileStatus == model.UploadRecordStateUploading {
			fileStatus = model.UploadFileStateFailed
			ok = false
		}
		recordStatus := model.UploadRecordStateSuccess
		if !ok {
			recordStatus = model.UploadRecordStateFailed
		}
		records = append(records, model.UploadRecord{
			ID:              r.id,
			At:              startedAt,
			Trigger:         trigger,
			Status:          recordStatus,
			DurationMs:      r.durationMs,
			OK:              ok,
			SentFiles:       boolToInt(fileStatus == model.UploadFileStateSent),
			SentBytes:       r.sentBytes,
			ArchiveFiles:    1,
			ArchiveBytes:    r.size,
			Files:           []model.UploadRecordFile{{Name: r.name, Size: r.size, SentBytes: r.sentBytes, Status: fileStatus}},
			Message:         r.message,
			IntervalMinutes: cfg.IntervalMinutes,
			SizeMB:          cfg.SizeMB,
		})
	}
	if s.history != nil {
		s.history.updateMany(records)
	}

	msg := ""
	resOK := true
	if len(errs) > 0 {
		resOK = false
		errText := summarizeErrors(errs)
		if sentFiles > 0 {
			msg = fmt.Sprintf("已上报 %d 个文件，但部分上报失败: %s", sentFiles, errText)
		} else {
			msg = errText
		}
	} else if sentFiles == 0 {
		msg = fmt.Sprintf("没有符合所选请求方法的日志，已清理 %d 个本地归档", skippedFiles)
	}
	res := model.UploadResult{OK: resOK, Files: sentFiles, Bytes: sentBytes, Message: msg}
	st := model.UploadStatus{LastFiles: sentFiles, LastBytes: sentBytes}
	if !resOK && sentFiles == 0 {
		st.LastFiles = len(files)
		st.LastBytes = bytes
	}
	return s.finishReport(cfg, res, st)
}

func elapsedMillis(start, end int64) int64 {
	if end <= start {
		return 0
	}
	return end - start
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

func summarizeErrors(errs []string) string {
	if len(errs) == 0 {
		return ""
	}
	if len(errs) == 1 {
		return errs[0]
	}
	return fmt.Sprintf("%s（另有 %d 个错误）", errs[0], len(errs)-1)
}

func (s *Server) finishReport(cfg config.Upload, res model.UploadResult, st model.UploadStatus) model.UploadResult {
	now := time.Now().UnixMilli()
	s.mu.Lock()
	s.uploading = false
	s.uploadingFiles = 0
	s.last = model.UploadStatus{
		Enabled:   cfg.Enabled,
		URL:       cfg.URL,
		LastAt:    now,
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
	lastRun := s.lastRun
	uploading := s.uploading
	uploadingFiles := s.uploadingFiles
	s.mu.Unlock()
	st.Uploading = uploading
	st.UploadingFiles = uploadingFiles
	if !lastRun.IsZero() && cfg.IntervalMinutes > 0 {
		st.NextAt = lastRun.Add(time.Duration(cfg.IntervalMinutes) * time.Minute).UnixMilli()
	}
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
	if s.history != nil {
		st.RecordCount = s.history.count()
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
	return s.report(cfg, model.UploadTriggerManual)
}

// Records 返回上报行为记录，最新在前。
func (s *Server) Records() []model.UploadRecord {
	if s.history == nil {
		return []model.UploadRecord{}
	}
	return s.history.list()
}

// RecordsPage 返回分页后的上报行为记录，最新在前。
func (s *Server) RecordsPage(page, pageSize int) model.UploadRecordsResult {
	if s.history == nil {
		return model.UploadRecordsResult{
			OK:       true,
			Records:  []model.UploadRecord{},
			Page:     1,
			PageSize: defaultHistoryPageSize,
		}
	}
	hp := s.history.page(page, pageSize)
	return model.UploadRecordsResult{
		OK:             true,
		Records:        hp.records,
		Total:          hp.total,
		Page:           hp.page,
		PageSize:       hp.pageSize,
		SuccessCount:   hp.success,
		FilteredCount:  hp.filtered,
		FailedCount:    hp.failed,
		UploadingCount: hp.uploading,
	}
}

// ClearRecord 清除单条上报记录，不删除本地待上报日志。
func (s *Server) ClearRecord(id int64) (int, error) {
	if s.history == nil {
		return 0, nil
	}
	removed, err := s.history.clearOne(id)
	if err == nil && removed > 0 {
		s.publish()
	}
	return removed, err
}

// ClearRecords 清除全部上报记录，不删除本地待上报日志。
func (s *Server) ClearRecords() (int, error) {
	if s.history == nil {
		return 0, nil
	}
	removed, err := s.history.clearAll()
	if err == nil && removed > 0 {
		s.publish()
	}
	return removed, err
}

// postResult 描述一次 POST 实际发送的内容；skipped 是过滤后
// 没有任何符合方法记录、因而不上传的归档数。
type postResult struct {
	files        int
	bytes        int64
	skipped      int
	sent         map[string]int64
	skippedFiles map[string]bool
}

func (s *Server) post(files []string, cfg config.Upload) (postResult, error) {
	allowed := uploadMethodSet(cfg.Methods)
	includePaths := uploadPathPatterns(cfg.IncludePaths)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	res := postResult{
		sent:         make(map[string]int64, len(files)),
		skippedFiles: make(map[string]bool),
	}
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			return res, fmt.Errorf("读取 %s 失败: %w", filepath.Base(name), err)
		}
		// 过滤与去重始终在本地归档上传前执行：不仅按配置筛选方法与路径，
		// 还会去掉同一归档内重复的 GET（URL 与查询参数相同）。
		data = filterArchiveLines(data, allowed, includePaths)
		if len(data) == 0 {
			res.skipped++
			res.skippedFiles[name] = true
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
		res.sent[name] = int64(len(data))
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
// 路径）的 JSONL 行；同一份归档内重复的 GET（URL 与查询参数相同）
// 只保留首次出现。配置了方法或路径筛选时，无法解析或未命中的行会
// 被丢弃，确保它们不离开本机；未配置筛选时保留无法解析的行，避免
// 改变旧配置下非 JSONL 归档的原样上传行为。
func filterArchiveLines(data []byte, allowed map[string]bool, includePaths []string) []byte {
	filterActive := allowed != nil || len(includePaths) > 0
	seenGET := make(map[string]struct{})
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
			if !filterActive {
				out = append(out, line...)
				out = append(out, '\n')
			}
			continue
		}
		if allowed != nil && !allowed[strings.ToUpper(strings.TrimSpace(meta.Method))] {
			continue
		}
		if len(includePaths) > 0 && !pathContainsAny(meta.Path, meta.URL, includePaths) {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(meta.Method), http.MethodGet) {
			key := strings.TrimSpace(meta.URL)
			if key == "" {
				key = strings.TrimSpace(meta.Path)
			}
			if key != "" {
				if _, dup := seenGET[key]; dup {
					continue
				}
				seenGET[key] = struct{}{}
			}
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
