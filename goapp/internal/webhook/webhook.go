// webhook 包把每条流量记录推送到外部端点，格式为
// {"curl","data","header"}：curl 是可重放的请求，data 是
// 响应体，header 是响应头。
package webhook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ma-guo/ec-recorder/internal/bearer"
	"github.com/ma-guo/ec-recorder/internal/config"
	"github.com/ma-guo/ec-recorder/internal/model"
)

const (
	queueSize      = 256
	maxInflight    = 16
	requestTimeout = 30 * time.Second
	userAgent      = "httplog/0.1.4"
)

// Options 把发送器接到应用配置。
type Options struct {
	// Config 返回实时配置，变更立即生效。
	Config func() config.Config
	// 每次推送尝试后调用 OnStatus。
	OnStatus func(model.WebhookStatus)
}

// Sender 在后台工作协程中推送流量记录。请求发后即忘：
// 从不等待钩子响应，因此缓慢或故障的端点
// 不会拖住抓包。
type Sender struct {
	opts     Options
	client   *http.Client
	queue    chan model.Record
	inflight chan struct{}
	stop     chan struct{}

	mu      sync.Mutex
	started bool
	sent    int64
	failed  int64
	lastAt  int64
	lastOK  bool
	message string

	wg sync.WaitGroup
}

// New 创建发送器。调用 Start 开始投递。
func New(opts Options) *Sender {
	return &Sender{
		opts:     opts,
		client:   &http.Client{Timeout: requestTimeout},
		queue:    make(chan model.Record, queueSize),
		inflight: make(chan struct{}, maxInflight),
		stop:     make(chan struct{}),
	}
}

// Start 启动投递工作协程。
func (s *Sender) Start() {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return
	}
	s.started = true
	s.mu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			select {
			case <-s.stop:
				return
			case rec := <-s.queue:
				s.deliver(rec)
			}
		}
	}()
}

// Stop 等待工作协程退出。尚未发出的排队记录
// 会被丢弃。
func (s *Sender) Stop() {
	s.mu.Lock()
	if !s.started {
		s.mu.Unlock()
		return
	}
	s.started = false
	s.mu.Unlock()
	close(s.stop)
	s.wg.Wait()
}

// Send 把记录加入队列。实时 WebSocket 更新和已禁用的配置
// 会被跳过；队列满时丢弃记录，而不是阻塞代理。
func (s *Sender) Send(rec model.Record) {
	if rec.Partial {
		return
	}
	cfg := s.opts.Config().Webhook
	if !cfg.Enabled || cfg.URL == "" {
		return
	}
	select {
	case s.queue <- rec:
	default:
		s.record(false, "推送队列已满，丢弃一条记录")
	}
}

func (s *Sender) deliver(rec model.Record) {
	cfg := s.opts.Config().Webhook
	if !cfg.Enabled || strings.TrimSpace(cfg.URL) == "" {
		return
	}
	req, err := s.build(cfg, rec)
	if err != nil {
		s.record(false, err.Error())
		return
	}
	select {
	case s.inflight <- struct{}{}:
	default:
		s.record(false, "推送并发已满，丢弃一条记录")
		return
	}

	// 发后即忘。读取并丢弃响应只是为了复用连接；
	// 响应状态和响应体不会影响抓包或计数。
	s.record(true, "")
	go func() {
		defer func() { <-s.inflight }()
		resp, err := s.client.Do(req)
		if err != nil {
			s.record(false, "推送失败: "+err.Error())
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
}

func (s *Sender) build(cfg config.Webhook, rec model.Record) (*http.Request, error) {
	header := make(map[string]string, len(rec.RespHeaders))
	for k, v := range rec.RespHeaders {
		header[k] = v
	}
	payload := model.WebhookPayload{
		Curl:   Curl(rec),
		Data:   rec.RespBody,
		Header: header,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("序列化失败: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost, cfg.URL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("Hook 地址无效: %w", err)
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("User-Agent", userAgent)
	if strings.TrimSpace(cfg.Token) != "" {
		req.Header.Set("Authorization", bearer.Header(cfg.Token))
	}
	return req, nil
}

func (s *Sender) record(ok bool, message string) {
	s.mu.Lock()
	s.lastAt = time.Now().UnixMilli()
	s.lastOK = ok
	if ok {
		s.sent++
	} else {
		s.failed++
	}
	s.message = message
	s.mu.Unlock()

	if s.opts.OnStatus != nil {
		s.opts.OnStatus(s.Status())
	}
}

// Status 返回当前推送计数。
func (s *Sender) Status() model.WebhookStatus {
	cfg := s.opts.Config().Webhook
	s.mu.Lock()
	st := model.WebhookStatus{
		Enabled: cfg.Enabled, URL: cfg.URL,
		LastAt: s.lastAt, LastOK: s.lastOK,
		Sent: s.sent, Failed: s.failed, Message: s.message,
	}
	s.mu.Unlock()
	st.QueueLen = len(s.queue)
	return st
}

// Curl 把请求渲染成可重放的 curl 命令，对应详情页的
// “复制 cURL”操作。
func Curl(rec model.Record) string {
	var b strings.Builder
	fmt.Fprintf(&b, "curl -X %s '%s'", rec.Method, rec.URL)
	keys := make([]string, 0, len(rec.ReqHeaders))
	for k := range rec.ReqHeaders {
		if isSkippedHeader(k) {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, " \\\n  -H %s", shellQuote(fmt.Sprintf("%s: %s", k, rec.ReqHeaders[k])))
	}
	if rec.ReqBody != "" {
		fmt.Fprintf(&b, " \\\n  --data-raw %s", shellQuote(rec.ReqBody))
	}
	return b.String()
}

func isSkippedHeader(name string) bool {
	switch strings.ToLower(name) {
	case "host", "content-length", "connection":
		return true
	}
	return strings.HasPrefix(name, ":")
}

func shellQuote(v string) string {
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}
