// Package webhook pushes every recorded flow to an external endpoint as
// {"curl","data","header"}, where curl is the replayable request, data is the
// response body and header is the response headers.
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
	userAgent      = "ec-recorder/0.2.0"
)

// Options wires the sender to the application configuration.
type Options struct {
	// Config returns the live configuration so changes apply immediately.
	Config func() config.Config
	// OnStatus is called after every push attempt.
	OnStatus func(model.WebhookStatus)
}

// Sender posts recorded flows on a background worker. Requests are fired and
// forgotten: the hook response is never awaited, so a slow or broken endpoint
// cannot hold up capture.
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

// New creates a sender. Call Start to begin delivering.
func New(opts Options) *Sender {
	return &Sender{
		opts:     opts,
		client:   &http.Client{Timeout: requestTimeout},
		queue:    make(chan model.Record, queueSize),
		inflight: make(chan struct{}, maxInflight),
		stop:     make(chan struct{}),
	}
}

// Start begins the delivery worker.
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

// Stop waits for the worker to exit. Queued flows that were not sent yet are
// dropped.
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

// Send enqueues a flow. Live WebSocket updates and disabled configurations are
// skipped, and a full queue drops the flow instead of blocking the proxy.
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

	// Fire and forget. The response is drained only to reuse the connection;
	// its status and body never affect capture or the counters.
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

// Status returns the current push counters.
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

// Curl renders the request as a replayable curl command, mirroring the
// "复制 cURL" action of the detail pane.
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
