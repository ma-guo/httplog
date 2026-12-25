package upload

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ma-guo/ec-recorder/internal/config"
	"github.com/ma-guo/ec-recorder/internal/model"
	"github.com/ma-guo/ec-recorder/internal/store"
)

type collector struct {
	auth  string
	files map[string]string
	calls int
	code  int
	body  string
}

func newCollector(t *testing.T, code int) (*collector, *httptest.Server) {
	t.Helper()
	c := &collector{files: map[string]string{}, code: code}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.calls++
		c.auth = r.Header.Get("Authorization")
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			t.Errorf("解析 multipart 失败: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for _, fh := range r.MultipartForm.File["files"] {
			f, err := fh.Open()
			if err != nil {
				t.Errorf("打开上传文件失败: %v", err)
				continue
			}
			data, _ := io.ReadAll(f)
			_ = f.Close()
			c.files[fh.Filename] = string(data)
		}
		w.WriteHeader(c.code)
		if c.body != "" {
			_, _ = w.Write([]byte(c.body))
		} else if c.code >= 200 && c.code < 300 {
			// 真实收集端用字面量
			// "success" 字符串确认上传，此时才删除本地日志。
			_, _ = w.Write([]byte(`{"success":"success"}`))
		}
	}))
	t.Cleanup(srv.Close)
	return c, srv
}

func newReporter(t *testing.T, st *store.Store, cfg *config.Config) *Server {
	t.Helper()
	return New(Options{
		Config:   func() config.Config { return *cfg },
		Snapshot: st.SnapshotArchives,
		Stats:    st.ArchiveStats,
		Remove:   st.RemoveArchives,
	})
}

func record(t *testing.T, i int) model.Record {
	t.Helper()
	return model.Record{
		Method: "GET",
		URL:    fmt.Sprintf("http://example.com/%d", i),
		Ts:     time.Now().UnixMilli(),
	}
}

func TestReportNowUploadsAndDeletes(t *testing.T) {
	c, srv := newCollector(t, http.StatusOK)
	dir := t.TempDir()
	st := store.New(dir, 100, nil)
	defer st.Close()
	for i := 0; i < 3; i++ {
		st.Add(record(t, i))
	}

	cfg := config.Default()
	cfg.Upload = config.Upload{Enabled: true, URL: srv.URL, Token: "abc123", IntervalMinutes: 5, SizeMB: 10}
	up := newReporter(t, st, &cfg)

	res := up.ReportNow()
	if !res.OK {
		t.Fatalf("上报应成功，实际: %+v", res)
	}
	if res.Files != 1 {
		t.Fatalf("应上报 1 个按天文件，实际 %d", res.Files)
	}
	if c.auth != "Bearer abc123" {
		t.Fatalf("认证头错误: %q", c.auth)
	}
	if len(c.files) != 1 {
		t.Fatalf("应上传 1 个按天文件，实际 %d", len(c.files))
	}
	for name, body := range c.files {
		if !strings.HasPrefix(name, "ec-") || !strings.HasSuffix(name, ".jsonl") {
			t.Fatalf("上传文件名异常: %s", name)
		}
		if !strings.Contains(body, `"method":"GET"`) {
			t.Fatalf("上传内容缺少记录: %q", body)
		}
	}

	if n, _ := st.ArchiveStats(); n != 0 {
		t.Fatalf("上报后应删除本地日志，剩余 %d 个文件", n)
	}
	// 上报之后存储必须继续追加。
	st.Add(record(t, 9))
	if n, _ := st.ArchiveStats(); n != 1 {
		t.Fatalf("上报后应能继续写日志，实际 %d 个文件", n)
	}
	status := up.Status()
	if !status.LastOK || status.LastAt == 0 {
		t.Fatalf("状态未更新: %+v", status)
	}
}

func methodRecord(method, path string, i int) model.Record {
	return model.Record{
		Method: method,
		URL:    fmt.Sprintf("http://example.com%s", path),
		Host:   "example.com",
		Path:   path,
		Ts:     time.Now().UnixMilli(),
	}
}

func writeArchiveFile(t *testing.T, dir, name string, recs ...model.Record) string {
	t.Helper()
	var body strings.Builder
	for _, rec := range recs {
		data, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		body.Write(data)
		body.WriteByte('\n')
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReportOnlyUploadsSelectedMethods(t *testing.T) {
	c, srv := newCollector(t, http.StatusOK)
	dir := t.TempDir()
	st := store.New(dir, 100, nil)
	defer st.Close()
	writeArchiveFile(t, dir, "ec-2026-01-01.jsonl",
		methodRecord("GET", "/a", 1),
		methodRecord("OPTIONS", "/b", 2),
		methodRecord("POST", "/c", 3),
		methodRecord("OPTIONS", "/d", 4),
		methodRecord("WS", "/ws", 5),
	)

	cfg := config.Default()
	cfg.Upload = config.Upload{
		Enabled: true, URL: srv.URL, IntervalMinutes: 5, SizeMB: 10,
		Methods: []string{"GET", "POST"},
	}
	up := newReporter(t, st, &cfg)

	res := up.ReportNow()
	if !res.OK || res.Files != 1 {
		t.Fatalf("上报结果 = %+v", res)
	}
	if len(c.files) != 1 {
		t.Fatalf("应上传 1 个文件，实际 %d", len(c.files))
	}
	for _, body := range c.files {
		if !strings.Contains(body, `"method":"GET"`) || !strings.Contains(body, `"method":"POST"`) {
			t.Fatalf("上传内容缺少选中的方法: %q", body)
		}
		for _, excluded := range []string{"OPTIONS", `"method":"WS"`} {
			if strings.Contains(body, excluded) {
				t.Fatalf("上传内容包含未选中的方法 %s: %q", excluded, body)
			}
		}
		if strings.Count(strings.TrimSpace(body), "\n") != 1 {
			t.Fatalf("应只上传 2 行记录: %q", body)
		}
	}
	if n, _ := st.ArchiveStats(); n != 0 {
		t.Fatalf("上报成功后应删除本地归档，剩余 %d 个文件", n)
	}
}

func TestReportFiltersByIncludePaths(t *testing.T) {
	c, srv := newCollector(t, http.StatusOK)
	dir := t.TempDir()
	st := store.New(dir, 100, nil)
	defer st.Close()
	writeArchiveFile(t, dir, "ec-2026-01-01.jsonl",
		methodRecord("GET", "/x/B", 1),
		methodRecord("GET", "/x/ABC", 2),
		methodRecord("POST", "/x/ABC/detail", 3),
		methodRecord("POST", "/other", 4),
		methodRecord("OPTIONS", "/x/ABC", 5),
	)

	cfg := config.Default()
	cfg.Upload = config.Upload{
		Enabled: true, URL: srv.URL, IntervalMinutes: 5, SizeMB: 10,
		Methods:      []string{"GET", "POST"},
		IncludePaths: []string{"/ABC", "/B"},
	}
	up := newReporter(t, st, &cfg)

	res := up.ReportNow()
	if !res.OK || res.Files != 1 {
		t.Fatalf("上报结果 = %+v", res)
	}
	for _, body := range c.files {
		if !strings.Contains(body, "/x/B") || !strings.Contains(body, "/x/ABC") || !strings.Contains(body, "/x/ABC/detail") {
			t.Fatalf("包含匹配应保留被包含路径的记录: %q", body)
		}
		if strings.Contains(body, "/other") || strings.Contains(body, "OPTIONS") {
			t.Fatalf("不应上报未命中路径或未选中方法的记录: %q", body)
		}
	}
	// 单行路径只包含 /ABC 或 /B，同时满足方法与路径才保留 3 条。
	for _, body := range c.files {
		if strings.Count(strings.TrimSpace(body), "\n") != 2 {
			t.Fatalf("应保留 3 条记录: %q", body)
		}
	}
}

func TestReportSkipsArchiveWithNoSelectedMethods(t *testing.T) {
	c, srv := newCollector(t, http.StatusOK)
	dir := t.TempDir()
	st := store.New(dir, 100, nil)
	defer st.Close()
	writeArchiveFile(t, dir, "ec-2026-01-01.jsonl",
		methodRecord("OPTIONS", "/a", 1),
		methodRecord("OPTIONS", "/b", 2),
	)

	cfg := config.Default()
	cfg.Upload = config.Upload{
		Enabled: true, URL: srv.URL, IntervalMinutes: 5, SizeMB: 10,
		Methods: []string{"GET", "POST"},
	}
	up := newReporter(t, st, &cfg)

	res := up.ReportNow()
	if !res.OK || res.Files != 0 || res.Bytes != 0 {
		t.Fatalf("全部被过滤时不应发送数据: %+v", res)
	}
	if c.calls != 0 {
		t.Fatalf("全部被过滤时不应发起 HTTP 请求，实际 %d 次", c.calls)
	}
	if !strings.Contains(res.Message, "没有符合所选") {
		t.Fatalf("应提示没有符合方法的日志: %q", res.Message)
	}
	if n, _ := st.ArchiveStats(); n != 0 {
		t.Fatalf("仅含未选中方法的归档应被清理，剩余 %d 个文件", n)
	}
}

func TestReportRejectsEmptyMethodSelection(t *testing.T) {
	c, srv := newCollector(t, http.StatusOK)
	dir := t.TempDir()
	st := store.New(dir, 100, nil)
	defer st.Close()
	writeArchiveFile(t, dir, "ec-2026-01-01.jsonl", methodRecord("GET", "/a", 1))

	cfg := config.Default()
	cfg.Upload = config.Upload{
		Enabled: true, URL: srv.URL, IntervalMinutes: 5, SizeMB: 10,
		Methods: []string{},
	}
	up := newReporter(t, st, &cfg)

	res := up.ReportNow()
	if res.OK || !strings.Contains(res.Message, "请求方法") {
		t.Fatalf("未选择方法时应拒绝上报: %+v", res)
	}
	if c.calls != 0 {
		t.Fatalf("未选择方法时不应发起 HTTP 请求，实际 %d 次", c.calls)
	}
	if n, _ := st.ArchiveStats(); n != 1 {
		t.Fatalf("未选择方法时应保留本地日志，剩余 %d 个文件", n)
	}
}

func TestStatusReportsUploadingFiles(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		_, _ = io.WriteString(w, "success")
	}))
	defer srv.Close()

	dir := t.TempDir()
	st := store.New(dir, 100, nil)
	defer st.Close()
	st.Add(record(t, 1))
	st.Add(record(t, 2))

	cfg := config.Default()
	cfg.Upload = config.Upload{Enabled: true, URL: srv.URL, IntervalMinutes: 5, SizeMB: 10}
	up := newReporter(t, st, &cfg)

	done := make(chan model.UploadResult, 1)
	go func() { done <- up.ReportNow() }()

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("等待上传开始超时")
	}
	if got := up.Status(); !got.Uploading || got.UploadingFiles != 1 {
		t.Fatalf("上报中状态应显示 1 个正在上报文件，实际: %+v", got)
	}

	close(release)
	if res := <-done; !res.OK {
		t.Fatalf("上报应成功，实际: %+v", res)
	}
	if got := up.Status(); got.Uploading || got.UploadingFiles != 0 {
		t.Fatalf("上报结束后应清除正在上报状态，实际: %+v", got)
	}
}

func TestReportKeepsFilesOnFailure(t *testing.T) {
	_, srv := newCollector(t, http.StatusInternalServerError)
	dir := t.TempDir()
	st := store.New(dir, 100, nil)
	defer st.Close()
	st.Add(record(t, 1))

	cfg := config.Default()
	cfg.Upload = config.Upload{Enabled: true, URL: srv.URL, IntervalMinutes: 5, SizeMB: 10}
	up := newReporter(t, st, &cfg)

	res := up.ReportNow()
	if res.OK {
		t.Fatal("服务器返回 500 时不应视为成功")
	}
	if !strings.Contains(res.Message, "500") {
		t.Fatalf("错误信息应包含状态码: %q", res.Message)
	}
	if n, _ := st.ArchiveStats(); n != 1 {
		t.Fatalf("失败时不应删除日志，实际剩 %d 个文件", n)
	}
}

func TestReportKeepsFilesWithoutExpectedResponse(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"empty body", ""},
		{"proxy page", "<html><body>ok</body></html>"},
		{"unsuccessful code", `{"code":500}`},
		{"unsuccessful flag", `{"success":false}`},
		{"boolean success", `{"success":true}`},
		{"ok flag", `{"ok":true}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, srv := newCollector(t, http.StatusOK)
			if tc.body == "" && tc.name == "empty body" {
				c.body = " "
			} else {
				c.body = tc.body
			}
			dir := t.TempDir()
			st := store.New(dir, 100, nil)
			defer st.Close()
			st.Add(record(t, 1))

			cfg := config.Default()
			cfg.Upload = config.Upload{Enabled: true, URL: srv.URL, IntervalMinutes: 5, SizeMB: 10}
			up := newReporter(t, st, &cfg)

			res := up.ReportNow()
			if res.OK {
				t.Fatalf("响应不符合预期结构时不应视为成功: %+v", res)
			}
			if n, _ := st.ArchiveStats(); n != 1 {
				t.Fatalf("未确认时不应删除日志，实际剩 %d 个文件", n)
			}
		})
	}
}

func TestMakeBatchesIsolatesLargeFiles(t *testing.T) {
	dir := t.TempDir()
	smallA := filepath.Join(dir, "ec-2026-01-01.jsonl")
	smallB := filepath.Join(dir, "ec-2026-01-02.jsonl")
	big := filepath.Join(dir, "ec-2026-01-03.jsonl")
	if err := os.WriteFile(smallA, []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(smallB, []byte("bb"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(big, []byte(strings.Repeat("x", singleUploadThreshold+1)), 0o644); err != nil {
		t.Fatal(err)
	}

	batches := makeBatches([]string{smallA, big, smallB})
	if len(batches) != 2 {
		t.Fatalf("批次 = %d，期望 2（小文件一组，大文件单独）", len(batches))
	}
	if len(batches[0].files) != 2 || batches[0].bytes != 3 {
		t.Fatalf("小文件批次 = %+v", batches[0])
	}
	if len(batches[1].files) != 1 || batches[1].files[0] != big {
		t.Fatalf("大文件批次 = %+v", batches[1])
	}
	if batches[1].bytes != singleUploadThreshold+1 {
		t.Fatalf("大文件批次大小 = %d", batches[1].bytes)
	}
}

func TestReportUploadsLargeArchiveAlone(t *testing.T) {
	c, srv := newCollector(t, http.StatusOK)
	dir := t.TempDir()
	small := filepath.Join(dir, "ec-2026-01-01.jsonl")
	big := filepath.Join(dir, "ec-2026-01-02.jsonl")
	if err := os.WriteFile(small, []byte("small"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(big, []byte(strings.Repeat("x", singleUploadThreshold+1)), 0o644); err != nil {
		t.Fatal(err)
	}
	st := store.New(dir, 10, nil)
	defer st.Close()

	cfg := config.Default()
	cfg.Upload = config.Upload{Enabled: true, URL: srv.URL, IntervalMinutes: 5, SizeMB: 10, TimeoutSeconds: 300}
	up := newReporter(t, st, &cfg)

	res := up.ReportNow()
	if !res.OK || res.Files != 2 {
		t.Fatalf("上报结果 = %+v", res)
	}
	if c.calls != 2 {
		t.Fatalf("应分 2 次请求上报，实际 %d 次", c.calls)
	}
	if n, _ := st.ArchiveStats(); n != 0 {
		t.Fatalf("成功后应删除全部日志，剩余 %d 个", n)
	}
}

func TestReportKeepsRemainingBatchesOnFailure(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = io.Copy(io.Discard, r.Body)
		if calls == 2 {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, "success")
	}))
	defer srv.Close()

	dir := t.TempDir()
	small := filepath.Join(dir, "ec-2026-01-01.jsonl")
	big := filepath.Join(dir, "ec-2026-01-02.jsonl")
	if err := os.WriteFile(small, []byte("small"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(big, []byte(strings.Repeat("x", singleUploadThreshold+1)), 0o644); err != nil {
		t.Fatal(err)
	}
	st := store.New(dir, 10, nil)
	defer st.Close()

	cfg := config.Default()
	cfg.Upload = config.Upload{Enabled: true, URL: srv.URL, IntervalMinutes: 5, SizeMB: 10, TimeoutSeconds: 300}
	up := newReporter(t, st, &cfg)

	res := up.ReportNow()
	if res.OK {
		t.Fatal("第二批失败时整体不应报成功")
	}
	if res.Files != 1 || !strings.Contains(res.Message, "已上报 1 个文件") {
		t.Fatalf("部分成功信息 = %+v", res)
	}
	if calls != 2 {
		t.Fatalf("请求次数 = %d，期望 2", calls)
	}
	if _, err := os.Stat(small); !os.IsNotExist(err) {
		t.Fatalf("已成功的小文件应被删除: %v", err)
	}
	if _, err := os.Stat(big); err != nil {
		t.Fatalf("失败批次的大文件应保留: %v", err)
	}
}

func TestRequestTimeout(t *testing.T) {
	cases := []struct {
		seconds int
		want    time.Duration
	}{
		{0, 300 * time.Second},
		{-1, 300 * time.Second},
		{45, 45 * time.Second},
		{600, 600 * time.Second},
	}
	for _, tc := range cases {
		if got := requestTimeout(config.Upload{TimeoutSeconds: tc.seconds}); got != tc.want {
			t.Errorf("TimeoutSeconds=%d: %s，期望 %s", tc.seconds, got, tc.want)
		}
	}
}

func TestReportTimesOutAndKeepsLogs(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 收集端很慢：客户端必须在此返回前放弃。
		time.Sleep(1500 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	dir := t.TempDir()
	st := store.New(dir, 10, nil)
	defer st.Close()
	st.Add(record(t, 1))

	cfg := config.Default()
	cfg.Upload = config.Upload{
		Enabled:         true,
		URL:             srv.URL,
		IntervalMinutes: 5,
		SizeMB:          10,
		TimeoutSeconds:  1,
	}
	up := newReporter(t, st, &cfg)

	start := time.Now()
	res := up.ReportNow()
	if res.OK {
		t.Fatal("服务端不响应时上报不应成功")
	}
	if !strings.Contains(res.Message, "超时（1 秒）") {
		t.Fatalf("错误信息应说明超时秒数，实际: %s", res.Message)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("超时未生效，耗时 %s", elapsed)
	}
	if n, _ := st.ArchiveStats(); n != 1 {
		t.Fatalf("超时后应保留本地日志，实际剩 %d 个文件", n)
	}
}

func TestSuccessResponseAcceptsSuccessString(t *testing.T) {
	ok := []string{
		`success`,
		`SUCCESS`,
		`"success"`,
		`{"success":"success"}`,
		`{"success":"SUCCESS"}`,
		`{"success":"success","message":"ok"}`,
	}
	for _, body := range ok {
		if good, reason := successResponse(http.StatusOK, []byte(body)); !good {
			t.Errorf("%s 应被接受: %s", body, reason)
		}
	}

	bad := []string{
		``,
		`ok`,
		`{"success":true}`,
		`{"success":"ok"}`,
		`{"code":200}`,
		`{"ok":true}`,
	}
	for _, body := range bad {
		if good, _ := successResponse(http.StatusOK, []byte(body)); good {
			t.Errorf("%s 不应被接受", body)
		}
	}
}

func TestSuccessResponseExplains413(t *testing.T) {
	good, reason := successResponse(http.StatusRequestEntityTooLarge, nil)
	if good {
		t.Fatal("413 不应被当作成功")
	}
	if !strings.Contains(reason, "client_max_body_size") {
		t.Fatalf("413 提示应提到反向代理上限，实际: %s", reason)
	}
}

func TestReportRequiresURL(t *testing.T) {
	dir := t.TempDir()
	st := store.New(dir, 10, nil)
	defer st.Close()
	st.Add(record(t, 0))

	cfg := config.Default()
	up := newReporter(t, st, &cfg)
	res := up.ReportNow()
	if res.OK || !strings.Contains(res.Message, "上报地址") {
		t.Fatalf("缺少地址时应提示，实际 %+v", res)
	}
}

func TestMaybeReportSkipsWhenDisabled(t *testing.T) {
	c, srv := newCollector(t, http.StatusOK)
	dir := t.TempDir()
	st := store.New(dir, 10, nil)
	defer st.Close()
	st.Add(record(t, 0))

	cfg := config.Default()
	cfg.Upload = config.Upload{Enabled: false, URL: srv.URL, IntervalMinutes: 1, SizeMB: 1}
	up := newReporter(t, st, &cfg)
	up.maybeReport()
	if c.calls != 0 {
		t.Fatalf("未启用时不应上报，实际调用 %d 次", c.calls)
	}
}

func TestMaybeReportTriggersByInterval(t *testing.T) {
	c, srv := newCollector(t, http.StatusOK)
	dir := t.TempDir()
	st := store.New(dir, 10, nil)
	defer st.Close()
	st.Add(record(t, 0))

	cfg := config.Default()
	cfg.Upload = config.Upload{Enabled: true, URL: srv.URL, IntervalMinutes: 1, SizeMB: 1024}
	up := newReporter(t, st, &cfg)
	up.lastRun = time.Now().Add(-2 * time.Minute)
	up.maybeReport()

	if c.calls != 1 {
		t.Fatalf("超过间隔应上报一次，实际 %d 次", c.calls)
	}
	if n, _ := st.ArchiveStats(); n != 0 {
		t.Fatalf("上报成功后应删除日志")
	}
}

func TestMaybeReportTriggersBySize(t *testing.T) {
	c, srv := newCollector(t, http.StatusOK)
	dir := t.TempDir()
	st := store.New(dir, 10, nil)
	defer st.Close()

	path := filepath.Join(dir, "ec-2026-01-01.jsonl")
	if err := os.WriteFile(path, []byte(strings.Repeat("x", 1<<20+128)), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.Upload = config.Upload{Enabled: true, URL: srv.URL, IntervalMinutes: 60, SizeMB: 1}
	up := newReporter(t, st, &cfg)
	up.lastRun = time.Now() // 离下次触发时间还早
	up.maybeReport()

	if c.calls != 1 {
		t.Fatalf("超过大小阈值应上报一次，实际 %d 次", c.calls)
	}
	if n, _ := st.ArchiveStats(); n != 0 {
		t.Fatalf("上报成功后应删除日志")
	}
}

func TestMaybeReportSkipsBelowThresholds(t *testing.T) {
	c, srv := newCollector(t, http.StatusOK)
	dir := t.TempDir()
	st := store.New(dir, 10, nil)
	defer st.Close()
	st.Add(record(t, 0))

	cfg := config.Default()
	cfg.Upload = config.Upload{Enabled: true, URL: srv.URL, IntervalMinutes: 5, SizeMB: 10}
	up := newReporter(t, st, &cfg)
	up.lastRun = time.Now()
	up.maybeReport()

	if c.calls != 0 {
		t.Fatalf("未达到任何阈值时不应上报，实际 %d 次", c.calls)
	}
	if n, _ := st.ArchiveStats(); n != 1 {
		t.Fatalf("日志应保留")
	}
}

func TestStatusNextAtFollowsInterval(t *testing.T) {
	cfg := config.Default()
	cfg.Upload.IntervalMinutes = 5
	up := New(Options{Config: func() config.Config { return cfg }})
	up.lastRun = time.Now().Add(-time.Minute)
	st := up.Status()
	want := up.lastRun.Add(5 * time.Minute).UnixMilli()
	if st.NextAt != want {
		t.Fatalf("nextAt = %d, want %d", st.NextAt, want)
	}
}
