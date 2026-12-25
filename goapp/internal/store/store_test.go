package store

import (
	"bufio"
	"encoding/json"
	jsontext "encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/ma-guo/ec-recorder/internal/model"
)

func sample(id int64, uuid, method, url string, status int) model.Record {
	return model.Record{
		ID: id, UUID: uuid, Ts: id * 1000, Kind: "http", Method: method,
		URL: url, Host: "api.example.com", Path: "/x", Status: status,
		ReqHeaders:  model.HeaderMap{"accept": "*/*"},
		RespHeaders: model.HeaderMap{"content-type": "application/json"},
		ReqBody:     `{"a":1}`,
		RespBody:    `{"ok":true}`,
		ReqSize:     7, RespSize: 11,
	}
}

var archiveNamePattern = regexp.MustCompile(`^ec-(\d{4}-\d{2}-\d{2})-([0-9a-f]{8})-(\d+)\.jsonl$`)

// archiveFilesForDay 返回指定日期按时间戳升序排列的归档路径。
func archiveFilesForDay(t *testing.T, dir, day string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	type item struct {
		path string
		ts   int64
	}
	var items []item
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		m := archiveNamePattern.FindStringSubmatch(e.Name())
		if m == nil || m[1] != day {
			continue
		}
		var ts int64
		for _, r := range m[3] {
			ts = ts*10 + int64(r-'0')
		}
		items = append(items, item{path: filepath.Join(dir, e.Name()), ts: ts})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].ts < items[j].ts })
	files := make([]string, len(items))
	for i, it := range items {
		files[i] = it.path
	}
	return files
}

func parseArchiveName(t *testing.T, path string) (day, uid, ts string) {
	t.Helper()
	m := archiveNamePattern.FindStringSubmatch(filepath.Base(path))
	if m == nil {
		t.Fatalf("归档文件名不符合 ec-date-uid-timestamp.jsonl: %s", filepath.Base(path))
	}
	return m[1], m[2], m[3]
}

func TestArchiveNameUsesDeviceUIDAndTimestamp(t *testing.T) {
	uid := deviceUID()
	if len(uid) != 8 {
		t.Fatalf("设备 uid 长度应为 8，实际 %q", uid)
	}
	if !regexp.MustCompile(`^[0-9a-f]{8}$`).MatchString(uid) {
		t.Fatalf("设备 uid 应为 8 位十六进制: %q", uid)
	}
	if again := deviceUID(); again != uid {
		t.Fatalf("同一设备 uid 应稳定: %q != %q", again, uid)
	}
	if uidFromFingerprint("device-a") != uidFromFingerprint(" device-a ") {
		t.Fatalf("设备指纹应忽略首尾空白")
	}
	if uidFromFingerprint("device-a") == uidFromFingerprint("device-b") {
		t.Fatalf("不同设备指纹应生成不同 uid")
	}
	if got, want := archiveName("2026-12-25", "a1b2c3d4", 1766630400123),
		"ec-2026-12-25-a1b2c3d4-1766630400123.jsonl"; got != want {
		t.Fatalf("归档文件名 = %q，期望 %q", got, want)
	}
}

func TestArchiveReusesPartialFileAfterClose(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, 10, nil)
	s.Add(sample(0, "", "GET", "https://api.example.com/a", 200))
	if _, _, err := s.SnapshotArchives(); err != nil {
		t.Fatal(err)
	}
	s.Add(sample(0, "", "GET", "https://api.example.com/b", 200))
	s.Close()

	files := archiveFilesForDay(t, dir, time.Now().UTC().Format("2006-01-02"))
	if len(files) != 1 {
		t.Fatalf("关闭再写入应继续使用未满的归档，实际 %v", files)
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(string(data), "\n"); lines != 2 {
		t.Fatalf("应写入 2 条记录，实际 %d 条", lines)
	}
}

func TestListMethodFilters(t *testing.T) {
	s := New(t.TempDir(), 20, nil)
	defer s.Close()
	for _, m := range []string{"GET", "POST", "PUT", "OPTIONS", "WS", "PROPFIND", "CUSTOM"} {
		s.Add(sample(0, "", m, "https://api.example.com/"+m, 200))
	}

	if got := s.List(model.FlowQuery{Methods: []string{"get", " POST "}}); got.Total != 2 {
		t.Fatalf("多选方法过滤应命中 GET/POST，实际 %d", got.Total)
	}
	if got := s.List(model.FlowQuery{Methods: []string{"WS"}}); got.Total != 1 {
		t.Fatalf("多选方法过滤应命中 WS，实际 %d", got.Total)
	}
	// “其他”只包含已知方法之外的请求方法。
	other := s.List(model.FlowQuery{Other: true})
	if other.Total != 2 || other.Items[0].Method != "CUSTOM" || other.Items[1].Method != "PROPFIND" {
		t.Fatalf("其他方法过滤 = %+v", other)
	}
	// “其他”优先于多选方法。
	if got := s.List(model.FlowQuery{Other: true, Methods: []string{"GET"}}); got.Total != 2 {
		t.Fatalf("其他与多选方法并存时应按其他过滤，实际 %d", got.Total)
	}
	// 旧的单选方法过滤继续可用。
	if got := s.List(model.FlowQuery{Method: "options"}); got.Total != 1 {
		t.Fatalf("旧单选方法过滤 = %d", got.Total)
	}
}

func TestAddListGetStats(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, 10, nil)
	defer s.Close()

	s.Add(sample(0, "", "GET", "https://api.example.com/a", 200))
	s.Add(sample(0, "", "POST", "https://api.example.com/b", 404))

	res := s.List(model.FlowQuery{})
	if res.Total != 2 || len(res.Items) != 2 {
		t.Fatalf("list = %d/%d", res.Total, len(res.Items))
	}
	// 最新的在前。
	if res.Items[0].Method != "POST" {
		t.Errorf("expected newest first, got %s", res.Items[0].Method)
	}

	if got := s.List(model.FlowQuery{Status: "2xx"}); got.Total != 1 || got.Items[0].Status != 200 {
		t.Errorf("status filter = %+v", got)
	}
	if got := s.List(model.FlowQuery{Method: "post"}); got.Total != 1 {
		t.Errorf("method filter = %d", got.Total)
	}
	if got := s.List(model.FlowQuery{Q: "example.com/a"}); got.Total != 1 {
		t.Errorf("text filter = %d", got.Total)
	}

	rec := s.Get(res.Items[0].ID)
	if rec == nil || rec.RespBody != `{"ok":true}` {
		t.Fatalf("get = %+v", rec)
	}

	st := s.Stats()
	if st.Total != 2 || st.ByMethod["GET"] != 1 || st.ByHost["api.example.com"] != 2 {
		t.Errorf("stats = %+v", st)
	}
}

func TestArchiveRotatesAt5MiB(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, 10, nil)

	big := sample(0, "", "GET", "https://api.example.com/big", 200)
	big.RespBody = strings.Repeat("x", int(maxArchiveBytes)+1024)
	s.Add(big)
	s.Add(sample(0, "", "POST", "https://api.example.com/next", 201))
	s.Close()

	day := time.Now().UTC().Format("2006-01-02")
	rotated := archiveFilesForDay(t, dir, day)
	if len(rotated) != 2 {
		t.Fatalf("5 MiB 后应轮转为 2 个归档，实际 %d 个: %v", len(rotated), rotated)
	}
	_, uidA, tsA := parseArchiveName(t, rotated[0])
	_, uidB, tsB := parseArchiveName(t, rotated[1])
	if len(uidA) != 8 || uidA != uidB {
		t.Fatalf("同设备归档 uid 应一致且为 8 位，实际 %q / %q", uidA, uidB)
	}
	if tsA == tsB {
		t.Fatalf("轮转文件应有不同时间戳，实际均为 %s", tsA)
	}

	first := rotated[0]
	second := rotated[1]
	info, err := os.Stat(first)
	if err != nil {
		t.Fatalf("第一个归档不存在: %v", err)
	}
	if info.Size() <= maxArchiveBytes {
		t.Fatalf("第一个归档 %d 字节，应在超过 %d 后停止写入", info.Size(), maxArchiveBytes)
	}
	data, err := os.ReadFile(second)
	if err != nil {
		t.Fatalf("轮转文件不存在: %v", err)
	}
	lines := strings.Count(strings.TrimSuffix(string(data), "\n"), "\n") + 1
	if lines != 1 {
		t.Fatalf("轮转文件应为 1 条记录，实际 %d 行", lines)
	}
	var rec model.Record
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(data))), &rec); err != nil {
		t.Fatal(err)
	}
	if rec.URL != "https://api.example.com/next" {
		t.Fatalf("轮转后写入了错误记录: %s", rec.URL)
	}
}

func TestWebSocketUpsert(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, 10, nil)
	defer s.Close()

	rec := model.Record{UUID: "ws-1", Kind: "ws", Method: "WS", URL: "wss://api.example.com/live", Partial: true}
	rec.WSMessages = []model.WSMessage{{Ts: 1, Dir: "client", Size: 2, Text: "hi"}}
	first := s.Add(rec)
	rec.WSMessages = append(rec.WSMessages, model.WSMessage{Ts: 2, Dir: "server", Size: 5, Text: "hello"})
	rec.Partial = false
	second := s.Add(rec)

	if first.ID != second.ID {
		t.Fatalf("upsert changed id: %d -> %d", first.ID, second.ID)
	}
	list := s.List(model.FlowQuery{})
	if list.Total != 1 || list.Items[0].WSCount != 2 {
		t.Fatalf("list = %+v", list)
	}

	day := time.Now().UTC().Format("2006-01-02")
	files := archiveFilesForDay(t, dir, day)
	if len(files) != 1 {
		t.Fatalf("应有 1 个归档，实际 %v", files)
	}
	f, err := os.Open(files[0])
	if err != nil {
		t.Fatalf("archive: %v", err)
	}
	defer f.Close()
	lines := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lines++
	}
	// 只有最终更新会写入归档；过程中的片段不会。
	if lines != 1 {
		t.Errorf("archived lines = %d, want 1", lines)
	}
}

func TestExportHARAndJSONL(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, 10, nil)
	defer s.Close()
	s.Add(sample(0, "", "GET", "https://api.example.com/a?x=1", 200))

	harPath, err := s.ExportHAR("")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(harPath)
	if err != nil {
		t.Fatal(err)
	}
	var har struct {
		Log struct {
			Version string `json:"version"`
			Entries []struct {
				Request struct {
					URL string `json:"url"`
				} `json:"request"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(data, &har); err != nil {
		t.Fatalf("invalid HAR: %v", err)
	}
	if har.Log.Version != "1.2" || len(har.Log.Entries) != 1 {
		t.Fatalf("HAR = %+v", har.Log)
	}
	if har.Log.Entries[0].Request.URL == "" {
		t.Error("HAR entry missing URL")
	}

	jsonlPath, err := s.ExportJSONL("")
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(jsonlPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	count := 0
	for sc.Scan() {
		var rec model.Record
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			t.Fatalf("invalid JSONL line: %v", err)
		}
		count++
	}
	if count != 1 {
		t.Errorf("JSONL lines = %d", count)
	}
}

func TestClear(t *testing.T) {
	s := New(t.TempDir(), 10, nil)
	defer s.Close()
	called := false
	s.OnClear(func() { called = true })
	s.Add(sample(0, "", "GET", "https://api.example.com/a", 200))
	s.Clear()
	if s.List(model.FlowQuery{}).Total != 0 || !called {
		t.Errorf("clear failed: total=%d called=%v", s.List(model.FlowQuery{}).Total, called)
	}
	st := s.Stats()
	if st.Total != 0 || st.Bytes != 0 || len(st.ByHost) != 0 || len(st.ByMethod) != 0 {
		t.Errorf("stats not reset: %+v", st)
	}
}

func TestSeedMockLargeList(t *testing.T) {
	s := New(t.TempDir(), 10, nil)
	defer s.Close()
	s.SeedMock(100000)

	st := s.Stats()
	if st.Total != 100000 || st.ByHost["api.example.com"] == 0 || st.ByMethod["GET"] == 0 {
		t.Fatalf("stats = %+v", st)
	}

	first := s.List(model.FlowQuery{Limit: 200})
	if first.Total != 100000 || len(first.Items) != 200 {
		t.Fatalf("first page = total %d, items %d", first.Total, len(first.Items))
	}
	if first.Items[0].ID != 100000 {
		t.Errorf("newest id = %d, want 100000", first.Items[0].ID)
	}

	last := s.List(model.FlowQuery{Limit: 200, Offset: 99800})
	if len(last.Items) != 200 || last.Items[len(last.Items)-1].ID != 1 {
		t.Fatalf("last page = %d items, tail id %d", len(last.Items), last.Items[len(last.Items)-1].ID)
	}

	filtered := s.List(model.FlowQuery{Status: "5xx", Limit: 50})
	if filtered.Total == 0 || len(filtered.Items) != 50 {
		t.Fatalf("filtered = total %d, items %d", filtered.Total, len(filtered.Items))
	}
	if got := s.List(model.FlowQuery{Q: "resource/99999"}); got.Total != 1 {
		t.Errorf("search = %d", got.Total)
	}

	// 超过上限的追加必须覆盖最旧槽位，而不是扩容。
	wrapped := s.Add(sample(0, "", "GET", "https://api.example.com/new", 200))
	if wrapped.ID != 100001 {
		t.Errorf("wrapped id = %d, want 100001", wrapped.ID)
	}
	after := s.List(model.FlowQuery{Limit: 1})
	if after.Total != 100000 || after.Items[0].ID != 100001 {
		t.Fatalf("after wrap = %+v", after)
	}
	if s.Get(1) != nil {
		t.Error("evicted id 1 should be gone")
	}
	if s.Get(100001) == nil {
		t.Error("newest record should be retrievable")
	}
}

func TestUUIDEvictedThenReadded(t *testing.T) {
	s := New(t.TempDir(), 2, nil)
	defer s.Close()
	a := model.Record{UUID: "a", Kind: "ws"}
	b := model.Record{UUID: "b", Kind: "ws"}
	c := model.Record{UUID: "c", Kind: "ws"}
	s.Add(a)
	s.Add(b)
	s.Add(c) // 淘汰 a
	re := s.Add(model.Record{UUID: "a", Kind: "ws", RespSize: 5})
	if re.ID == c.ID {
		t.Fatalf("re-added uuid reused an evicted position: %d", re.ID)
	}
	list := s.List(model.FlowQuery{})
	if list.Total != 2 || list.Items[0].ID != re.ID {
		t.Fatalf("list = %+v, readded id = %d", list, re.ID)
	}
}

func BenchmarkList100k(b *testing.B) {
	s := New(b.TempDir(), 10, nil)
	defer s.Close()
	s.SeedMock(100000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := s.List(model.FlowQuery{Limit: 200, Offset: i % 1000 * 200}); got.Total != 100000 {
			b.Fatal(got.Total)
		}
	}
}

func BenchmarkList100kSearch(b *testing.B) {
	s := New(b.TempDir(), 10, nil)
	defer s.Close()
	s.SeedMock(100000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if got := s.List(model.FlowQuery{Q: "resource/9999", Limit: 200}); got.Total == 0 {
			b.Fatal("no matches")
		}
	}
}

func TestRingLimit(t *testing.T) {
	s := New(t.TempDir(), 2, nil)
	defer s.Close()
	for i := 0; i < 5; i++ {
		s.Add(sample(0, "", "GET", "https://api.example.com/"+string(rune('a'+i)), 200))
	}
	res := s.List(model.FlowQuery{})
	if res.Total != 2 {
		t.Errorf("ring kept %d, want 2", res.Total)
	}
}

func TestArchiveFilesExcludeExportsAndEmpty(t *testing.T) {
	dir := t.TempDir()
	st := New(dir, 10, nil)
	defer st.Close()
	st.Add(sample(1, "", "GET", "http://api.example.com/x", 200))

	if _, err := st.ExportJSONL(filepath.Join(dir, "ec-export-1.jsonl")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ec-2026-01-01.jsonl"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	n, size := st.ArchiveStats()
	if n != 1 {
		t.Fatalf("应只统计按天日志，实际 %d 个文件", n)
	}
	if size <= 0 {
		t.Fatalf("日志大小应大于 0，实际 %d", size)
	}

	files, total, err := st.SnapshotArchives()
	if err != nil || len(files) != 1 || total != size {
		t.Fatalf("快照异常: files=%v total=%d err=%v", files, total, err)
	}
	if err := st.RemoveArchives(files); err != nil {
		t.Fatalf("删除失败: %v", err)
	}
	if n, _ := st.ArchiveStats(); n != 0 {
		t.Fatalf("删除后应没有日志，实际 %d", n)
	}
	// 导出文件是用户副本，必须保留。
	if _, err := os.Stat(filepath.Join(dir, "ec-export-1.jsonl")); err != nil {
		t.Fatalf("导出文件不应被删除: %v", err)
	}
	st.Add(sample(2, "", "POST", "http://api.example.com/y", 201))
	if n, _ := st.ArchiveStats(); n != 1 {
		t.Fatalf("删除后应能继续写日志，实际 %d", n)
	}
}

// IPC 层使用 encoding/json/v2，它会直接拒绝非法 UTF-8。
// 二进制响应体曾导致 GetFlow 失败，详情面板因此一直
// 不更新。存储必须返回始终可编码的记录。
func TestAddSanitizesInvalidUTF8ForIPC(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, 10, nil)
	defer s.Close()

	rec := sample(0, "u1", "POST", "https://api.example.com/x", 200)
	rec.RespBody = "abc\xff\xfe"
	rec.ReqBody = "\x00\x01\x02"
	rec.ReqHeaders["x-raw"] = "\xff"
	rec.RespHeaders["x-name"] = "\xc4\xe3"

	stored := s.Add(rec)
	got := s.Get(stored.ID)
	if got == nil {
		t.Fatal("Get returned nil for a stored record")
	}
	if _, err := jsonv2.Marshal(got, jsonv2.JoinOptions(jsontext.EscapeForJS(true))); err != nil {
		t.Fatalf("json/v2 cannot encode stored record: %v", err)
	}
	if !utf8.ValidString(got.RespBody) || !utf8.ValidString(got.ReqBody) {
		t.Fatalf("body still has invalid UTF-8: req=%q resp=%q", got.ReqBody, got.RespBody)
	}
}
