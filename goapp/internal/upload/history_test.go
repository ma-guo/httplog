package upload

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ma-guo/ec-recorder/internal/config"
	"github.com/ma-guo/ec-recorder/internal/model"
	"github.com/ma-guo/ec-recorder/internal/store"
)

func TestHistoryPersistsAndClears(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upload-history.jsonl")
	h := newHistory(path)
	for i := 1; i <= 3; i++ {
		h.add(model.UploadRecord{
			At:      int64(i),
			Trigger: model.UploadTriggerManual,
			OK:      i%2 == 1,
			Files: []model.UploadRecordFile{{
				Name: "ec-2026-01-01.jsonl",
				Size: int64(i),
			}},
		})
	}
	if h.count() != 3 {
		t.Fatalf("count = %d", h.count())
	}
	got := h.list()
	if len(got) != 3 || got[0].ID != 3 || got[2].ID != 1 {
		t.Fatalf("记录应按最新在前: %+v", got)
	}
	// 返回副本，修改不应影响历史。
	got[0].Files[0].Name = "changed"
	if h.list()[0].Files[0].Name == "changed" {
		t.Fatal("list 应返回深拷贝")
	}

	reloaded := newHistory(path)
	if reloaded.count() != 3 {
		t.Fatalf("重启后应读取 3 条记录，实际 %d", reloaded.count())
	}
	removed, err := reloaded.clearOne(2)
	if err != nil || removed != 1 {
		t.Fatalf("清除单条 = %d, %v", removed, err)
	}
	if reloaded.count() != 2 || reloaded.list()[0].ID != 3 {
		t.Fatalf("清除单条后记录异常: %+v", reloaded.list())
	}
	if n := newHistory(path).count(); n != 2 {
		t.Fatalf("清除单条应持久化，实际 %d", n)
	}
	removed, err = reloaded.clearOne(999)
	if err != nil || removed != 0 {
		t.Fatalf("清除不存在记录 = %d, %v", removed, err)
	}
	removed, err = reloaded.clearAll()
	if err != nil || removed != 2 {
		t.Fatalf("清除全部 = %d, %v", removed, err)
	}
	if n := newHistory(path).count(); n != 0 {
		t.Fatalf("清除全部应持久化，实际 %d", n)
	}
}

func TestHistoryIgnoresCorruptLinesAndCapsSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upload-history.jsonl")
	if err := os.WriteFile(path, []byte("bad json\n\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := newHistory(path)
	if h.count() != 0 {
		t.Fatalf("损坏行应被忽略，实际 %d", h.count())
	}
	for i := 0; i < maxHistoryRecords+3; i++ {
		h.add(model.UploadRecord{At: int64(i + 1), Trigger: model.UploadTriggerManual})
	}
	if h.count() != maxHistoryRecords {
		t.Fatalf("应限制为 %d 条，实际 %d", maxHistoryRecords, h.count())
	}
	got := h.list()
	if got[0].At != int64(maxHistoryRecords+3) || got[len(got)-1].At != 4 {
		t.Fatalf("应保留最新记录: first=%d last=%d", got[0].At, got[len(got)-1].At)
	}
	if n := newHistory(path).count(); n != maxHistoryRecords {
		t.Fatalf("截断后应持久化，实际 %d", n)
	}
}

func TestHistoryPagination(t *testing.T) {
	h := newHistory("")
	for i := 1; i <= 120; i++ {
		h.add(model.UploadRecord{
			At:      int64(i),
			Trigger: model.UploadTriggerManual,
			OK:      i%2 == 0,
		})
	}
	p1 := h.page(1, 50)
	if p1.page != 1 || p1.pageSize != 50 || p1.total != 120 || len(p1.records) != 50 {
		t.Fatalf("第一页分页信息异常: page=%d size=%d total=%d len=%d", p1.page, p1.pageSize, p1.total, len(p1.records))
	}
	if p1.success != 60 || p1.failed != 60 {
		t.Fatalf("成功/失败计数异常: success=%d failed=%d", p1.success, p1.failed)
	}
	if p1.records[0].ID != 120 || p1.records[49].ID != 71 {
		t.Fatalf("第一页应为最新 50 条: first=%d last=%d", p1.records[0].ID, p1.records[49].ID)
	}
	p2 := h.page(2, 50)
	if len(p2.records) != 50 || p2.records[0].ID != 70 || p2.records[49].ID != 21 {
		t.Fatalf("第二页记录异常: len=%d first=%d last=%d", len(p2.records), p2.records[0].ID, p2.records[49].ID)
	}
	p3 := h.page(3, 50)
	if len(p3.records) != 20 || p3.records[0].ID != 20 || p3.records[19].ID != 1 {
		t.Fatalf("第三页记录异常: len=%d first=%d last=%d", len(p3.records), p3.records[0].ID, p3.records[19].ID)
	}
	// 超出末页时回落到最后一页；页码小于 1 时回到第一页。
	pLast := h.page(99, 50)
	if pLast.page != 3 || len(pLast.records) != 20 {
		t.Fatalf("超页应回落到末页: page=%d len=%d", pLast.page, len(pLast.records))
	}
	pFirst := h.page(0, 50)
	if pFirst.page != 1 || pFirst.records[0].ID != 120 {
		t.Fatalf("小于 1 的页码应回到第一页: page=%d", pFirst.page)
	}
	// 未指定每页条数时默认 50。
	pDefault := h.page(1, 0)
	if pDefault.pageSize != 50 || len(pDefault.records) != 50 {
		t.Fatalf("默认每页条数异常: size=%d len=%d", pDefault.pageSize, len(pDefault.records))
	}
	// 空历史返回第 1 页空列表。
	empty := newHistory("").page(3, 50)
	if empty.page != 1 || empty.total != 0 || len(empty.records) != 0 {
		t.Fatalf("空历史分页异常: %+v", empty)
	}
}

func TestReportWritesUploadRecords(t *testing.T) {
	c, srv := newCollector(t, http.StatusOK)
	_ = c
	dir := t.TempDir()
	st := store.New(dir, 100, nil)
	defer st.Close()
	writeArchiveFile(t, dir, "ec-2026-01-01.jsonl",
		methodRecord("GET", "/a", 1),
		methodRecord("GET", "/b", 2),
	)
	cfg := config.Default()
	cfg.Upload = config.Upload{Enabled: true, URL: srv.URL, IntervalMinutes: 5, SizeMB: 10}
	historyPath := filepath.Join(t.TempDir(), "upload-history.jsonl")
	up := New(Options{
		Config:      func() config.Config { return cfg },
		Snapshot:    st.SnapshotArchives,
		Stats:       st.ArchiveStats,
		Remove:      st.RemoveArchives,
		HistoryPath: historyPath,
	})

	if res := up.ReportNow(); !res.OK {
		t.Fatalf("上报失败: %+v", res)
	}
	records := up.Records()
	if len(records) != 1 {
		t.Fatalf("应写入 1 条记录，实际 %d", len(records))
	}
	rec := records[0]
	if rec.Trigger != model.UploadTriggerManual || !rec.OK || rec.At <= 0 {
		t.Fatalf("记录字段异常: %+v", rec)
	}
	if rec.ArchiveFiles != 1 || rec.SentFiles != 1 || rec.ArchiveBytes <= 0 || rec.SentBytes <= 0 {
		t.Fatalf("文件统计异常: %+v", rec)
	}
	if len(rec.Files) != 1 || rec.Files[0].Name != "ec-2026-01-01.jsonl" ||
		rec.Files[0].Status != model.UploadFileStateSent ||
		rec.Files[0].SentBytes != rec.Files[0].Size {
		t.Fatalf("文件明细异常: %+v", rec.Files)
	}
	if st := up.Status(); st.RecordCount != 1 {
		t.Fatalf("状态应包含记录数: %+v", st)
	}
	// 记录持久化，重启后仍可读取。
	reloaded := New(Options{
		Config:      func() config.Config { return cfg },
		Snapshot:    st.SnapshotArchives,
		Stats:       st.ArchiveStats,
		Remove:      st.RemoveArchives,
		HistoryPath: historyPath,
	})
	if got := reloaded.Records(); len(got) != 1 || got[0].ID != rec.ID {
		t.Fatalf("重启后记录不一致: %+v", got)
	}
}

func TestFailedReportRecordAndClearKeepsLogs(t *testing.T) {
	_, srv := newCollector(t, http.StatusInternalServerError)
	dir := t.TempDir()
	st := store.New(dir, 100, nil)
	defer st.Close()
	st.Add(record(t, 1))
	cfg := config.Default()
	cfg.Upload = config.Upload{Enabled: true, URL: srv.URL, IntervalMinutes: 5, SizeMB: 10}
	up := New(Options{
		Config:   func() config.Config { return cfg },
		Snapshot: st.SnapshotArchives,
		Stats:    st.ArchiveStats,
		Remove:   st.RemoveArchives,
	})

	if res := up.ReportNow(); res.OK {
		t.Fatal("500 不应上报成功")
	}
	records := up.Records()
	if len(records) != 1 || records[0].OK || records[0].SentFiles != 0 {
		t.Fatalf("失败记录异常: %+v", records)
	}
	if len(records[0].Files) != 1 || records[0].Files[0].Status != model.UploadFileStateFailed {
		t.Fatalf("失败文件明细异常: %+v", records[0].Files)
	}
	if removed, err := up.ClearRecord(records[0].ID); err != nil || removed != 1 {
		t.Fatalf("清除记录 = %d, %v", removed, err)
	}
	if n, _ := st.ArchiveStats(); n != 1 {
		t.Fatalf("清除记录不应删除本地日志，实际 %d", n)
	}
}

func TestReportRecordsTriggerReasons(t *testing.T) {
	t.Run("interval", func(t *testing.T) {
		_, srv := newCollector(t, http.StatusOK)
		dir := t.TempDir()
		st := store.New(dir, 10, nil)
		defer st.Close()
		st.Add(record(t, 1))
		cfg := config.Default()
		cfg.Upload = config.Upload{Enabled: true, URL: srv.URL, IntervalMinutes: 1, SizeMB: 1024}
		up := newReporter(t, st, &cfg)
		up.lastRun = time.Now().Add(-2 * time.Minute)
		up.maybeReport()
		recs := up.Records()
		if len(recs) != 1 || recs[0].Trigger != model.UploadTriggerInterval {
			t.Fatalf("时间触发记录异常: %+v", recs)
		}
	})

	t.Run("size", func(t *testing.T) {
		_, srv := newCollector(t, http.StatusOK)
		dir := t.TempDir()
		st := store.New(dir, 10, nil)
		defer st.Close()
		path := filepath.Join(dir, "ec-2026-01-01.jsonl")
		if err := os.WriteFile(path, []byte("0123456789abcdef"), 0o644); err != nil {
			t.Fatal(err)
		}
		cfg := config.Default()
		cfg.Upload = config.Upload{Enabled: true, URL: srv.URL, IntervalMinutes: 60, SizeMB: 1}
		up := newReporter(t, st, &cfg)
		up.lastRun = time.Now()
		// 文件实际远小于 1 MB，但状态返回 1 MB 以上以模拟达到大小阈值。
		up.opts.Stats = func() (int, int64) { return 1, 1 << 20 }
		up.opts.Snapshot = func() ([]string, int64, error) {
			return []string{path}, 1 << 20, nil
		}
		up.maybeReport()
		recs := up.Records()
		if len(recs) != 1 || recs[0].Trigger != model.UploadTriggerSize {
			t.Fatalf("大小触发记录异常: %+v", recs)
		}
	})
}

func TestHistoryAddsUploadingThenUpdatesWithDuration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upload-history.jsonl")
	h := newHistory(path)
	ids := h.addMany([]model.UploadRecord{
		{At: 100, Trigger: model.UploadTriggerManual, Status: model.UploadRecordStateUploading,
			Files: []model.UploadRecordFile{{Name: "b.jsonl", Status: model.UploadRecordStateUploading}}},
		{At: 100, Trigger: model.UploadTriggerManual, Status: model.UploadRecordStateUploading,
			Files: []model.UploadRecordFile{{Name: "a.jsonl", Status: model.UploadRecordStateUploading}}},
	})
	if len(ids) != 2 || ids[0] != 1 || ids[1] != 2 {
		t.Fatalf("批量记录 ID 异常: %v", ids)
	}

	live := newHistory(path)
	if got := live.list(); len(got) != 2 || got[0].Status != model.UploadRecordStateUploading ||
		got[1].Status != model.UploadRecordStateUploading || got[0].OK {
		t.Fatalf("开始时记录应为上报中: %+v", got)
	}
	if pg := live.page(1, 50); pg.uploading != 2 || pg.success != 0 || pg.failed != 0 {
		t.Fatalf("上报中计数异常: %+v", pg)
	}

	live.updateMany([]model.UploadRecord{
		{ID: ids[0], At: 100, Trigger: model.UploadTriggerManual, Status: model.UploadRecordStateFailed,
			DurationMs: 1500, Files: []model.UploadRecordFile{{Name: "b.jsonl", Status: model.UploadFileStateFailed}}},
		{ID: ids[1], At: 100, Trigger: model.UploadTriggerManual, Status: model.UploadRecordStateSuccess,
			OK: true, DurationMs: 20, Files: []model.UploadRecordFile{{Name: "a.jsonl", Status: model.UploadFileStateSent}}},
	})
	reloaded := newHistory(path)
	got := reloaded.list()
	if len(got) != 2 {
		t.Fatalf("更新后应有 2 条记录，实际 %d", len(got))
	}
	if got[0].ID != 2 || got[0].Status != model.UploadRecordStateSuccess ||
		!got[0].OK || got[0].DurationMs != 20 {
		t.Fatalf("成功记录更新异常: %+v", got[0])
	}
	if got[1].ID != 1 || got[1].Status != model.UploadRecordStateFailed ||
		got[1].OK || got[1].DurationMs != 1500 {
		t.Fatalf("失败记录更新异常: %+v", got[1])
	}
	if pg := reloaded.page(1, 50); pg.uploading != 0 || pg.success != 1 || pg.failed != 1 {
		t.Fatalf("完成后计数异常: %+v", pg)
	}
}

func TestReportWritesUploadingRecordThenCompletesWithDuration(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		time.Sleep(15 * time.Millisecond)
		_, _ = io.WriteString(w, "success")
	}))
	defer srv.Close()

	dir := t.TempDir()
	st := store.New(dir, 100, nil)
	defer st.Close()
	writeArchiveFile(t, dir, "ec-2026-01-01.jsonl", methodRecord("GET", "/a", 1))
	cfg := config.Default()
	cfg.Upload = config.Upload{Enabled: true, URL: srv.URL, IntervalMinutes: 5, SizeMB: 10}
	historyPath := filepath.Join(t.TempDir(), "upload-history.jsonl")
	up := New(Options{
		Config:      func() config.Config { return cfg },
		Snapshot:    st.SnapshotArchives,
		Stats:       st.ArchiveStats,
		Remove:      st.RemoveArchives,
		HistoryPath: historyPath,
	})

	done := make(chan model.UploadResult, 1)
	go func() { done <- up.ReportNow() }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("等待上传开始超时")
	}

	recs := up.Records()
	if len(recs) != 1 || recs[0].Status != model.UploadRecordStateUploading ||
		recs[0].OK || recs[0].DurationMs != 0 {
		t.Fatalf("开始上报时应立即写入上报中记录: %+v", recs)
	}
	if len(recs[0].Files) != 1 || recs[0].Files[0].Status != model.UploadRecordStateUploading {
		t.Fatalf("开始上报时文件状态应为上报中: %+v", recs[0].Files)
	}
	if pg := up.RecordsPage(1, 50); pg.UploadingCount != 1 || pg.SuccessCount != 0 || pg.FailedCount != 0 {
		t.Fatalf("开始上报时分页计数异常: %+v", pg)
	}
	if persisted := newHistory(historyPath).list(); len(persisted) != 1 ||
		persisted[0].Status != model.UploadRecordStateUploading {
		t.Fatalf("上报中记录应已写入历史文件: %+v", persisted)
	}

	close(release)
	if res := <-done; !res.OK {
		t.Fatalf("上报应成功: %+v", res)
	}
	recs = up.Records()
	if len(recs) != 1 || recs[0].Status != model.UploadRecordStateSuccess ||
		!recs[0].OK || recs[0].DurationMs <= 0 {
		t.Fatalf("完成后应更新为成功并记录耗时: %+v", recs)
	}
	if len(recs[0].Files) != 1 || recs[0].Files[0].Status != model.UploadFileStateSent {
		t.Fatalf("完成后文件状态应更新为已发送: %+v", recs[0].Files)
	}
	if persisted := newHistory(historyPath).list(); len(persisted) != 1 ||
		persisted[0].Status != model.UploadRecordStateSuccess || persisted[0].DurationMs <= 0 {
		t.Fatalf("完成状态应持久化: %+v", persisted)
	}
}
