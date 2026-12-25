package upload

import (
	"bufio"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/ma-guo/ec-recorder/internal/model"
)

// maxHistoryRecords 限制磁盘和内存中保留的上报记录数，
// 避免长期运行时无限增长；超出后丢弃最旧的记录。
const maxHistoryRecords = 5000

// 默认每页记录数；前端固定每页 50 条。
const (
	defaultHistoryPageSize = 50
	maxHistoryPageSize     = 200
)

// history 持久化每次上报行为。path 为空时只保存在内存中，
// 供测试或未配置配置目录的场景使用。
type history struct {
	mu      sync.Mutex
	path    string
	records []model.UploadRecord
	nextID  int64
}

func newHistory(path string) *history {
	h := &history{path: path}
	if path != "" {
		h.load()
	}
	return h
}

func (h *history) load() {
	f, err := os.Open(h.path)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("读取上报记录失败: %v", err)
		}
		return
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec model.UploadRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			continue
		}
		if rec.ID <= 0 {
			rec.ID = h.nextID + 1
		}
		h.records = append(h.records, rec)
		if rec.ID > h.nextID {
			h.nextID = rec.ID
		}
	}
	if err := scanner.Err(); err != nil {
		log.Printf("读取上报记录失败: %v", err)
	}
	if len(h.records) > maxHistoryRecords {
		h.records = h.records[len(h.records)-maxHistoryRecords:]
	}
}

func (h *history) add(rec model.UploadRecord) int64 {
	ids := h.addMany([]model.UploadRecord{rec})
	if len(ids) == 0 {
		return 0
	}
	return ids[0]
}

// addMany 批量追加记录并返回各自分配的 ID。开始时一次写入所有
// 「上报中」记录；超过上限时改写成只保留最新记录。
func (h *history) addMany(records []model.UploadRecord) []int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	ids := make([]int64, len(records))
	if len(records) == 0 {
		return ids
	}
	now := time.Now().UnixMilli()
	for i, rec := range records {
		rec = cloneUploadRecord(rec)
		h.nextID++
		rec.ID = h.nextID
		if rec.At <= 0 {
			rec.At = now
		}
		if rec.Files == nil {
			rec.Files = []model.UploadRecordFile{}
		}
		h.records = append(h.records, rec)
		ids[i] = rec.ID
	}
	if len(h.records) > maxHistoryRecords {
		h.records = h.records[len(h.records)-maxHistoryRecords:]
		if h.path != "" {
			if err := writeHistory(h.path, h.records); err != nil {
				log.Printf("保存上报记录失败: %v", err)
			}
		}
		return ids
	}
	if h.path != "" {
		start := len(h.records) - len(records)
		if err := appendHistory(h.path, h.records[start:]...); err != nil {
			log.Printf("保存上报记录失败: %v", err)
		}
	}
	return ids
}

// updateMany 按 ID 更新已存在的记录并原子重写历史文件。记录在
// 上报过程中先以「上报中」写入，完成后再更新为成功或失败。
func (h *history) updateMany(records []model.UploadRecord) {
	if len(records) == 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	updates := make(map[int64]model.UploadRecord, len(records))
	for _, rec := range records {
		if rec.ID <= 0 {
			continue
		}
		updates[rec.ID] = cloneUploadRecord(rec)
	}
	if len(updates) == 0 {
		return
	}
	changed := false
	for i := range h.records {
		upd, ok := updates[h.records[i].ID]
		if !ok {
			continue
		}
		upd.ID = h.records[i].ID
		if upd.At <= 0 {
			upd.At = h.records[i].At
		}
		if upd.Files == nil {
			upd.Files = []model.UploadRecordFile{}
		}
		h.records[i] = upd
		changed = true
	}
	if changed && h.path != "" {
		if err := writeHistory(h.path, h.records); err != nil {
			log.Printf("保存上报记录失败: %v", err)
		}
	}
}

func (h *history) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.records)
}

func (h *history) list() []model.UploadRecord {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]model.UploadRecord, 0, len(h.records))
	for i := len(h.records) - 1; i >= 0; i-- {
		out = append(out, cloneUploadRecord(h.records[i]))
	}
	return out
}

type historyPage struct {
	records   []model.UploadRecord
	page      int
	pageSize  int
	total     int
	success   int
	filtered  int
	failed    int
	uploading int
}

// page 返回按最新在前排序的一页记录，并附带总条数和成功/过滤/失败计数。
// 页码和每页条数会被规范化；超过最后一页时回落到最后一页。
func (h *history) page(page, pageSize int) historyPage {
	h.mu.Lock()
	defer h.mu.Unlock()
	total := len(h.records)
	if pageSize <= 0 {
		pageSize = defaultHistoryPageSize
	}
	if pageSize > maxHistoryPageSize {
		pageSize = maxHistoryPageSize
	}
	pages := (total + pageSize - 1) / pageSize
	if pages < 1 {
		pages = 1
	}
	if page < 1 {
		page = 1
	}
	if page > pages {
		page = pages
	}
	var success, filtered, failed, uploading int
	for _, rec := range h.records {
		if rec.Status == model.UploadFileStateFiltered ||
			(len(rec.Files) > 0 && rec.Files[0].Status == model.UploadFileStateFiltered) {
			filtered++
		}
		switch uploadRecordState(rec) {
		case model.UploadRecordStateUploading:
			uploading++
		case model.UploadRecordStateFailed:
			failed++
		default:
			success++
		}
	}
	res := historyPage{
		records:   []model.UploadRecord{},
		page:      page,
		pageSize:  pageSize,
		total:     total,
		success:   success,
		filtered:  filtered,
		failed:    failed,
		uploading: uploading,
	}
	if total == 0 {
		return res
	}
	skip := (page - 1) * pageSize
	count := total - skip
	if count > pageSize {
		count = pageSize
	}
	res.records = make([]model.UploadRecord, 0, count)
	for i := 0; i < count; i++ {
		idx := total - 1 - (skip + i)
		if idx < 0 {
			break
		}
		res.records = append(res.records, cloneUploadRecord(h.records[idx]))
	}
	return res
}

func cloneUploadRecord(rec model.UploadRecord) model.UploadRecord {
	if rec.Files == nil {
		rec.Files = []model.UploadRecordFile{}
	} else {
		rec.Files = append([]model.UploadRecordFile(nil), rec.Files...)
	}
	return rec
}

func (h *history) clearOne(id int64) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	kept := make([]model.UploadRecord, 0, len(h.records))
	removed := 0
	for _, rec := range h.records {
		if rec.ID == id {
			removed++
			continue
		}
		kept = append(kept, rec)
	}
	if removed == 0 {
		return 0, nil
	}
	if h.path != "" {
		if err := writeHistory(h.path, kept); err != nil {
			return 0, err
		}
	}
	h.records = kept
	return removed, nil
}

func (h *history) clearAll() (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	removed := len(h.records)
	if removed == 0 {
		return 0, nil
	}
	if h.path != "" {
		if err := writeHistory(h.path, nil); err != nil {
			return 0, err
		}
	}
	h.records = nil
	return removed, nil
}

// uploadRecordState 把记录统一映射为上报中 / 成功 / 失败，
// 同时兼容旧版本持久化的 sent / filtered 状态。
func uploadRecordState(rec model.UploadRecord) string {
	switch rec.Status {
	case model.UploadRecordStateUploading:
		return model.UploadRecordStateUploading
	case model.UploadRecordStateSuccess:
		return model.UploadRecordStateSuccess
	case model.UploadRecordStateFailed:
		return model.UploadRecordStateFailed
	case model.UploadFileStateSent, model.UploadFileStateFiltered:
		if rec.OK {
			return model.UploadRecordStateSuccess
		}
		return model.UploadRecordStateFailed
	}
	if rec.OK {
		return model.UploadRecordStateSuccess
	}
	return model.UploadRecordStateFailed
}

func appendHistory(path string, records ...model.UploadRecord) error {
	if len(records) == 0 {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	var data []byte
	for _, rec := range records {
		line, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		data = append(data, line...)
		data = append(data, '\n')
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func writeHistory(path string, records []model.UploadRecord) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	var data []byte
	for _, rec := range records {
		line, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		data = append(data, line...)
		data = append(data, '\n')
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
