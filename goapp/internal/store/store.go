package store

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ma-guo/ec-recorder/internal/model"
)

// maxArchiveBytes is the point where the active archive is closed and the
// next record goes to a numbered file, keeping individual logs uploadable.
const maxArchiveBytes int64 = 5 << 20 // 5 MiB

// Store keeps a bounded in-memory ring, appends every record to a per-day
// JSONL archive that rotates at maxArchiveBytes, and exports JSONL and HAR.
//
// The ring uses a fixed backing slice indexed by position modulo capacity.
// Position 0 is the oldest record still resident, ID is position+1, and seq is
// the next position. That makes append O(1) even at the 100k scale: growing
// past the cap overwrites the oldest slot instead of copying the whole slice.
type Store struct {
	mu         sync.RWMutex
	outputDir  string
	maxRecords int
	baseMax    int
	records    []model.Record
	hay        []string
	seq        int64
	count      int
	uuidPos    map[string]int64
	totalBytes int64
	byHost     map[string]int
	byMethod   map[string]int

	file     *os.File
	writer   *bufio.Writer
	fileDate string
	fileSize int64

	onRecord func(model.Record)
	onClear  func()
}

// New creates a store. onRecord may be nil.
func New(outputDir string, maxRecords int, onRecord func(model.Record)) *Store {
	if maxRecords <= 0 {
		maxRecords = 2000
	}
	return &Store{
		outputDir:  outputDir,
		maxRecords: maxRecords,
		baseMax:    maxRecords,
		records:    make([]model.Record, maxRecords),
		hay:        make([]string, maxRecords),
		uuidPos:    make(map[string]int64),
		byHost:     make(map[string]int),
		byMethod:   make(map[string]int),
		onRecord:   onRecord,
	}
}

// SetOutputDir changes where archives are written.
func (s *Store) SetOutputDir(dir string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if dir == s.outputDir {
		return
	}
	s.closeLocked()
	s.outputDir = dir
}

// OnClear registers a callback fired when the in-memory list is cleared.
func (s *Store) OnClear(fn func()) { s.onClear = fn }

// Add inserts or updates a record. Records with a UUID (WebSocket flows) are
// upserted so the list shows the same connection growing.
func (s *Store) Add(rec model.Record) model.Record {
	rec = rec.Clean()
	s.mu.Lock()
	defer s.mu.Unlock()

	pos := int64(-1)
	if rec.UUID != "" {
		if p, ok := s.uuidPos[rec.UUID]; ok {
			pos = p
		}
	}

	var full model.Record
	if pos >= 0 {
		slot := int(pos % int64(len(s.records)))
		prev := s.records[slot]
		full = prev
		mergeRecord(&full, rec)
		full.ID = prev.ID
		s.records[slot] = full
		s.hay[slot] = searchHay(full)
		s.adjustStats(prev, full)
	} else {
		pos = s.seq
		s.seq++
		rec.ID = pos + 1
		full = rec

		slot := int(pos % int64(len(s.records)))
		if s.count == len(s.records) {
			evicted := s.records[slot]
			s.removeStats(evicted)
			if evicted.UUID != "" {
				delete(s.uuidPos, evicted.UUID)
			}
		} else {
			s.count++
		}
		s.records[slot] = full
		s.hay[slot] = searchHay(full)
		if rec.UUID != "" {
			s.uuidPos[rec.UUID] = pos
		}
		s.addStats(full)
	}

	if !full.Partial {
		s.writeLocked(full)
	}
	if s.onRecord != nil {
		s.onRecord(full)
	}
	return full
}

func (s *Store) addStats(r model.Record) {
	s.totalBytes += r.RespSize
	s.byHost[r.Host]++
	s.byMethod[r.Method]++
}

func (s *Store) removeStats(r model.Record) {
	s.totalBytes -= r.RespSize
	if s.byHost[r.Host]--; s.byHost[r.Host] <= 0 {
		delete(s.byHost, r.Host)
	}
	if s.byMethod[r.Method]--; s.byMethod[r.Method] <= 0 {
		delete(s.byMethod, r.Method)
	}
}

// adjustStats replaces prev with next without rescanning the ring.
func (s *Store) adjustStats(prev, next model.Record) {
	s.totalBytes += next.RespSize - prev.RespSize
	if prev.Host != next.Host {
		if s.byHost[prev.Host]--; s.byHost[prev.Host] <= 0 {
			delete(s.byHost, prev.Host)
		}
		s.byHost[next.Host]++
	}
	if prev.Method != next.Method {
		if s.byMethod[prev.Method]--; s.byMethod[prev.Method] <= 0 {
			delete(s.byMethod, prev.Method)
		}
		s.byMethod[next.Method]++
	}
}

// searchHay builds the lowercase haystack used by full-text list filtering.
func searchHay(r model.Record) string {
	return strings.ToLower(r.URL + " " + r.Method + " " + r.Host)
}

// at returns the record at a logical position, if it is still resident.
func (s *Store) at(pos int64) (model.Record, bool) {
	if pos < 0 || pos >= s.seq || s.seq-pos > int64(s.count) {
		return model.Record{}, false
	}
	r := s.records[pos%int64(len(s.records))]
	if r.ID != pos+1 {
		return model.Record{}, false
	}
	return r, true
}

func mergeRecord(dst *model.Record, src model.Record) {
	dst.Partial = src.Partial
	dst.Ts = src.Ts
	dst.Kind = src.Kind
	dst.Method = src.Method
	dst.URL = src.URL
	dst.Host = src.Host
	dst.Path = src.Path
	dst.Status = src.Status
	dst.StatusText = src.StatusText
	dst.HTTPVersion = src.HTTPVersion
	dst.DurationMs = src.DurationMs
	if src.ReqHeaders != nil {
		dst.ReqHeaders = src.ReqHeaders
	}
	if src.RespHeaders != nil {
		dst.RespHeaders = src.RespHeaders
	}
	dst.ReqContentType = src.ReqContentType
	dst.RespContentType = src.RespContentType
	if src.ReqBody != "" {
		dst.ReqBody = src.ReqBody
	}
	if src.RespBody != "" {
		dst.RespBody = src.RespBody
	}
	dst.ReqSize = src.ReqSize
	dst.RespSize = src.RespSize
	if src.Error != "" {
		dst.Error = src.Error
	}
	dst.Redacted = dst.Redacted || src.Redacted
	if src.WSMessages != nil {
		dst.WSMessages = src.WSMessages
	}
	if src.WSCloseCode != nil {
		dst.WSCloseCode = src.WSCloseCode
	}
}

func (s *Store) writeLocked(rec model.Record) {
	day := time.Now().UTC().Format("2006-01-02")
	if s.writer == nil || s.fileDate != day || s.fileSize >= maxArchiveBytes {
		s.openArchiveLocked(day)
	}
	if s.writer == nil {
		return
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return
	}
	if _, err := s.writer.Write(data); err != nil {
		return
	}
	if err := s.writer.WriteByte('\n'); err != nil {
		return
	}
	if err := s.writer.Flush(); err != nil {
		return
	}
	s.fileSize += int64(len(data) + 1)
}

// openArchiveLocked opens the first archive for day with room left, appending
// to an existing file, or creates ec-<day>.jsonl / ec-<day>-1.jsonl / ... when
// the current one has reached maxArchiveBytes.
func (s *Store) openArchiveLocked(day string) {
	s.closeLocked()
	if err := os.MkdirAll(s.outputDir, 0o755); err != nil {
		return
	}
	base := "ec-" + day
	for i := 0; i < 10000; i++ {
		name := base + ".jsonl"
		if i > 0 {
			name = fmt.Sprintf("%s-%d.jsonl", base, i)
		}
		path := filepath.Join(s.outputDir, name)
		info, err := os.Stat(path)
		if err != nil && !os.IsNotExist(err) {
			return
		}
		var size int64
		if err == nil {
			if info.IsDir() || info.Size() >= maxArchiveBytes {
				continue
			}
			size = info.Size()
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return
		}
		s.file = f
		s.writer = bufio.NewWriterSize(f, 64*1024)
		s.fileDate = day
		s.fileSize = size
		return
	}
}

func (s *Store) closeLocked() {
	if s.writer != nil {
		_ = s.writer.Flush()
		s.writer = nil
	}
	if s.file != nil {
		_ = s.file.Close()
		s.file = nil
	}
	s.fileSize = 0
}

// SeedMock fills the in-memory list with n synthetic records for list
// performance testing. Nothing is written to disk and listeners are not
// notified.
func (s *Store) SeedMock(n int) {
	if n <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	s.closeLocked()
	s.maxRecords = n
	s.records = make([]model.Record, n)
	s.hay = make([]string, n)
	s.seq = 0
	s.count = 0
	s.uuidPos = make(map[string]int64)
	s.totalBytes = 0
	s.byHost = make(map[string]int)
	s.byMethod = make(map[string]int)

	base := time.Now().UnixMilli()
	methods := []string{"GET", "POST", "PUT", "PATCH", "DELETE"}
	statuses := []int{200, 200, 200, 201, 204, 301, 304, 400, 401, 403, 404, 500, 502}
	hosts := []string{
		"api.example.com", "login.example.com", "cdn.example.com",
		"ws.example.com", "collect.example.com",
	}
	for i := 0; i < n; i++ {
		id := int64(i + 1)
		host := hosts[i%len(hosts)]
		path := fmt.Sprintf("/api/v1/resource/%d?page=%d", i, i%20)
		rec := model.Record{
			ID:         id,
			UUID:       fmt.Sprintf("mock-%d", id),
			Ts:         base - int64(n-i)*7,
			Kind:       "http",
			Method:     methods[i%len(methods)],
			URL:        "https://" + host + path,
			Host:       host,
			Path:       path,
			Status:     statuses[i%len(statuses)],
			DurationMs: int64(15 + (i*37)%900),
			ReqSize:    int64(120 + i%800),
			RespSize:   int64(200 + (i*131)%50000),
		}
		s.records[i] = rec
		s.hay[i] = searchHay(rec)
		s.seq = id
		s.count++
		s.uuidPos[rec.UUID] = int64(i)
		s.addStats(rec)
	}
	s.fileDate = ""
}

// Close flushes and closes the archive file.
func (s *Store) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeLocked()
}

// archiveFilesLocked lists the per-day JSONL archives. Export files are
// excluded: they are user-initiated copies, not capture logs.
func (s *Store) archiveFilesLocked() ([]string, int64, error) {
	entries, err := os.ReadDir(s.outputDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, 0, nil
		}
		return nil, 0, err
	}
	var (
		files []string
		total int64
	)
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, "ec-") ||
			!strings.HasSuffix(name, ".jsonl") || strings.HasPrefix(name, "ec-export-") {
			continue
		}
		info, err := e.Info()
		if err != nil || info.Size() == 0 {
			continue
		}
		files = append(files, filepath.Join(s.outputDir, name))
		total += info.Size()
	}
	sort.Strings(files)
	return files, total, nil
}

// ArchiveStats reports how many log files are waiting to be reported and their
// total size. It does not open or close the active file.
func (s *Store) ArchiveStats() (int, int64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	files, total, err := s.archiveFilesLocked()
	if err != nil {
		return 0, 0
	}
	return len(files), total
}

// SnapshotArchives flushes and closes the active archive, then returns every
// log file. Closing is required so the file can be read in full and removed
// afterwards; the next write transparently reopens it.
func (s *Store) SnapshotArchives() ([]string, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeLocked()
	return s.archiveFilesLocked()
}

// RemoveArchives deletes log files after a successful report.
func (s *Store) RemoveArchives(paths []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeLocked()
	var firstErr error
	for _, p := range paths {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// List returns filtered summaries. It keeps only the requested window in
// memory, so a 100k-record store does not allocate 100k summaries per call.
func (s *Store) List(q model.FlowQuery) model.ListResult {
	s.mu.RLock()
	defer s.mu.RUnlock()

	needle := strings.ToLower(strings.TrimSpace(q.Q))
	host := strings.ToLower(strings.TrimSpace(q.Host))
	limit := q.Limit
	if limit <= 0 {
		limit = 500
	}
	if limit > 5000 {
		limit = 5000
	}
	start := q.Offset
	if start < 0 {
		start = 0
	}

	total := 0
	items := make([]model.Summary, 0, limit)
	for pos := s.seq - 1; pos >= 0; pos-- {
		if s.seq-pos > int64(s.count) {
			break
		}
		slot := pos % int64(len(s.records))
		r := s.records[slot]
		if r.ID != pos+1 {
			break
		}
		if q.BeforeID > 0 && r.ID >= q.BeforeID {
			continue
		}
		if q.Method != "" && !strings.EqualFold(r.Method, q.Method) {
			continue
		}
		if host != "" && !strings.Contains(strings.ToLower(r.Host), host) {
			continue
		}
		if !statusMatch(q.Status, r) {
			continue
		}
		if needle != "" {
			if !strings.Contains(s.hay[slot], needle) {
				continue
			}
		}
		if total >= start && len(items) < limit {
			items = append(items, r.Summary())
		}
		total++
	}
	if items == nil {
		items = []model.Summary{}
	}
	return model.ListResult{Total: total, Items: items}
}

func statusMatch(filter string, r model.Record) bool {
	f := strings.TrimSpace(strings.ToUpper(filter))
	if f == "" {
		return true
	}
	if f == "ERR" {
		return r.Error != ""
	}
	if len(f) == 3 && strings.HasSuffix(f, "XX") {
		prefix := f[:1]
		return r.Error == "" && strings.HasPrefix(strconv.Itoa(r.Status), prefix)
	}
	n, err := strconv.Atoi(f)
	if err != nil {
		return true
	}
	return r.Status == n
}

// Get returns a full record by ID.
func (s *Store) Get(id int64) *model.Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.at(id - 1)
	if !ok {
		return nil
	}
	return &r
}

// Clear empties the in-memory list and restores the configured capacity, so a
// mock-data run does not permanently raise the production memory limit.
func (s *Store) Clear() {
	s.mu.Lock()
	s.maxRecords = s.baseMax
	s.records = make([]model.Record, s.baseMax)
	s.hay = make([]string, s.baseMax)
	s.seq = 0
	s.count = 0
	s.uuidPos = make(map[string]int64)
	s.totalBytes = 0
	s.byHost = make(map[string]int)
	s.byMethod = make(map[string]int)
	s.mu.Unlock()
	if s.onClear != nil {
		s.onClear()
	}
}

// Stats returns totals and breakdowns from the incremental counters, so it
// stays O(hosts+methods) regardless of how many records are resident.
func (s *Store) Stats() model.Stats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	byHost := make(map[string]int, len(s.byHost))
	for k, v := range s.byHost {
		byHost[k] = v
	}
	byMethod := make(map[string]int, len(s.byMethod))
	for k, v := range s.byMethod {
		byMethod[k] = v
	}
	return model.Stats{
		Total:    s.count,
		Bytes:    s.totalBytes,
		ByHost:   byHost,
		ByMethod: byMethod,
	}
}

// Records returns a copy of every in-memory record, oldest first.
func (s *Store) Records() []model.Record {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.Record, 0, s.count)
	for pos := s.seq - int64(s.count); pos < s.seq; pos++ {
		r := s.records[pos%int64(len(s.records))]
		if r.ID == pos+1 {
			out = append(out, r)
		}
	}
	return out
}

// ExportJSONL writes every in-memory record to a new JSONL file.
func (s *Store) ExportJSONL(dest string) (string, error) {
	records := s.Records()
	if dest == "" {
		dest = filepath.Join(s.outputDir, fmt.Sprintf("ec-export-%d.jsonl", time.Now().UnixMilli()))
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return "", err
	}
	f, err := os.Create(dest)
	if err != nil {
		return "", err
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	for _, r := range records {
		data, err := json.Marshal(r)
		if err != nil {
			continue
		}
		_, _ = w.Write(data)
		_ = w.WriteByte('\n')
	}
	return dest, w.Flush()
}

// ExportHAR writes the in-memory records as HAR 1.2.
func (s *Store) ExportHAR(dest string) (string, error) {
	records := s.Records()
	if dest == "" {
		dest = filepath.Join(s.outputDir, fmt.Sprintf("ec-export-%d.har", time.Now().UnixMilli()))
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return "", err
	}
	har := toHAR(records)
	data, err := json.MarshalIndent(har, "", "  ")
	if err != nil {
		return "", err
	}
	return dest, os.WriteFile(dest, data, 0o644)
}

type harLog struct {
	Log harRoot `json:"log"`
}

type harRoot struct {
	Version string     `json:"version"`
	Creator harCreator `json:"creator"`
	Entries []harEntry `json:"entries"`
}

type harCreator struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type harEntry struct {
	StartedDateTime string      `json:"startedDateTime"`
	Time            int64       `json:"time"`
	Request         harRequest  `json:"request"`
	Response        harResponse `json:"response"`
	Cache           struct{}    `json:"cache"`
	Timings         harTimings  `json:"timings"`
	Source          string      `json:"_source"`
}

type harRequest struct {
	Method      string      `json:"method"`
	URL         string      `json:"url"`
	HTTPVersion string      `json:"httpVersion"`
	Cookies     []any       `json:"cookies"`
	Headers     []harHeader `json:"headers"`
	QueryString []harPair   `json:"queryString"`
	PostData    *harPost    `json:"postData,omitempty"`
	HeadersSize int         `json:"headersSize"`
	BodySize    int         `json:"bodySize"`
}

type harResponse struct {
	Status      int         `json:"status"`
	StatusText  string      `json:"statusText"`
	HTTPVersion string      `json:"httpVersion"`
	Cookies     []any       `json:"cookies"`
	Headers     []harHeader `json:"headers"`
	Content     harContent  `json:"content"`
	RedirectURL string      `json:"redirectURL"`
	HeadersSize int         `json:"headersSize"`
	BodySize    int         `json:"bodySize"`
}

type harHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harPair struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harPost struct {
	MimeType string `json:"mimeType"`
	Text     string `json:"text"`
}

type harContent struct {
	Size     int    `json:"size"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text"`
}

type harTimings struct {
	Send    int   `json:"send"`
	Wait    int64 `json:"wait"`
	Receive int   `json:"receive"`
}

func toHAR(records []model.Record) harLog {
	entries := make([]harEntry, 0, len(records))
	for _, r := range records {
		reqHeaders := headerPairs(r.ReqHeaders)
		respHeaders := headerPairs(r.RespHeaders)
		var post *harPost
		if r.ReqBody != "" {
			ct := r.ReqContentType
			if ct == "" {
				ct = "application/octet-stream"
			}
			post = &harPost{MimeType: ct, Text: r.ReqBody}
		}
		redirect := ""
		for _, h := range respHeaders {
			if strings.EqualFold(h.Name, "location") {
				redirect = h.Value
				break
			}
		}
		entries = append(entries, harEntry{
			StartedDateTime: time.UnixMilli(r.Ts).Format(time.RFC3339Nano),
			Time:            r.DurationMs,
			Request: harRequest{
				Method: r.Method, URL: r.URL, HTTPVersion: orDefault(r.HTTPVersion, "HTTP/1.1"),
				Cookies: []any{}, Headers: reqHeaders, QueryString: queryPairs(r.URL),
				PostData: post, HeadersSize: -1, BodySize: len(r.ReqBody),
			},
			Response: harResponse{
				Status: r.Status, StatusText: r.StatusText,
				HTTPVersion: orDefault(r.HTTPVersion, "HTTP/1.1"),
				Cookies:     []any{}, Headers: respHeaders,
				Content: harContent{
					Size: len(r.RespBody), MimeType: orDefault(r.RespContentType, "application/octet-stream"),
					Text: r.RespBody,
				},
				RedirectURL: redirect, HeadersSize: -1, BodySize: len(r.RespBody),
			},
			Cache:   struct{}{},
			Timings: harTimings{Wait: r.DurationMs},
			Source:  "Httplog",
		})
	}
	return harLog{Log: harRoot{
		Version: "1.2",
		Creator: harCreator{Name: "Httplog", Version: "0.1.4"},
		Entries: entries,
	}}
}

func headerPairs(h model.HeaderMap) []harHeader {
	out := make([]harHeader, 0, len(h))
	for k, v := range h {
		out = append(out, harHeader{Name: k, Value: v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func queryPairs(raw string) []harPair {
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery == "" {
		return []harPair{}
	}
	vals, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return []harPair{}
	}
	out := make([]harPair, 0, len(vals))
	for k, vs := range vals {
		for _, v := range vs {
			out = append(out, harPair{Name: k, Value: v})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
