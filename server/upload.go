package main

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// maxUploadBytes caps one request. It is intentionally generous: the
	// client may batch a backlog of daily JSONL archives into a single POST.
	maxUploadBytes = 1 << 30 // 1 GiB
	filePerm       = 0o644
	dirPerm        = 0o755
)

// uploadHandler receives the multipart archives sent by Httplog. Every part
// with a filename is stored in dir; parts without a filename (regular form
// fields) are ignored.
type uploadHandler struct {
	token          string
	dir            string
	log            *log.Logger
	trustedProxies []*net.IPNet
}

func (h *uploadHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "只接受 POST", http.StatusMethodNotAllowed)
		return
	}
	remote := h.clientIP(r)
	if header := r.Header.Get("Authorization"); !validBearer(header, h.token) {
		// Record the failure without ever writing the supplied credentials.
		h.log.Printf("认证失败：%s from %s（%s %s）",
			authFailureReason(header), remote, r.Method, r.URL.Path)
		w.Header().Set("WWW-Authenticate", `Bearer realm="httplog"`)
		http.Error(w, "未授权：Bearer token 不匹配", http.StatusUnauthorized)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes)
	mr, err := r.MultipartReader()
	if err != nil {
		http.Error(w, "请求必须是 multipart/form-data", http.StatusUnsupportedMediaType)
		return
	}

	start := time.Now()
	var saved []string
	rollback := func() {
		for _, name := range saved {
			if err := os.Remove(filepath.Join(h.dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				h.log.Printf("回滚删除 %s 失败: %v", name, err)
			}
		}
		saved = nil
	}

	var total int64
	var parts, renamed int
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			rollback()
			h.log.Printf("读取上传内容失败 from %s: %v", remote, err)
			writeBodyError(w, err)
			return
		}

		rawName := part.FileName()
		if rawName == "" {
			part.Close()
			continue
		}

		clean := safeFileName(rawName)
		file, finalName, err := createUnique(h.dir, clean)
		if err != nil {
			part.Close()
			rollback()
			h.log.Printf("保存 %q 失败 from %s: %v", rawName, remote, err)
			http.Error(w, "保存文件失败", http.StatusInternalServerError)
			return
		}

		n, copyErr := io.CopyBuffer(file, part, make([]byte, 256*1024))
		closeErr := file.Close()
		part.Close()
		if copyErr != nil || closeErr != nil {
			if copyErr == nil {
				copyErr = closeErr
			}
			_ = os.Remove(filepath.Join(h.dir, finalName))
			rollback()
			h.log.Printf("写入 %s 失败 from %s: %v", finalName, remote, copyErr)
			writeBodyError(w, copyErr)
			return
		}

		parts++
		total += n
		saved = append(saved, finalName)
		if finalName != clean {
			renamed++
		}
	}

	if parts == 0 {
		http.Error(w, "没有收到文件：请用 files 字段上传", http.StatusBadRequest)
		return
	}

	h.log.Printf("接收 %d 个文件 %s（重名改名 %d 个）from %s，用时 %.1f ms",
		parts, formatBytes(total), renamed, remote, float64(time.Since(start).Microseconds())/1000)

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "success")
}

// clientIP returns the caller's address. Headers are only honored when the
// direct peer is a configured proxy; otherwise anyone could spoof them.
//
// X-Forwarded-For is read from right to left: the rightmost entries are the
// proxies that appended to it, and the first address that is not itself a
// trusted proxy is the client.
func (h *uploadHandler) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer := net.ParseIP(strings.TrimSpace(host))
	if peer == nil {
		return r.RemoteAddr
	}
	if !h.isTrustedProxy(peer) {
		return peer.String()
	}

	var leftmost string
	if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
		parts := strings.Split(forwarded, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			ip := net.ParseIP(strings.TrimSpace(parts[i]))
			if ip == nil {
				continue
			}
			leftmost = ip.String()
			if !h.isTrustedProxy(ip) {
				return ip.String()
			}
		}
	}
	if leftmost != "" {
		return leftmost
	}
	if realIP := net.ParseIP(strings.TrimSpace(r.Header.Get("X-Real-IP"))); realIP != nil {
		return realIP.String()
	}
	return peer.String()
}

func (h *uploadHandler) isTrustedProxy(ip net.IP) bool {
	for _, network := range h.trustedProxies {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// validBearer compares the Authorization header with the configured token in
// constant time. The scheme is matched case-insensitively, as RFC 7235 allows.
func validBearer(header, token string) bool {
	const prefix = "bearer "
	if len(header) <= len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return false
	}
	got := strings.TrimSpace(header[len(prefix):])
	return subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}

// authFailureReason explains a rejected request for the log. It only looks at
// the header shape, so the token itself is never written to disk.
func authFailureReason(header string) string {
	header = strings.TrimSpace(header)
	switch {
	case header == "":
		return "缺少 Authorization 头"
	case len(header) <= len("bearer ") || !strings.EqualFold(header[:len("bearer ")], "bearer "):
		return "Authorization 不是 Bearer 格式"
	default:
		return "Bearer token 不匹配"
	}
}

// safeFileName strips directories and control characters so a client can
// never escape the save directory, while keeping the original name otherwise.
func safeFileName(raw string) string {
	name := strings.ReplaceAll(raw, `\`, "/")
	name = path.Base(name)
	name = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '_'
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." || name == "/" {
		return "upload"
	}
	if len(name) > 180 {
		ext := filepath.Ext(name)
		if len(ext) > 20 {
			ext = ""
		}
		stem := strings.TrimSuffix(name, ext)
		name = truncateUTF8(stem, 180-len(ext)) + ext
	}
	return name
}

func truncateUTF8(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(s) <= max {
		return s
	}
	for max > 0 && !utf8.RuneStart(s[max]) {
		max--
	}
	return s[:max]
}

// createUnique opens a new file without ever overwriting an existing one.
// Collisions get a numeric suffix: ec-2026-11-28.jsonl, ec-2026-11-28-1.jsonl,
// ec-2026-11-28-2.jsonl, ... O_EXCL also makes this safe across concurrent
// requests.
func createUnique(dir, name string) (*os.File, string, error) {
	ext := filepath.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	if stem == "" {
		stem = "upload"
	}
	for i := 0; i < 10000; i++ {
		candidate := name
		if i > 0 {
			candidate = fmt.Sprintf("%s-%d%s", stem, i, ext)
		}
		f, err := os.OpenFile(filepath.Join(dir, candidate), os.O_WRONLY|os.O_CREATE|os.O_EXCL, filePerm)
		if err == nil {
			return f, candidate, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, "", err
		}
	}
	return nil, "", fmt.Errorf("与 %s 同名的文件过多", name)
}

func writeBodyError(w http.ResponseWriter, err error) {
	var maxErr *http.MaxBytesError
	if errors.As(err, &maxErr) {
		http.Error(w, "请求体超过 1 GiB 上限", http.StatusRequestEntityTooLarge)
		return
	}
	http.Error(w, "读取上传内容失败", http.StatusBadRequest)
}

func formatBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
