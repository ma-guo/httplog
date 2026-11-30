// Package logging writes runtime logs to a size-capped local file. Request
// errors from the proxy kernel and application messages both land here, so a
// user can inspect what happened even after the window is closed.
//
// The log is diagnostic only: once it grows past 1 MiB the file is deleted and
// recreated, so it never accumulates on disk.
package logging

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/sirupsen/logrus"
)

const defaultMaxBytes = 1 << 20 // 1 MiB

// tlsRejects counts how many times a client aborted a TLS handshake with an
// alert such as "unknown certificate". That is the fingerprint of a target app
// that does not trust the MITM root: the app reports its own network error and
// the capture list stays empty for that host, which is hard to diagnose from
// the UI. The counter is surfaced in Status so the UI can say so explicitly.
var tlsRejects atomic.Int64

// TLSRejects returns the number of client-side certificate rejections seen
// since the log was opened.
func TLSRejects() int64 { return tlsRejects.Load() }

// rejectHook watches the proxy kernel's TLS handshake logs. go-mitmproxy logs
// client alerts as "remote error: tls: ..." from Proxy.attacker.httpsTlsDial.
type rejectHook struct{}

func (rejectHook) Levels() []logrus.Level { return logrus.AllLevels }

func (rejectHook) Fire(e *logrus.Entry) error {
	msg := e.Message
	if !strings.Contains(msg, "remote error: tls:") &&
		!strings.Contains(msg, "unknown certificate authority") &&
		!strings.Contains(msg, "bad certificate") {
		return nil
	}
	// A server-side alert during our own upstream handshake is logged from a
	// different component; only count alerts raised by the client.
	if in, _ := e.Data["in"].(string); in != "" && in != "Proxy.attacker.httpsTlsDial" {
		return nil
	}
	tlsRejects.Add(1)
	return nil
}

// Writer is a size-capped file writer safe for concurrent use.
type Writer struct {
	mu       sync.Mutex
	dir      string
	name     string
	maxBytes int64
	file     *os.File
	size     int64
}

// Setup opens dir/httplog.log and points both the standard logger and the
// proxy kernel's logrus logger at it, while keeping stderr for development.
func Setup(dir string) (*Writer, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("创建日志目录失败: %w", err)
	}
	w := &Writer{
		dir:      dir,
		name:     "httplog.log",
		maxBytes: defaultMaxBytes,
	}
	// Older builds kept rotated copies; they are no longer useful.
	for i := 1; i <= 9; i++ {
		_ = os.Remove(w.Path() + fmt.Sprintf(".%d", i))
	}
	if err := w.open(); err != nil {
		return nil, err
	}

	out := io.MultiWriter(os.Stderr, w)
	log.SetOutput(out)
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	logrus.SetOutput(out)
	logrus.SetFormatter(&logrus.TextFormatter{DisableColors: true, FullTimestamp: true})
	tlsRejects.Store(0)
	logrus.AddHook(rejectHook{})
	return w, nil
}

// Path returns the current log file path.
func (w *Writer) Path() string { return filepath.Join(w.dir, w.name) }

// Close flushes and closes the file.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

func (w *Writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		if err := w.open(); err != nil {
			return 0, err
		}
	}
	if w.size+int64(len(p)) > w.maxBytes {
		if err := w.reset(); err != nil {
			return 0, err
		}
	}
	// Never let a single huge stack trace push the file past the cap.
	origLen := len(p)
	if int64(len(p)) > w.maxBytes {
		p = p[:w.maxBytes]
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	if err == nil && n < origLen {
		n = origLen
	}
	return n, err
}

func (w *Writer) open() error {
	f, err := os.OpenFile(w.Path(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("打开日志文件失败: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	// A previous run may have left the file over the cap.
	if info.Size() > w.maxBytes {
		_ = f.Close()
		_ = os.Remove(w.Path())
		f, err = os.OpenFile(w.Path(), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return fmt.Errorf("打开日志文件失败: %w", err)
		}
		if info, err = f.Stat(); err != nil {
			_ = f.Close()
			return err
		}
	}
	w.file = f
	w.size = info.Size()
	return nil
}

// reset deletes the current file and starts a fresh one.
func (w *Writer) reset() error {
	if w.file != nil {
		_ = w.file.Close()
		w.file = nil
	}
	_ = os.Remove(w.Path())
	w.size = 0
	return w.open()
}
