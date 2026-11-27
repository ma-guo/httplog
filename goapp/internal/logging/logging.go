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
	"sync"

	"github.com/sirupsen/logrus"
)

const defaultMaxBytes = 1 << 20 // 1 MiB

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
