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

// connPeerFn resolves a client socket ("127.0.0.1:61071") to the CONNECT
// target and owning process. The proxy kernel logs only the client address on
// TLS handshake failures, so this is supplied by the mitm layer at startup.
type connPeerFn struct{ fn func(string) (string, string) }

var connPeer atomic.Pointer[connPeerFn]

// SetConnTargetResolver installs (or clears) the target lookup used to enrich
// TLS handshake error lines with the host the client actually wanted and the
// process that opened the socket.
func SetConnTargetResolver(fn func(string) (string, string)) {
	if fn == nil {
		connPeer.Store(nil)
		return
	}
	connPeer.Store(&connPeerFn{fn: fn})
}

func resolveConnPeer(addr string) (string, string) {
	holder := connPeer.Load()
	if holder == nil || holder.fn == nil {
		return "", ""
	}
	return holder.fn(addr)
}

// captureFilter decides whether a CONNECT target is one the user wants to
// capture. Without it, every app that uses the proxy (VS Code, WeChat, a
// browser) contributes to the "target app rejects our CA" counter, which made
// the warning point at EC while the rejections came from unrelated programs.
type captureFilter struct{ fn func(string) bool }

var captureHost atomic.Pointer[captureFilter]

// SetCaptureHostFilter installs (or clears) the host filter applied before a
// certificate rejection is counted.
func SetCaptureHostFilter(fn func(string) bool) {
	if fn == nil {
		captureHost.Store(nil)
		return
	}
	captureHost.Store(&captureFilter{fn: fn})
}

func isCaptureTarget(target string) bool {
	holder := captureHost.Load()
	if holder == nil || holder.fn == nil {
		return true
	}
	return holder.fn(target)
}

// tlsRejects counts how many times a client aborted a TLS handshake with an
// alert such as "unknown certificate". That is the fingerprint of a target app
// that does not trust the MITM root: the app reports its own network error and
// the capture list stays empty for that host, which is hard to diagnose from
// the UI. The counter is surfaced in Status so the UI can say so explicitly.
var tlsRejects atomic.Int64

// TLSRejects returns the number of client-side certificate rejections seen
// since the log was opened.
func TLSRejects() int64 { return tlsRejects.Load() }

// ResetTLSRejects clears the counter after the CA has been installed, so the UI
// stops showing rejections that happened before the certificate was trusted.
func ResetTLSRejects() { tlsRejects.Store(0) }

// rejectHook watches the proxy kernel's TLS handshake logs. go-mitmproxy logs
// client alerts as "remote error: tls: ..." from Proxy.attacker.httpsTlsDial.
//
// Only certificate alerts count. Other alerts (protocol version, no application
// protocol, unrecognized name) are unrelated to the CA: counting them made the
// UI claim "the target app does not trust the CA" while HTTPS captures were
// working, which sent debugging in the wrong direction.
type rejectHook struct{}

func (rejectHook) Levels() []logrus.Level { return logrus.AllLevels }

func (rejectHook) Fire(e *logrus.Entry) error {
	msg := e.Message
	if !strings.Contains(msg, "remote error: tls:") &&
		!strings.Contains(msg, "unknown certificate authority") {
		return nil
	}
	if !isCertAlert(msg) {
		return nil
	}
	// A server-side alert during our own upstream handshake is logged from a
	// different component; only count alerts raised by the client.
	if in, _ := e.Data["in"].(string); in != "" && in != "Proxy.attacker.httpsTlsDial" {
		return nil
	}
	// Only count hosts the user is trying to capture. A rejected connection to
	// an unrelated service says nothing about the CA being trusted for EC.
	if addr, _ := e.Data["host"].(string); addr != "" {
		if target, _ := resolveConnPeer(addr); target != "" && !isCaptureTarget(target) {
			return nil
		}
	}
	tlsRejects.Add(1)
	return nil
}

func isCertAlert(msg string) bool {
	lower := strings.ToLower(msg)
	for _, marker := range []string{
		"unknown certificate authority",
		"unknown certificate",
		"bad certificate",
		"certificate unknown",
		"unsupported certificate",
		"expired certificate",
		"certificate expired",
		"revoked certificate",
		"certificate revoked",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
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

	out := teeWriter{file: w, console: os.Stderr}
	log.SetOutput(out)
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	logrus.SetOutput(out)
	logrus.SetFormatter(&enrichFormatter{base: &logrus.TextFormatter{DisableColors: true, FullTimestamp: true}})
	tlsRejects.Store(0)
	logrus.AddHook(rejectHook{})
	return w, nil
}

// enrichFormatter adds the CONNECT target and owning process to TLS handshake
// errors from the proxy kernel. Those entries otherwise contain only the
// client's ephemeral port, which makes "unknown certificate" impossible to
// attribute to EC or any other app.
type enrichFormatter struct{ base logrus.Formatter }

// proxyDisplayAddr is the public entry clients connect to. The proxy kernel is
// started on a loopback-only port behind a protocol multiplexer, so its own
// "Proxy start listen at ..." line would otherwise name that internal port.
var proxyDisplayAddr atomic.Value

// SetProxyDisplayAddr rewrites the proxy kernel's startup line to show the
// address users actually configured.
func SetProxyDisplayAddr(addr string) {
	proxyDisplayAddr.Store(addr)
}

func (f *enrichFormatter) Format(e *logrus.Entry) ([]byte, error) {
	if strings.HasPrefix(e.Message, "Proxy start listen at ") {
		if addr, _ := proxyDisplayAddr.Load().(string); addr != "" {
			cp := *e
			cp.Message = "代理入口已启动：" + addr + "（HTTP 与 SOCKS5 自动识别）"
			return f.base.Format(&cp)
		}
	}
	if in, _ := e.Data["in"].(string); in == "Proxy.attacker.httpsTlsDial" {
		msg := e.Message
		if note := tlsAbortNote(msg); note != "" {
			// A browser opens several speculative connections per host and
			// drops the unused ones. Those show up as read resets on the
			// handshake and look like certificate failures, which sends
			// debugging in the wrong direction.
			msg += note
		}
		addr, _ := e.Data["host"].(string)
		if target, process := resolveConnPeer(addr); target != "" {
			msg = fmt.Sprintf("%s（目标 %s", msg, target)
			if process != "" {
				msg += "，进程 " + process
			}
			msg += "）"
		}
		if msg != e.Message {
			cp := *e
			cp.Message = msg
			return f.base.Format(&cp)
		}
	}
	return f.base.Format(e)
}

// tlsAbortNote explains a connection-level handshake abort. Certificate
// rejections arrive as "remote error: tls: ..." alerts and are deliberately
// left alone; these are the silent resets a client sends for a socket it no
// longer needs.
func tlsAbortNote(msg string) string {
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "remote error: tls:") {
		return ""
	}
	benign := lower == "eof"
	if !benign {
		for _, marker := range []string{
			"wsarecv:",
			"connection reset by peer",
			"client disconnected",
			"use of closed network connection",
		} {
			if strings.Contains(lower, marker) {
				benign = true
				break
			}
		}
	}
	if !benign {
		return ""
	}
	return "（客户端提前关闭连接，通常是浏览器预连接或切换页面，不是证书问题）"
}

// teeWriter mirrors log lines to the console without letting a console failure
// drop the file write. io.MultiWriter stops at the first writer that errors, and
// a Windows GUI process usually has an invalid stderr handle: that made every
// log line vanish while the file itself existed and stayed empty.
type teeWriter struct {
	file    io.Writer
	console io.Writer
}

func (t teeWriter) Write(p []byte) (int, error) {
	n, err := t.file.Write(p)
	if t.console != nil {
		_, _ = t.console.Write(p)
	}
	return n, err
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
