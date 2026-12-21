// logging 包把运行日志写入有大小上限的本地文件。代理内核的请求
// 错误和应用消息都落在同一个文件里，
// 窗口关闭后用户仍能查看发生了什么。
//
// 日志仅供诊断：超过 1 MiB 后文件会被删除并
// 重新创建，因此不会在磁盘上堆积。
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

// connPeerFn 把客户端套接字（"127.0.0.1:61071"）解析为 CONNECT
// 目标及所属进程。代理内核在 TLS 握手失败时只记录客户端地址，
// 因此由 mitm 层在启动时提供这个查询。
type connPeerFn struct{ fn func(string) (string, string) }

var connPeer atomic.Pointer[connPeerFn]

// SetConnTargetResolver 安装（或清除）目标查询，用于给
// TLS 握手错误补充客户端真正想访问的主机
// 以及打开该套接字的进程。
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

// captureFilter 判断某个 CONNECT 目标是否属于用户想捕获的范围。
// 没有它，所有走代理的应用（VS Code、微信、
// 浏览器）都会计入“目标应用拒绝本 CA”的计数，
// 导致告警指向 EC，而拒绝其实来自无关程序。
type captureFilter struct{ fn func(string) bool }

var captureHost atomic.Pointer[captureFilter]

// SetCaptureHostFilter 安装（或清除）主机过滤，
// 在统计证书拒绝次数前先应用。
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

// tlsRejects 统计客户端以 "unknown certificate" 之类的告警
// 中止 TLS 握手的次数。这是目标应用不信任
// 中间人根证书的典型特征：应用报网络错误，
// 该主机的记录列表一直为空，仅从界面很难判断
// 原因。计数会通过 Status 暴露给界面，让界面能明确提示。
var tlsRejects atomic.Int64

// TLSRejects 返回自日志打开以来观察到的
// 客户端证书拒绝次数。
func TLSRejects() int64 { return tlsRejects.Load() }

// ResetTLSRejects 在安装 CA 后清零计数，
// 避免界面继续显示证书受信任之前的拒绝。
func ResetTLSRejects() { tlsRejects.Store(0) }

// rejectHook 监听代理内核的 TLS 握手日志。go-mitmproxy 把
// 客户端告警记录为 Proxy.attacker.httpsTlsDial 的 "remote error: tls: ..."。
//
// 只统计证书相关告警。其他告警（协议版本、无应用协议、
// 未识别的名称）与 CA 无关：把它们算进去会让
// HTTPS 明明抓得到时界面却声称“目标应用不信任 CA”，
// 把排查引向错误方向。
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
	// 我们向上游握手时收到的服务端告警来自
	// 另一个组件；这里只统计客户端发出的告警。
	if in, _ := e.Data["in"].(string); in != "" && in != "Proxy.attacker.httpsTlsDial" {
		return nil
	}
	// 只统计用户想捕获的主机。发往
	// 无关服务的拒绝连接不能说明 EC 是否信任我们的 CA。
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

// Writer 是并发安全、带大小上限的文件写入器。
type Writer struct {
	mu       sync.Mutex
	dir      string
	name     string
	maxBytes int64
	file     *os.File
	size     int64
}

// Setup 打开 dir/httplog.log，并把标准 logger 和
// 代理内核的 logrus logger 都指向它，同时保留 stderr 供开发使用。
func Setup(dir string) (*Writer, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("创建日志目录失败: %w", err)
	}
	w := &Writer{
		dir:      dir,
		name:     "httplog.log",
		maxBytes: defaultMaxBytes,
	}
	// 旧版本会保留轮转副本，现在已不再需要。
	for i := 1; i <= 9; i++ {
		_ = os.Remove(w.Path() + fmt.Sprintf(".%d", i))
	}
	if err := w.open(); err != nil {
		return nil, err
	}

	out := teeWriter{file: w, console: consoleWriter(os.Stderr)}
	log.SetOutput(out)
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	logrus.SetOutput(out)
	logrus.SetFormatter(&enrichFormatter{base: &logrus.TextFormatter{DisableColors: true, FullTimestamp: true}})
	tlsRejects.Store(0)
	logrus.AddHook(rejectHook{})
	return w, nil
}

// enrichFormatter 给代理内核的 TLS 握手错误补充 CONNECT
// 目标和所属进程。那些日志原本只有
// 客户端的临时端口，导致 "unknown certificate" 无法
// 归因到 EC 或其他任何应用。
type enrichFormatter struct{ base logrus.Formatter }

// proxyDisplayAddr 是客户端连接的公开入口。代理内核运行在
// 协议多路复用器后面的回环端口上，所以它自己的
// "Proxy start listen at ..." 一行原本会显示那个内部端口。
var proxyDisplayAddr atomic.Value

// SetProxyDisplayAddr 改写代理内核的启动日志，
// 显示用户实际配置的地址。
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
			// 浏览器会为每个主机开多条预连接并
			// 丢弃未使用的连接。这些在握手阶段表现为读重置，
			// 看起来像证书失败，会把排查
			// 引向错误方向。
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

// tlsAbortNote 解释连接级别的握手中止。证书拒绝会以
// "remote error: tls: ..." 告警出现，这里刻意不处理；
// 这里处理的是客户端对不再需要的套接字
// 静默发出的重置。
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

// consoleWriter 只在 stderr 是交互终端时返回它。若 stderr 被重定向到
// 没有读取方的管道或普通文件，同步写控制台可能在管道缓冲写满后
// 永久阻塞；而 log.Printf 会在持有 logger 锁时等待它，导致整个
// 代理的日志与请求处理一起卡死。这种情况下只保留文件日志。
func consoleWriter(f *os.File) io.Writer {
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return nil
	}
	return f
}

// teeWriter 先写文件，再尽力写控制台，不会因为控制台失败
// 而丢掉文件写入。io.MultiWriter 遇到第一个出错的 writer 就停止，
// 而 Windows GUI 进程的 stderr 句柄通常无效：这会让每一行
// 日志都消失，文件存在却始终为空。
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

// Path 返回当前日志文件路径。
func (w *Writer) Path() string { return filepath.Join(w.dir, w.name) }

// Close 刷新并关闭文件。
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
	// 避免单个巨大的堆栈把文件撑过上限。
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
	// 上一次运行可能留下了超过上限的文件。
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

// reset 删除当前文件并重新开始。
func (w *Writer) reset() error {
	if w.file != nil {
		_ = w.file.Close()
		w.file = nil
	}
	_ = os.Remove(w.Path())
	w.size = 0
	return w.open()
}
