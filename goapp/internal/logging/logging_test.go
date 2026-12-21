package logging

import (
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
)

func TestSetupWritesAndResets(t *testing.T) {
	dir := t.TempDir()
	w, err := Setup(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	if _, err := w.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(w.Path())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "hello") {
		t.Fatalf("log content = %q", data)
	}

	// 超过上限会删除旧内容：不保留备份。
	w.maxBytes = int64(len("hello\n"))
	if _, err := w.Write([]byte("second\n")); err != nil {
		t.Fatal(err)
	}
	cur, err := os.ReadFile(w.Path())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(cur), "hello") || !strings.Contains(string(cur), "second") {
		t.Fatalf("current log = %q", cur)
	}
	if _, err := os.Stat(w.Path() + ".1"); !os.IsNotExist(err) {
		t.Errorf("backup file should not exist: %v", err)
	}
}

func TestOpenTruncatesOversizedFile(t *testing.T) {
	dir := t.TempDir()
	w := &Writer{dir: dir, name: "httplog.log", maxBytes: 10}
	if err := os.WriteFile(w.Path(), []byte("this file is already too large"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := w.open(); err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if w.size != 0 {
		t.Fatalf("size = %d, want 0", w.size)
	}
	if _, err := w.Write([]byte("fresh")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(w.Path())
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "fresh" {
		t.Fatalf("content = %q", data)
	}
}

func TestPathInDir(t *testing.T) {
	dir := t.TempDir()
	w, err := Setup(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if filepath.Dir(w.Path()) != dir {
		t.Errorf("path %q not under %q", w.Path(), dir)
	}
}

type brokenWriter struct{}

func (brokenWriter) Write(p []byte) (int, error) {
	return 0, errors.New("invalid handle")
}

// Windows GUI 进程没有可用的 stderr。io.MultiWriter 会在
// 第一个失败的 writer 处停止，导致 log.SetOutput 在每行到达文件前
// 就把它丢掉。teeWriter 无论控制台如何都必须继续写文件。
func TestTeeWriterKeepsFileWhenConsoleFails(t *testing.T) {
	dir := t.TempDir()
	w := &Writer{dir: dir, name: "httplog.log", maxBytes: 1 << 20}
	if err := w.open(); err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	log.SetOutput(teeWriter{file: w, console: brokenWriter{}})
	defer log.SetOutput(os.Stderr)
	log.Print("still here")

	data, err := os.ReadFile(w.Path())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "still here") {
		t.Fatalf("log content = %q", data)
	}
}

func TestConsoleWriterSkipsNonTerminal(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if got := consoleWriter(w); got != nil {
		t.Fatalf("管道 stderr 不应作为控制台输出: %T", got)
	}

	f, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if got := consoleWriter(f); got != nil {
		t.Fatalf("普通文件 stderr 不应作为控制台输出: %T", got)
	}
}

func TestRejectHookCountsOnlyCertificateAlerts(t *testing.T) {
	tlsRejects.Store(0)
	defer tlsRejects.Store(0)
	h := rejectHook{}
	fire := func(msg, in string) {
		_ = h.Fire(&logrus.Entry{Message: msg, Data: logrus.Fields{"in": in}})
	}

	fire("remote error: tls: protocol version not supported", "Proxy.attacker.httpsTlsDial")
	if got := TLSRejects(); got != 0 {
		t.Fatalf("protocol-version alert counted as certificate rejection: %d", got)
	}

	fire("remote error: tls: unknown certificate authority", "Proxy.attacker.httpsTlsDial")
	fire("remote error: tls: bad certificate", "Proxy.attacker.httpsTlsDial")
	if got := TLSRejects(); got != 2 {
		t.Fatalf("certificate alerts = %d, want 2", got)
	}

	// 上游握手告警不是客户端拒绝我们的 CA。
	fire("remote error: tls: unknown certificate authority", "Proxy.attacker.httpsTlsDialUpstream")
	if got := TLSRejects(); got != 2 {
		t.Fatalf("upstream alert counted: %d", got)
	}
}

func TestEnrichFormatterAddsConnectTarget(t *testing.T) {
	SetConnTargetResolver(func(addr string) (string, string) {
		if addr == "127.0.0.1:61071" {
			return "html.workec.com:443", "Ec.exe pid 1234"
		}
		return "", ""
	})
	defer SetConnTargetResolver(nil)

	f := &enrichFormatter{base: &logrus.TextFormatter{DisableColors: true, FullTimestamp: true}}
	out, err := f.Format(&logrus.Entry{
		Message: "remote error: tls: unknown certificate",
		Data: logrus.Fields{
			"in":   "Proxy.attacker.httpsTlsDial",
			"host": "127.0.0.1:61071",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "目标 html.workec.com:443") {
		t.Fatalf("formatted line missing target: %s", out)
	}
	if !strings.Contains(string(out), "进程 Ec.exe pid 1234") {
		t.Fatalf("formatted line missing process: %s", out)
	}
}

func TestRejectHookIgnoresUncapturedHosts(t *testing.T) {
	tlsRejects.Store(0)
	defer func() {
		tlsRejects.Store(0)
		SetConnTargetResolver(nil)
		SetCaptureHostFilter(nil)
	}()
	SetConnTargetResolver(func(addr string) (string, string) {
		switch addr {
		case "127.0.0.1:1":
			return "mcs.zijieapi.com:443", "Code.exe pid 1"
		default:
			return "crmsvc.workec.com:443", "Ec.exe pid 2"
		}
	})
	SetCaptureHostFilter(func(host string) bool {
		return strings.Contains(host, "workec.com")
	})

	h := rejectHook{}
	fire := func(addr string) {
		_ = h.Fire(&logrus.Entry{
			Message: "remote error: tls: unknown certificate",
			Data: logrus.Fields{
				"in":   "Proxy.attacker.httpsTlsDial",
				"host": addr,
			},
		})
	}

	fire("127.0.0.1:1")
	if got := TLSRejects(); got != 0 {
		t.Fatalf("unrelated host counted: %d", got)
	}
	fire("127.0.0.1:2")
	if got := TLSRejects(); got != 1 {
		t.Fatalf("captured host not counted: %d", got)
	}
}

// 浏览器会开预连接套接字并丢弃未使用的。代理
// 内核把这些报告为读重置，看起来像证书失败，
// 除非日志里另有说明。
func TestTLSAbortNoteExplainsSilentResets(t *testing.T) {
	benign := []string{
		"EOF",
		`read tcp 127.0.0.1:8899->127.0.0.1:52563: wsarecv: An established connection was aborted by the software in your host machine.`,
		"read tcp 10.0.0.2:1->1.1.1.1:443: read: connection reset by peer",
		"client disconnected",
		"use of closed network connection",
	}
	for _, msg := range benign {
		if note := tlsAbortNote(msg); note == "" {
			t.Errorf("no note for %q", msg)
		}
	}
	// 真正的证书告警仍必须指向 CA。
	if note := tlsAbortNote("remote error: tls: unknown certificate"); note != "" {
		t.Fatalf("certificate alert annotated as benign: %q", note)
	}
}

func TestEnrichFormatterLeavesCertificateAlertsAlone(t *testing.T) {
	SetConnTargetResolver(func(addr string) (string, string) {
		return "html.workec.com:443", "Ec.exe pid 1234"
	})
	defer SetConnTargetResolver(nil)

	f := &enrichFormatter{base: &logrus.TextFormatter{DisableColors: true, FullTimestamp: true}}
	out, err := f.Format(&logrus.Entry{
		Message: "remote error: tls: unknown certificate",
		Data: logrus.Fields{
			"in":   "Proxy.attacker.httpsTlsDial",
			"host": "127.0.0.1:61071",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "不是证书问题") {
		t.Fatalf("certificate alert mislabelled: %s", out)
	}
}
