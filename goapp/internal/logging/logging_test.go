package logging

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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

	// Crossing the cap deletes the old content: no backups are kept.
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
