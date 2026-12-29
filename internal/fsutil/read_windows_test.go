//go:build windows

package fsutil

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// Another process that rewrites the file (Git, here a handle that shares nothing) delays a read and does not fail it.
func TestReadFileWaitsForAFileHeldByAnotherProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.yml")
	if err := os.WriteFile(path, []byte("tokens: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(path); !errors.Is(err, errorSharingViolation) {
		t.Fatalf("the file is not held, so the test shows nothing: %v", err)
	}
	go func() {
		time.Sleep(20 * time.Millisecond)
		_ = windows.CloseHandle(h)
	}()
	b, err := ReadFile(path)
	if err != nil || string(b) != "tokens: []\n" {
		t.Fatalf("%q, %v", b, err)
	}
}
