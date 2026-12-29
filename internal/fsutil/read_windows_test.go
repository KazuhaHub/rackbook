//go:build windows

package fsutil

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A file that another handle holds delays a read and does not fail it. The first byte is locked, which Windows enforces for
// every other handle, also one of the same process.
func TestReadFileWaitsForAFileHeldByAnotherHandle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.yml")
	if err := os.WriteFile(path, []byte("tokens: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	released := make(chan struct{})
	release := func() {
		_ = f.Close()
		close(released)
	}
	if err := lockFile(f); err != nil {
		release()
		t.Fatal(err)
	}
	if b, err := os.ReadFile(path); !errors.Is(err, errorLockViolation) {
		release()
		t.Fatalf("the file is not held, so the test shows nothing: %q, %v", b, err)
	}
	go func() {
		time.Sleep(20 * time.Millisecond)
		release()
	}()
	b, err := ReadFile(path)
	<-released
	if err != nil || string(b) != "tokens: []\n" {
		t.Fatalf("%q, %v", b, err)
	}
}
