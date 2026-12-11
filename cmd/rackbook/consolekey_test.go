package main

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/infraconsole"
)

func TestConsoleKeyInitAndPin(t *testing.T) {
	t.Parallel()
	p := filepath.Join(t.TempDir(), "console.key")
	out, err := run(t, "console-key", "init", "--key-file", p)
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	key, err := infraconsole.LoadKey(p)
	if err != nil {
		t.Fatal(err)
	}
	pin := infraconsole.Pin(key.Public().(ed25519.PublicKey))
	if !strings.HasPrefix(out, pin+"\n") || !strings.Contains(out, "infra_console_rackbook_keys") || !strings.HasPrefix(pin, "sha256//") {
		t.Errorf("init printed %q, want the pin %s and a hint", out, pin)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
			t.Errorf("mode %v", st.Mode().Perm())
		}
	}
	// the pin of the same file
	if out, err = run(t, "console-key", "pin", "--key-file", p); err != nil || out != pin+"\n" {
		t.Errorf("pin: %q %v", out, err)
	}
	// init never overwrites
	before, _ := os.ReadFile(p)
	if out, err = run(t, "console-key", "init", "--key-file", p); err == nil {
		t.Errorf("init over an existing key: %s", out)
	}
	if after, _ := os.ReadFile(p); string(after) != string(before) {
		t.Error("the key changed")
	}
}

func TestConsoleKeyPinRefusals(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if _, err := run(t, "console-key", "pin"); err == nil || !strings.Contains(err.Error(), "--key-file is required") {
		t.Errorf("no file: %v", err)
	}
	if _, err := run(t, "console-key", "init"); err == nil || !strings.Contains(err.Error(), "--key-file is required") {
		t.Errorf("init without a file: %v", err)
	}
	if _, err := run(t, "console-key", "pin", "--key-file", filepath.Join(dir, "none")); err == nil {
		t.Error("a missing file")
	}
	bad := filepath.Join(dir, "bad.key")
	if err := os.WriteFile(bad, []byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := run(t, "console-key", "pin", "--key-file", bad); err == nil {
		t.Error("garbage")
	}
	if runtime.GOOS != "windows" {
		open := filepath.Join(dir, "open.key")
		if _, err := infraconsole.CreateKeyFile(open); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(open, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := run(t, "console-key", "pin", "--key-file", open); err == nil || !strings.Contains(err.Error(), "chmod 600") {
			t.Errorf("a key others can read: %v", err)
		}
	}
}
