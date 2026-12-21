package main

import (
	"bytes"
	"crypto/ed25519"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/kazuhahub/rackbook/internal/audit"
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
	if !strings.HasPrefix(out, pin+"\n") || !strings.Contains(out, "rackbookKeys") || !strings.HasPrefix(pin, "sha256//") {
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

// Under --read-only the console is switched off for every action, but the flags are still checked and the key still loaded: a
// wrong key file stops the start, a good one gives the client and a warning.
func TestInfraConsoleReadOnlyStillLoadsTheKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "console.key")
	if _, err := infraconsole.CreateKeyFile(keyFile); err != nil {
		t.Fatal(err)
	}
	newFlags := func(args ...string) *pflag.FlagSet {
		f := pflag.NewFlagSet("t", pflag.ContinueOnError)
		f.Bool("infra-console", false, "")
		f.String("infra-console-socket", "", "")
		f.String("infra-console-key-file", "", "")
		if err := f.Parse(args); err != nil {
			t.Fatal(err)
		}
		return f
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	auditLog, err := audit.Open(filepath.Join(dir, "audit"), audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer auditLog.Close()
	c, err := newInfraConsole(newFlags("--infra-console", "--infra-console-socket", filepath.Join(dir, "c.sock"), "--infra-console-key-file", keyFile), auditLog, true, logger)
	if err != nil || c == nil || !strings.Contains(logs.String(), "--read-only switches the infra console off") {
		t.Fatalf("%v %v %s", c, err, logs.String())
	}
	if _, err := newInfraConsole(newFlags("--infra-console", "--infra-console-socket", filepath.Join(dir, "c.sock"), "--infra-console-key-file", filepath.Join(dir, "none")), auditLog, true, logger); err == nil {
		t.Error("a missing key file was accepted under --read-only")
	}
}
