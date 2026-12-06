//go:build !windows

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/accounts"
	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/statekey"
)

const captchaCLISecret = "cli-provider-secret-4242424242"

// runIn is run with standard input.
func runIn(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	var out, errb bytes.Buffer
	root := newRoot()
	root.SetIn(strings.NewReader(stdin))
	root.SetOut(&out)
	root.SetErr(&errb)
	root.SetArgs(args)
	err := root.Execute()
	return out.String() + errb.String(), err
}

func auditText(t *testing.T, dir string) string {
	t.Helper()
	var sb strings.Builder
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			if b, err := os.ReadFile(p); err == nil {
				sb.Write(b)
			}
		}
		return nil
	})
	return sb.String()
}

// With the server stopped, `accounts captcha-secret set` reads the secret from standard input, stores it encrypted in secrets.enc as an
// audited change, and prints nothing of it; `clear` removes it.
func TestCaptchaSecretCommandOffline(t *testing.T) {
	f := newAccountsFixture(t)
	out, err := runIn(t, captchaCLISecret+"\n", f.args("accounts", "captcha-secret", "set", "--provider", "turnstile", "--operator", "ops")...)
	if err != nil || !strings.Contains(out, "stored in secrets.enc") || !strings.Contains(out, "working on the files") {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Contains(out, captchaCLISecret) {
		t.Fatal("the command printed the secret")
	}
	raw, err := os.ReadFile(accounts.SecretsPath(f.state))
	if err != nil || bytes.Contains(raw, []byte(captchaCLISecret)) {
		t.Fatal("secrets.enc is missing or holds the secret in the clear")
	}
	if strings.Contains(auditText(t, f.state), captchaCLISecret) {
		t.Fatal("the secret is in the state directory in the clear")
	}
	if list, err := run(t, f.args("accounts", "list")...); err != nil || !strings.Contains(list, "has_captcha_secret=true") || strings.Contains(list, captchaCLISecret) {
		t.Fatalf("%v\n%s", err, list)
	}
	l, err := audit.Open(filepath.Join(f.state, "audit"), audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var found *audit.Event
	_ = l.EachEvent("", func(e audit.Event, _ string) bool {
		if e.Event == "settings_secret_set" {
			found = &e
		}
		return true
	})
	l.Close()
	if found == nil || found.Method != "cli" || strings.Join(found.Detail, ",") == "" || !strings.Contains(strings.Join(found.Detail, ","), "operator:ops") || !strings.Contains(strings.Join(found.Detail, ","), "name:captcha_secret:turnstile") {
		t.Fatalf("%+v", found)
	}

	// what is refused changes nothing
	for name, in := range map[string]string{"empty": "\n", "short": "abc\n", "spaces": "has some spaces here\n", "two lines": "first-line-secret\nsecond-line\n", "too long": strings.Repeat("a", 5000)} {
		if out, err := runIn(t, in, f.args("accounts", "captcha-secret", "set", "--provider", "turnstile", "--operator", "ops")...); err == nil || strings.Contains(out, "stored in") {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
	// a file with a secret must not be readable by others
	file := filepath.Join(t.TempDir(), "s")
	if err := os.WriteFile(file, []byte("file-provider-secret-12345\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := runIn(t, "", f.args("accounts", "captcha-secret", "set", "--secret-file", file, "--provider", "turnstile", "--operator", "ops")...); err == nil || !strings.Contains(err.Error(), "can be read by other users") {
		t.Fatalf("%v\n%s", err, out)
	}
	if err := os.Chmod(file, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runIn(t, "", f.args("accounts", "captcha-secret", "set", "--secret-file", file, "--provider", "turnstile", "--operator", "ops")...); err != nil || strings.Contains(out, "file-provider-secret") {
		t.Fatalf("%v\n%s", err, out)
	}
	// the command never takes the secret as an argument
	if _, err := runIn(t, "", f.args("accounts", "captcha-secret", "set", "an-argument-secret-1234", "--provider", "turnstile", "--operator", "ops")...); err == nil {
		t.Fatal("an argument must be refused")
	}
	// clear asks, and --yes skips it
	if out, err := runIn(t, "no\n", f.args("accounts", "captcha-secret", "clear", "--operator", "ops")...); err == nil || !strings.Contains(err.Error(), "not confirmed") {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err := runIn(t, "", f.args("accounts", "captcha-secret", "clear", "--yes", "--operator", "ops")...); err != nil || !strings.Contains(out, "cleared") {
		t.Fatalf("%v\n%s", err, out)
	}
	if list, _ := run(t, f.args("accounts", "list")...); !strings.Contains(list, "has_captcha_secret=false") {
		t.Fatal(list)
	}
	// the environment of this shell is mentioned, never used by the command
	t.Setenv("RACKBOOK_CAPTCHA_SECRET", "shell-env-secret-0000000")
	out, err = runIn(t, captchaCLISecret+"\n", f.args("accounts", "captcha-secret", "set", "--provider", "turnstile", "--operator", "ops")...)
	if err != nil || !strings.Contains(out, "RACKBOOK_CAPTCHA_SECRET is set in this shell") || strings.Contains(out, "shell-env-secret") {
		t.Fatalf("%v\n%s", err, out)
	}
}

// A terminal would show the secret as it is typed: it is refused (standard input of a test run is not one, so this is the check
// itself, on a character device).
func TestCaptchaSecretIsNotReadFromATerminal(t *testing.T) {
	f := newAccountsFixture(t)
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Skip(err)
	}
	defer null.Close()
	var out bytes.Buffer
	root := newRoot()
	root.SetIn(null)
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(f.args("accounts", "captcha-secret", "set", "--provider", "turnstile", "--operator", "ops"))
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "pipe it in") {
		t.Fatalf("%v\n%s", err, out.String())
	}
}

// A server that runs: the secret is set over the admin channel and takes effect at once, the CSP of the sign-in page names the
// provider's origins and the other pages' does not, and an attempt carries the widget's parameters.
func TestServeCaptchaEndToEnd(t *testing.T) {
	if os.Getenv("RACKBOOK_NO_SIGNALS") != "" {
		t.Skip("signals are off")
	}
	fx := newAccountsFixture(t)
	sessionFile := writeKey(t, mustKey(t))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	t.Setenv("RACKBOOK_CAPTCHA_SECRET", "")
	args := append(serveArgs(t, fx.state, "--state-key-file", fx.keyFile, "--session-key-file", sessionFile), "--listen", addr)
	for i, a := range args {
		if a == "--config" {
			b, err := os.ReadFile(args[i+1])
			if err != nil {
				t.Fatal(err)
			}
			y := string(b) + "\nauth:\n  captcha: {enabled: true, provider: turnstile, site_key: 1x00000000000000000000AA, trigger: always}\n"
			if err := os.WriteFile(args[i+1], []byte(y), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	done := make(chan error, 1)
	var serveOut syncWriter
	go func() {
		root := newRoot()
		root.SetOut(&serveOut)
		root.SetErr(&serveOut)
		root.SetArgs(args)
		done <- root.Execute()
	}()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		// a server that has already ended cannot take the interrupt, and with no handler installed it would end this
		// whole test binary
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("serve: %v", err)
			}
			return
		default:
		}
		_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("serve: %v", err)
			}
		case <-time.After(15 * time.Second):
			t.Error("serve did not stop")
		}
	}
	defer stop()
	deadline := time.Now().Add(15 * time.Second)
	for {
		select {
		case err := <-done:
			// the server is gone, so there is nobody to take the interrupt that stop would send: without a handler it
			// would end the whole test binary, and every test after this one with it
			stopped = true
			t.Fatalf("serve ended: %v\n%s", err, serveOut.String())
		default:
		}
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the server does not listen:\n%s", serveOut.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	// the secret is set through the running server
	out, err := runIn(t, captchaCLISecret+"\n", fx.args("accounts", "captcha-secret", "set", "--provider", "turnstile", "--operator", "ops")...)
	if err != nil || strings.Contains(out, "working on the files") || strings.Contains(out, captchaCLISecret) || !strings.Contains(out, "stored in secrets.enc") {
		t.Fatalf("%v\n%s", err, out)
	}
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path string) *http.Response {
		resp, err := noRedirect.Get("http://" + addr + path)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp
	}
	login := get("/auth/login").Header.Get("Content-Security-Policy")
	for _, want := range []string{"script-src 'self' https://challenges.cloudflare.com;", "frame-src https://challenges.cloudflare.com;"} {
		if !strings.Contains(login, want) {
			t.Errorf("/auth/login: no %q in %s", want, login)
		}
	}
	for _, p := range []string{"/auth/local/reauth", "/auth/oidc/callback"} {
		if got := get(p).Header.Get("Content-Security-Policy"); strings.Contains(got, "cloudflare") {
			t.Errorf("%s: %s", p, got)
		}
	}
	if got := get("/").Header.Get("Content-Security-Policy"); strings.Contains(got, "cloudflare") || strings.Contains(got, "frame-src") {
		t.Errorf("the console: %s", got)
	}
	// an attempt carries what the widget needs
	req, _ := http.NewRequest("POST", "http://"+addr+"/auth/local/attempt", strings.NewReader(`{"context":"login"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var body struct {
		Captcha   bool
		Challenge map[string]any
	}
	err = json.NewDecoder(resp.Body).Decode(&body)
	resp.Body.Close()
	if err == nil && resp.StatusCode == 200 && (!body.Captcha || body.Challenge["provider"] != "turnstile" || body.Challenge["site_key"] != "1x00000000000000000000AA") {
		t.Errorf("%+v", body)
	}
	stop()
	if strings.Contains(serveOut.String(), captchaCLISecret) || strings.Contains(auditText(t, fx.state), captchaCLISecret) {
		t.Fatal("the secret is in the server's output or in the state directory in the clear")
	}
	_ = fmt.Sprint()
}

type syncWriter struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}
func (w *syncWriter) String() string { w.mu.Lock(); defer w.mu.Unlock(); return w.b.String() }

func mustKey(t *testing.T) *statekey.Key {
	t.Helper()
	k, err := statekey.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// RACKBOOK_CAPTCHA_SECRET is read once, first, and taken out of the environment, so that nothing the server starts inherits it.
func TestServeTakesTheCaptchaSecretOutOfTheEnvironment(t *testing.T) {
	t.Setenv("RACKBOOK_CAPTCHA_SECRET", "env-provider-secret-5555")
	if _, err := run(t, "serve", "--config", filepath.Join(t.TempDir(), "missing.yml")); err == nil {
		t.Fatal("serve with no config must fail")
	}
	if v := os.Getenv("RACKBOOK_CAPTCHA_SECRET"); v != "" {
		t.Fatal("the secret is still in the environment of the process")
	}
}

// A secrets.enc that cannot be read stops the start with what to do about it, naming the offline command.
func TestServeRefusesACorruptSecretsFileWithWhatToDo(t *testing.T) {
	fx := newAccountsFixture(t)
	if err := os.WriteFile(accounts.SecretsPath(fx.state), []byte("this is not an encrypted state file"), 0o600); err != nil {
		t.Fatal(err)
	}
	sessionFile := writeKey(t, mustKey(t))
	_, err := run(t, serveArgs(t, fx.state, "--state-key-file", fx.keyFile, "--session-key-file", sessionFile)...)
	if err == nil {
		t.Fatal("a corrupt secrets.enc must stop the start")
	}
	for _, want := range []string{"secrets.enc", "discard-store", "captcha-secret set", "backup"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not say %q: %v", want, err)
		}
	}
}
