//go:build linux

package httpsapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/fleet/agent"
	"github.com/kazuhahub/rackbook/internal/fleet/jointoken"
)

func serveInstall(t *testing.T) []byte {
	t.Helper()
	h := newHub(t)
	srv := httptest.NewServer(h.s.Handler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/install")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") ||
		resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v", resp.StatusCode, resp.Header)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return buf.Bytes()
}

func writeScript(t *testing.T, body []byte) string {
	t.Helper()
	p := t.TempDir() + "/install.sh"
	if err := os.WriteFile(p, body, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestInstallIsServedAndParses(t *testing.T) {
	body := serveInstall(t)
	if !bytes.HasPrefix(body, []byte("#!/bin/sh\n")) {
		t.Fatalf("not a sh script: %.40q", body)
	}
	p := writeScript(t, body)
	for _, sh := range []string{"sh", "dash", "bash"} {
		path, err := exec.LookPath(sh)
		if err != nil {
			continue
		}
		args := []string{"-n", p}
		if sh == "bash" {
			args = []string{"--posix", "-n", p}
		}
		if out, err := exec.Command(path, args...).CombinedOutput(); err != nil {
			t.Errorf("%s -n: %v: %s", sh, err, out)
		}
	}
	if path, err := exec.LookPath("shellcheck"); err == nil {
		if out, err := exec.Command(path, "-s", "sh", p).CombinedOutput(); err != nil {
			t.Errorf("shellcheck: %v\n%s", err, out)
		}
	} else {
		t.Log("shellcheck is not installed; skipped")
	}
}

func TestInstallHoldsNoSecretAndNoHubDetails(t *testing.T) {
	s := string(serveInstall(t))
	for _, bad := range []string{"BEGIN ", "AGE-SECRET-KEY", "cloudflare", "ih1.ey"} {
		if strings.Contains(s, bad) {
			t.Errorf("the script contains %q", bad)
		}
	}
}

// The unit the script writes is the documented one, apart from the path of the binary.
func TestInstallEmbedsTheDocumentedUnit(t *testing.T) {
	unit, err := os.ReadFile("../../../docs/fleet/infra-agent.service")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(installScript, append([]byte("<<'UNIT'\n"), unit...)) {
		t.Error("the unit in install.sh differs from docs/fleet/infra-agent.service; copy it in again")
	}
}

func TestInstallHeadAndMethods(t *testing.T) {
	h := newHub(t)
	if code, _ := h.do(t, "POST", "/install", ""); code != 405 {
		t.Errorf("POST: %d", code)
	}
	req := httptest.NewRequest("HEAD", "https://hub.example.org/install", nil)
	rec := httptest.NewRecorder()
	h.s.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Body.Len() != 0 || rec.Header().Get("Content-Length") == "" {
		t.Errorf("HEAD: %d %d bytes", rec.Code, rec.Body.Len())
	}
	// rate limit per peer
	var last int
	for i := 0; i < 12; i++ {
		r := httptest.NewRequest("GET", "https://hub.example.org/install", nil)
		rc := httptest.NewRecorder()
		h.s.Handler().ServeHTTP(rc, r)
		last = rc.Code
	}
	if last != 429 {
		t.Errorf("12 quick requests: last status %d", last)
	}
}

func TestInstallWritesNoDeployKey(t *testing.T) {
	s := string(installScript)
	for _, bad := range []string{"ssh-keygen", "deploy_pub", "INFRA_AGENT_GITHUB_REPO"} {
		if strings.Contains(s, bad) {
			t.Errorf("the script contains %q", bad)
		}
	}
}

// Without root the script must stop on its arguments or on the root check before it changes anything.
func TestInstallRefusesBadInput(t *testing.T) {
	p := writeScript(t, installScript)
	good := "ih1." + strings.Repeat("A", 40)
	ids := []string{"--sigstore-repo-id=1462297697", "--sigstore-owner-id=165913136"}
	with := func(args ...string) []string {
		return append(append([]string{good, "web1", "--release=v0.16.3"}, ids...), args...)
	}
	commit := strings.Repeat("a", 40)
	cases := []struct {
		name string
		args []string
		want int
		msg  string
	}{
		{"no arguments", nil, 2, "usage:"},
		{"no host", []string{good}, 2, "usage:"},
		{"unknown flag", with("--frobnicate"), 2, "usage:"},
		{"no release", append([]string{good, "web1"}, ids...), 2, "usage:"},
		{"no release, other flags", nil, 2, "usage:"},
		{"release is not a tag", []string{good, "web1", "--release=latest"}, 1, "--release must be a tag"},
		{"release with a path", []string{good, "web1", "--release=v0.16.0/../x"}, 1, "--release must be a tag"},
		{"release as two arguments", []string{good, "web1", "--release", "v0.16.0"}, 2, "usage:"},
		{"not a token", []string{"hello", "web1", "--release=v0.16.3"}, 1, "not an ih1. join token"},
		{"bad host name", []string{good, "web 1;rm", "--release=v0.16.3", ids[0], ids[1]}, 1, "host name has characters"},
		{"leading dash host", []string{good, "-x", "--release=v0.16.3", ids[0], ids[1]}, 1, "host name has characters"},
		{"release with a second line", []string{good, "web1", "--release=v0.16.3\nx"}, 1, "line break"},
		{"host name with a second line", []string{good, "web1\nx", "--release=v0.16.3"}, 1, "line break"},
		{"no IDs", []string{good, "web1", "--release=v0.16.3"}, 1, "--sigstore-repo-id is required"},
		{"repository ID without owner ID", []string{good, "web1", "--release=v0.16.3", ids[0]}, 1, "--sigstore-owner-id is required"},
		{"owner ID without repository ID", []string{good, "web1", "--release=v0.16.3", ids[1]}, 1, "--sigstore-repo-id is required"},
		{"repository ID not a number", []string{good, "web1", "--release=v0.16.3", "--sigstore-repo-id=abc", ids[1]}, 1, "--sigstore-repo-id must be a number"},
		{"owner ID with zero first", []string{good, "web1", "--release=v0.16.3", ids[0], "--sigstore-owner-id=0123"}, 1, "--sigstore-owner-id must be a number"},
		{"floor with a short commit", with("--floor=0123abc 1700000000"), 1, "--floor must be"},
		{"floor with a bad commit", with("--floor=" + strings.Repeat("x", 40) + " 1700000000"), 1, "--floor must be"},
		{"floor with upper case hex", with("--floor=" + strings.Repeat("A", 40) + " 1700000000"), 1, "--floor must be"},
		{"floor with time zero", with("--floor=" + commit + " 0"), 1, "--floor must be"},
		{"floor with a time of eleven digits", with("--floor=" + commit + " 12345678901"), 1, "--floor must be"},
		{"floor above the largest statement time", with("--floor=" + commit + " 8589934592"), 1, "--floor must be"},
		{"floor two days ahead", with("--floor=" + commit + " " + strconv.FormatInt(time.Now().Unix()+2*86400, 10)), 1, "--floor must be"},
		{"floor without a time", with("--floor=" + commit), 1, "--floor must be"},
		{"floor with a second line", with("--floor=" + commit + " 1\nx"), 1, "line break"},
	}
	// "no release, other flags": no release on purpose.
	cases[4].args = []string{good, "web1", ids[0], ids[1], "--hub", "--force"}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "sh", append([]string{p}, c.args...)...)
			cmd.Stdin = nil
			out, err := cmd.CombinedOutput()
			code := 0
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if code != c.want || !strings.Contains(string(out), c.msg) {
				t.Errorf("exit %d, want %d with %q: %s", code, c.want, c.msg, out)
			}
		})
	}
	// Valid arguments pass every check on them and stop only at the root check (skipped when the tests run as root: the
	// script would then install).
	if os.Getuid() != 0 {
		for _, args := range [][]string{
			with(),
			with("--floor=" + commit + " 1700000000"),
			with("--floor=" + commit + " " + strconv.FormatInt(time.Now().Unix()+3600, 10)),
			with("--hub", "--force", "--new-age-key"),
		} {
			out, err := exec.Command("sh", append([]string{p}, args...)...).CombinedOutput()
			if err == nil || !strings.Contains(string(out), "run as root") {
				t.Errorf("%v: %v %s", args[2:], err, out)
			}
		}
		if _, err := os.Stat("/etc/infra/agent.env.bak"); err == nil {
			t.Error("something was written")
		}
	}
}

// libShell runs a shell snippet with the script's helper functions loaded (INSTALL_SH_LIB keeps it from running main).
func libShell(t *testing.T, snippet string, args ...string) (string, error) {
	t.Helper()
	p := writeScript(t, installScript)
	cmd := exec.Command("sh", append([]string{"-c", ". " + p + "\n" + snippet, "sh"}, args...)...)
	cmd.Env = append(os.Environ(), "INSTALL_SH_LIB=1")
	out, err := cmd.Output()
	return string(out), err
}

// What the script writes as agent.env and as the floor is what the agent reads: the real parsers take both.
func TestInstallOutputIsAcceptedByTheAgent(t *testing.T) {
	pin := "sha256//" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	tok, err := jointoken.Encode([]string{pin}, []string{"https://100.64.0.1:11883"})
	if err != nil {
		t.Fatal(err)
	}
	env, err := libShell(t, `render_agent_env "$1" "$2" "$3" "$4"`, tok, "web1.example", "1462297697", "165913136")
	if err != nil {
		t.Fatal(err)
	}
	vals, err := agent.ParseEnvFile([]byte(env))
	if err != nil {
		t.Fatalf("ParseEnvFile: %v\n%s", err, env)
	}
	cfg, err := agent.FromValues(vals, nil)
	if err != nil {
		t.Fatalf("FromValues: %v\n%s", err, env)
	}
	if cfg.Host != "web1.example" || cfg.Mode != agent.ModeApply || cfg.SigstoreRepoID != "1462297697" ||
		cfg.SigstoreOwnerID != "165913136" || cfg.GitHubRepo != "" || len(cfg.Warnings) != 0 {
		t.Errorf("config %+v", cfg)
	}
	// the floor line, written the way the script writes it, is read by LegacyFloor
	commit := strings.Repeat("0123456789", 4)
	line := commit + " 1790000000"
	if _, err := libShell(t, `floor_valid "$1"`, line); err != nil {
		t.Fatalf("floor_valid refuses %q: %v", line, err)
	}
	f := t.TempDir() + "/applied"
	if err := os.WriteFile(f, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &agent.Agent{InfraApplied: f}
	if n, err := a.LegacyFloor(); n != 1790000000 || err != nil {
		t.Errorf("LegacyFloor: %d %v", n, err)
	}
	// and what floor_valid refuses, LegacyFloor refuses too
	for _, bad := range []string{"0123abc 1790000000", commit + " 0", strings.ToUpper(strings.Repeat("a", 40)) + " 1", commit} {
		if _, err := libShell(t, `floor_valid "$1"`, bad); err == nil {
			t.Errorf("floor_valid accepts %q", bad)
		}
		if err := os.WriteFile(f, []byte(bad+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if n, err := a.LegacyFloor(); err == nil {
			t.Errorf("LegacyFloor accepts %q (%d)", bad, n)
		}
	}
}
