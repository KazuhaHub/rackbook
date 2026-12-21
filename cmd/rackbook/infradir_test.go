package main

import (
	"bytes"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/testutil"
)

func TestServeInfraDirFlagsAreChecked(t *testing.T) {
	t.Parallel()
	dir := testutil.CopyExample(t)
	cfg := filepath.Join(dir, "rackbook.yml")
	for _, args := range [][]string{{"init", "-b", "main"}, {"add", "."}, {"-c", "user.name=T", "-c", "user.email=t@example.org", "commit", "-m", "seed"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	other := t.TempDir()
	oidc := []string{"--auth", "oidc", "--infra-dir", "infra"}
	for name, c := range map[string]struct {
		args  []string
		noGit bool
		want  string
	}{
		"both places":                              {[]string{"--auth", "oidc", "--infra-dir", "infra", "--infra-repo", other, "--infra-admins", "a@x.org"}, true, "--infra-dir and --infra-repo are two places"},
		"a directory outside":                      {[]string{"--infra-dir", "../infra"}, true, "--infra-dir:"},
		"an absolute directory":                    {[]string{"--infra-dir", other}, true, "--infra-dir:"},
		"inside .git":                              {[]string{"--infra-dir", ".git/infra"}, true, "--infra-dir:"},
		"without git":                              {oidc, true, "needs the data repository to be a Git clone"},
		"with a branch":                            {append([]string{"--infra-branch", "main"}, oidc...), false, "--infra-branch is for --infra-repo"},
		"with a deploy key":                        {append([]string{"--infra-ssh-key", "/run/k"}, oidc...), false, "--infra-ssh-key is for --infra-repo"},
		"without oidc":                             {[]string{"--infra-dir", "infra"}, false, "--infra-dir needs --auth oidc"},
		"with the old admins":                      {[]string{"--auth", "oidc", "--infra-dir", "infra", "--infra-admins", "a@x.org"}, false, "two lists of who is root"},
		"with the old auditors":                    {[]string{"--auth", "oidc", "--infra-dir", "infra", "--infra-auditors", "a@x.org"}, false, "--infra-auditors: that would be two lists"},
		"with both old lists":                      {[]string{"--auth", "oidc", "--infra-dir", "infra", "--infra-admins", "a@x.org", "--infra-auditors", "b@x.org"}, true, "--infra-admins and --infra-auditors"},
		"write without the App":                    {append([]string{"--infra-write"}, oidc...), false, "--infra-write needs --github-app-id"},
		"age key without write":                    {append([]string{"--sops-age-key-file", "/run/k"}, oidc...), false, "--sops-age-key-file needs --infra-write"},
		"console without a repo":                   {[]string{"--infra-console"}, true, "--infra-console needs --infra-repo (or --infra-dir)"},
		"console socket without console":           {append([]string{"--infra-console-socket", "/run/c.sock"}, oidc...), false, "--infra-console-socket needs --infra-console"},
		"console key without console":              {append([]string{"--infra-console-key-file", "/run/c.key"}, oidc...), false, "--infra-console-key-file needs --infra-console"},
		"console without socket and key":           {append([]string{"--infra-console"}, oidc...), false, "--infra-console needs --infra-console-socket"},
		"console without a key":                    {append([]string{"--infra-console", "--infra-console-socket", "/run/c.sock"}, oidc...), false, "--infra-console needs --infra-console-socket"},
		"console without a state dir":              {append([]string{"--infra-console", "--infra-console-socket", "/run/c.sock", "--infra-console-key-file", "/run/c.key"}, oidc...), false, "--infra-console needs --state-dir"},
		"read-only console without socket and key": {append([]string{"--read-only", "--infra-console"}, oidc...), false, "--infra-console needs --infra-console-socket"},
		"read-only console without a state dir":    {append([]string{"--read-only", "--infra-console", "--infra-console-socket", "/run/c.sock", "--infra-console-key-file", "/run/c.key"}, oidc...), false, "--infra-console needs --state-dir"},
		"status file without a path":               {[]string{"--hub-status-file", "/run/hub/status.json"}, true, "--hub-status-file needs --infra-repo (or --infra-dir)"},
	} {
		args := append([]string{"serve", "--listen", "127.0.0.1:0", "--config", cfg}, c.args...)
		if c.noGit {
			args = append(args, "--no-git")
		}
		if _, err := run(t, args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v (want %q)", name, err, c.want)
		}
	}
}

func TestCheckInfraDirFlag(t *testing.T) {
	t.Parallel()
	dir := testutil.CopyExample(t)
	cfg := filepath.Join(dir, "rackbook.yml")
	if out, err := run(t, "check", "--config", cfg, "--infra-dir", "ops/infra"); err != nil || !strings.HasPrefix(out, "ok:") {
		t.Fatalf("%v %s", err, out)
	}
	if _, err := run(t, "check", "--config", cfg, "--infra-dir", "../x"); err == nil {
		t.Fatal("a directory outside the repository is accepted")
	}
	// a ledger file inside the directory fails the check
	out, err := run(t, "check", "--config", cfg, "--infra-dir", "docs/ledger")
	var ee exitError
	if !errors.As(err, &ee) || !strings.Contains(out, "infra") {
		t.Fatalf("%v %s", err, out)
	}
}

// With --infra-dir the admin list of auth.roles and auth.auditors are the infra administrators and auditors: `rackbook
// check --infra-dir` refuses what the server would, and without the flag the same file is as valid as ever.
func TestCheckInfraDirExactAdminLists(t *testing.T) {
	t.Parallel()
	dir := testutil.CopyExample(t)
	cfg := filepath.Join(dir, "rackbook.yml")
	base, _ := os.ReadFile(cfg)
	write := func(block string) {
		t.Helper()
		if err := os.WriteFile(cfg, append(append([]byte{}, base...), block...), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// the production list passes, editors and viewers keep their wildcards, and nothing is said
	write("\nauth:\n  roles:\n    admin: [me@kazuha.org, d@kazuha.org]\n    editor: [\"*@kazuha.org\"]\n    viewer: [\"*\"]\n")
	if out, err := run(t, "check", "--config", cfg, "--infra-dir", "infra"); err != nil || !strings.HasPrefix(out, "ok:") || strings.Contains(out, "warning") {
		t.Fatalf("%v %s", err, out)
	}
	for entry, bad := range map[string]string{
		"*":                  `"*"`,
		"*@kazuha.org":       `"*@kazuha.org"`,
		"group:Infra Admins": `"group:Infra Admins"`,
	} {
		write("\nauth:\n  roles:\n    admin: [me@kazuha.org, \"" + entry + "\"]\n")
		out, err := run(t, "check", "--config", cfg, "--infra-dir", "infra")
		var ee exitError
		if !errors.As(err, &ee) || !strings.Contains(out, "auth.roles.admin") || !strings.Contains(out, bad) {
			t.Errorf("%s: %v %s", entry, err, out)
		}
		if out, err := run(t, "check", "--config", cfg); err != nil || !strings.HasPrefix(out, "ok:") {
			t.Errorf("%s without --infra-dir: %v %s", entry, err, out)
		}
	}
	write("\nauth:\n  roles:\n    admin: [me@kazuha.org]\n  auditors: [\"*@kazuha.org\"]\n")
	if out, err := run(t, "check", "--config", cfg, "--infra-dir", "infra"); err == nil || !strings.Contains(out, "auth.auditors") {
		t.Errorf("a wildcard auditor: %v %s", err, out)
	}
	// nobody is an administrator: allowed, but said
	write("\nauth:\n  roles:\n    editor: [\"*@kazuha.org\"]\n")
	if out, err := run(t, "check", "--config", cfg, "--infra-dir", "infra"); err != nil || !strings.Contains(out, "warning:") || !strings.Contains(out, "nobody is an infra administrator") {
		t.Errorf("no admin: %v %s", err, out)
	}
}

// The old infra flags keep working in this release, each with one deprecation warning that says what replaces it.
func TestOldInfraFlagsWarnOncePerFlag(t *testing.T) {
	t.Parallel()
	all := map[string]string{
		"infra-repo": "/srv/infra", "infra-branch": "main", "infra-ssh-key": "/run/k", "infra-admins": "a@x.org", "infra-auditors": "b@x.org",
		"infra-oidc-issuer": "https://idp.example", "infra-oidc-client-id": "console", "infra-oidc-identity-claim": "email", "infra-oidc-tenant": "t1",
		"infra-claims-absolute": "2h",
	}
	cmd := newServe()
	for name, v := range all {
		if err := cmd.Flags().Set(name, v); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	warnDeprecatedInfraFlags(cmd.Flags(), slog.New(slog.NewTextHandler(&buf, nil)))
	out := buf.String()
	for name := range all {
		if n := strings.Count(out, "flag=--"+name+"\n"); n != 1 {
			t.Errorf("--%s: %d warnings\n%s", name, n, out)
		}
	}
	if !strings.Contains(out, "auth.roles") || !strings.Contains(out, "RACKBOOK_OIDC_ISSUER") || !strings.Contains(out, "--infra-dir") {
		t.Errorf("the warnings do not say what replaces the flags:\n%s", out)
	}
	// a server with no old flag says nothing
	buf.Reset()
	warnDeprecatedInfraFlags(newServe().Flags(), slog.New(slog.NewTextHandler(&buf, nil)))
	if buf.Len() != 0 {
		t.Errorf("warned without a flag: %s", buf.String())
	}
}
