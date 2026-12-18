package main

import (
	"errors"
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
	pin := []string{"--infra-oidc-issuer", "https://idp.example", "--infra-oidc-client-id", "console", "--infra-oidc-tenant", "t1"}
	oidc := append([]string{"--auth", "oidc", "--infra-dir", "infra", "--infra-admins", "a@x.org"}, pin...)
	for name, c := range map[string]struct {
		args  []string
		noGit bool
		want  string
	}{
		"both places":                {[]string{"--auth", "oidc", "--infra-dir", "infra", "--infra-repo", other, "--infra-admins", "a@x.org"}, true, "--infra-dir and --infra-repo are two places"},
		"a directory outside":        {[]string{"--infra-dir", "../infra"}, true, "--infra-dir:"},
		"an absolute directory":      {[]string{"--infra-dir", other}, true, "--infra-dir:"},
		"inside .git":                {[]string{"--infra-dir", ".git/infra"}, true, "--infra-dir:"},
		"without git":                {oidc, true, "needs the data repository to be a Git clone"},
		"with a branch":              {append([]string{"--infra-branch", "main"}, oidc...), false, "--infra-branch is for --infra-repo"},
		"with a deploy key":          {append([]string{"--infra-ssh-key", "/run/k"}, oidc...), false, "--infra-ssh-key is for --infra-repo"},
		"without oidc":               {[]string{"--infra-dir", "infra", "--infra-admins", "a@x.org"}, false, "--infra-dir needs --auth oidc"},
		"without the pinned issuer":  {[]string{"--auth", "oidc", "--infra-dir", "infra", "--infra-admins", "a@x.org"}, false, "--infra-oidc-issuer and --infra-oidc-client-id"},
		"without admins":             {append([]string{"--auth", "oidc", "--infra-dir", "infra"}, pin...), false, "names nobody"},
		"write without the App":      {append([]string{"--infra-write"}, oidc...), false, "--infra-write needs --github-app-id"},
		"age key without write":      {append([]string{"--sops-age-key-file", "/run/k"}, oidc...), false, "--sops-age-key-file needs --infra-write"},
		"status file without a path": {[]string{"--hub-status-file", "/run/hub/status.json"}, true, "--hub-status-file needs --infra-repo (or --infra-dir)"},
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
