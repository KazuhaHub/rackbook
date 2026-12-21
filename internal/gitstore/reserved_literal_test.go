package gitstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/edit"
	"github.com/kazuhahub/rackbook/internal/testutil"
)

// File names are names, not patterns: a collection file called "*.yml" must not sweep a dirty file of infra/ into
// the commit, and a pathspec such as ":(top)infra/x.yml" must not reach it either.
func TestCommitTakesFileNamesLiterally(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := localRepo(t)
	write := func(rel, body string) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("infra/x.yml", "a: 1\n")
	sh(t, dir, "add", "infra/x.yml")
	sh(t, dir, "commit", "-m", "infra")
	write("infra/x.yml", "a: 2\n") // dirty, tracked
	write("star/other.yml", "k: 2\n")
	r := &Repo{Dir: dir}
	who := Identity{"A", "a@x"}
	if runtime.GOOS == "windows" {
		t.Log("SKIPPED on Windows: a file cannot be called *.yml there, so only the names that must commit nothing are checked")
	} else {
		write("star/*.yml", "k: 1\n")
		if _, err := r.Commit(ctx, []string{"star/*.yml"}, "m", who, who); err != nil {
			t.Fatal(err)
		}
		if files := sh(t, dir, "show", "--name-only", "--format=", "HEAD"); files != "star/*.yml" {
			t.Fatalf("the commit has %q", files)
		}
		if st := sh(t, dir, "status", "--porcelain", "--untracked-files=all"); !strings.Contains(st, "infra/x.yml") || !strings.Contains(st, "star/other.yml") {
			t.Fatalf("the others were swept in: %q", st)
		}
	}
	// a pathspec magic prefix names no file
	for _, name := range []string{":(top)infra/x.yml", ":/infra/x.yml", "star/o*.yml"} {
		before := sh(t, dir, "rev-parse", "HEAD")
		if _, err := r.Commit(ctx, []string{name}, "m", who, who); err == nil {
			t.Errorf("%q committed", name)
		}
		if sh(t, dir, "rev-parse", "HEAD") != before {
			t.Errorf("%q made a commit", name)
		}
	}
}

// The reserved directory is the store's own (--infra-dir), not only the literal one: history reads and the ls-tree
// guard refuse it, and the confirmed-records walk leaves its commits out.
func TestConfiguredInfraDirIsReservedEverywhere(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t)
	commitAt(t, e, "2026-03-01T10:00:00Z", "ops only", map[string]string{"ops/x/site.yml": "a: 1\n"})
	commitAt(t, e, "2026-03-02T10:00:00Z", "ops confirmed", map[string]string{"ops/x/site.yml": "a: 2\n"})
	sh(t, e.laptop, "commit", "--amend", "-q", "-m", "ops confirmed\n\nRecord: todo/ghost\nSecret-scan: confirmed-not-secret")
	sh(t, e.laptop, "push", "-q", "--force", "origin", "main")
	s := open(t, e.server, func(o *Options) { o.InfraDir = "ops/x" })
	for _, p := range []string{"ops/x/site.yml", "OPS/x/site.yml", "ops/x"} {
		if _, err := safeHistPath(p, "ops/x"); err == nil {
			t.Errorf("safeHistPath(%q) accepted", p)
		}
	}
	if _, err := safeHistPath("ops/other.yml", "ops/x"); err != nil {
		t.Error(err)
	}
	// the guard of the real runner, with the repo's list
	head := sh(t, e.server, "rev-parse", "HEAD")
	if err := refuseDestructive([]string{"ls-tree", "-z", head, "--", "ops/x/site.yml"}, "ops/x"); err == nil {
		t.Error("ls-tree of the configured directory passes the guard")
	}
	if err := refuseDestructive([]string{"ls-tree", "-z", head, "--", "ops/y.yml"}, "ops/x"); err != nil {
		t.Error(err)
	}
	if _, err := s.repo.lsTree(ctx, head, "ops/x/site.yml", "rackbook.yml"); err != nil {
		t.Error(err)
	} else if m, _ := s.repo.lsTree(ctx, head, "ops/x/site.yml"); len(m) != 0 {
		t.Errorf("ls-tree read %v", m)
	}
	got, err := ConfirmedRecords(ctx, e.server, "ops/x")
	if err != nil || got["todo/ghost"] {
		t.Errorf("confirmed %v %v", got, err)
	}
	if got, _ := ConfirmedRecords(ctx, e.server); !got["todo/ghost"] {
		t.Errorf("without the directory the commit counts: %v", got)
	}
}

// A commit that touched only the infra directory is no ledger commit: asking for a record's version at it does not
// answer with the commit before it.
func TestVersionAtAnInfraOnlyCommitIsRefused(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t)
	commitAt(t, e, "2026-03-01T10:00:00Z", "infra only", map[string]string{"infra/site.yml": "a: 1\n"})
	commitAt(t, e, "2026-03-02T10:00:00Z", "records", map[string]string{"notes.txt": "n\n"})
	s := open(t, e.server, nil)
	infraOnly := sh(t, e.server, "log", "--format=%H", "--grep=^infra only$")
	id := "统一代理入站端口"
	if _, err := s.VersionAt(ctx, "todo", id, infraOnly); !errors.Is(err, ErrNoCommit) {
		t.Errorf("VersionAt: %v", err)
	}
	if _, err := s.RestoreSourceAt(ctx, "todo", id, infraOnly); !errors.Is(err, ErrNoCommit) {
		t.Errorf("RestoreSourceAt: %v", err)
	}
	// a ledger commit still answers
	seed := sh(t, e.server, "rev-list", "--max-parents=0", "HEAD")
	if d, err := s.VersionAt(ctx, "todo", id, seed); err != nil || d.Commit.Hash != seed {
		t.Errorf("seed: %v", err)
	}
}

// Without Git there is no commit to refuse a file, so the check comes before anything is written: a configuration
// that names the infra directory does not open, and a change that reports a file there is refused.
func TestNoGitWriteChecksTheInfraDirectoryFirst(t *testing.T) {
	t.Parallel()
	dir := testutil.CopyExample(t)
	cfg := filepath.Join(dir, "rackbook.yml")
	b, _ := os.ReadFile(cfg)
	moved := strings.Replace(string(b), "file: docs/ledger/todo.yml", "file: ops/x/todo.yml", 1)
	if moved == string(b) {
		t.Skip("the example's todo file moved")
	}
	if err := os.MkdirAll(filepath.Join(dir, "ops", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "docs", "ledger", "todo.yml"), filepath.Join(dir, "ops", "x", "todo.yml")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte(moved), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Open(context.Background(), Options{ConfigPath: cfg, InfraDir: "ops/x", Committer: Identity{"Rackbook", "rackbook@example.org"}})
	if err == nil || !strings.Contains(err.Error(), "infra") {
		t.Fatalf("%v", err)
	}
	// and with a configuration that is fine, a reported file in the directory is refused
	if err := os.WriteFile(cfg, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "ops", "x", "todo.yml"), filepath.Join(dir, "docs", "ledger", "todo.yml")); err != nil {
		t.Fatal(err)
	}
	s := open(t, dir, func(o *Options) { o.InfraDir = "ops/x" })
	if _, err := s.WriteFunc(context.Background(), func(cfg *config.Config) (*edit.Result, error) {
		return &edit.Result{Files: []string{"ops/x/evil.txt"}}, nil
	}, editor, WriteOptions{}); !errors.Is(err, ErrInfraPath) {
		t.Fatalf("%v", err)
	}
}

// A record changed on a side branch that was merged still shows its version, although the merge result is the same
// as the other parent's for that file: the walks pass a pathspec and must not let git skip the side branch.
func TestRecordVersionsSeeAMergedSideBranch(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t)
	const item = "统一代理入站端口"
	todo := filepath.Join(e.laptop, "docs", "ledger", "todo.yml")
	change := func(msg string) string {
		t.Helper()
		b, err := os.ReadFile(todo)
		if err != nil {
			t.Fatal(err)
		}
		n := strings.Replace(string(b), "scope: web + standby, status: 推迟}", "scope: web + standby, status: 完成}", 1)
		if n == string(b) {
			t.Fatal("the fixture's todo line moved")
		}
		if err := os.WriteFile(todo, []byte(n), 0o644); err != nil {
			t.Fatal(err)
		}
		sh(t, e.laptop, "commit", "-q", "-am", msg)
		return sh(t, e.laptop, "rev-parse", "HEAD")
	}
	sh(t, e.laptop, "checkout", "-q", "-b", "side")
	onSide := change("on the side")
	sh(t, e.laptop, "checkout", "-q", "main")
	change("on main") // the same change: the merge equals this parent for the file
	sh(t, e.laptop, "merge", "-q", "--no-ff", "-m", "merge side", "side")
	sh(t, e.laptop, "push", "-q", "origin", "main")
	s := open(t, e.server, nil)
	pg, err := s.RecordVersions(ctx, VersionQuery{Collection: "todo", ID: item})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, v := range pg.Versions {
		found = found || v.Commit.Hash == onSide
	}
	if !found {
		t.Fatalf("the side branch's version is missing: %v", jsonOf(pg.Versions))
	}
}
