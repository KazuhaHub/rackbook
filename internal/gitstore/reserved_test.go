package gitstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/edit"
)

func TestReservedPath(t *testing.T) {
	t.Parallel()
	for p, want := range map[string]bool{
		"infra":                     true,
		"infra/site.yml":            true,
		"./infra/site.yml":          true,
		"INFRA/site.yml":            true,
		"a/../infra/x":              true,
		"infra/../infra/x":          true,
		"infrastructure/x":          false,
		"docs/infra/x":              false,
		"docs/ledger/todo.yml":      false,
		".rackbook/tokens.yml":      false,
		"ops/infra":                 true, // with the extra directory below
		"ops/infra/inventory/h.yml": true,
		"ops/other.yml":             false,
	} {
		if got := ReservedPath(p, "ops/infra"); got != want {
			t.Errorf("ReservedPath(%q) = %v", p, got)
		}
	}
	if ReservedPath("ops/infra/x") {
		t.Error("the configured directory counts only when it is given")
	}
}

func TestValidInfraDir(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"infra": "infra", "infra/": "infra", "./ops//infra": "ops/infra"} {
		if got, err := ValidInfraDir(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, in := range []string{"", ".", "..", "../x", "/etc", "a/../..", ".git", "x/.git/y", ".rackbook", "-x", ":(top)x", `a\b`} {
		if _, err := ValidInfraDir(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

// infra/ commits arrive from a laptop, as a push of people does: a commit of only infra/, one of records and
// infra/ together, and one of records only.
func infraHistoryEnv(t *testing.T) env {
	t.Helper()
	e := newEnv(t)
	commitAt(t, e, "2026-03-01T10:00:00Z", "infra only", map[string]string{"infra/site.yml": "a: 1\n", "infra/inventory/hosts.yml": "all: {}\n"})
	commitAt(t, e, "2026-03-02T10:00:00Z", "records", map[string]string{"docs/ledger/todo.yml": "- {item: x, status: 完成}\n"})
	commitAt(t, e, "2026-03-03T10:00:00Z", "records and infra", map[string]string{"docs/ledger/todo.yml": "- {item: y, status: 完成}\n", "infra/site.yml": "a: 2\n", "notes.txt": "n\n"})
	commitAt(t, e, "2026-03-04T10:00:00Z", "other infra", map[string]string{"ops/infra/x.yml": "b: 1\n"})
	commitAt(t, e, "2026-03-05T10:00:00Z", "upper case infra", map[string]string{"Infra/y.yml": "c: 1\n"})
	return e
}

func TestInfraCommitsAreNotLedgerHistory(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, dir := range map[string]string{"no flag": "", "the flag names another directory": "ops/infra"} {
		e := infraHistoryEnv(t)
		s := open(t, e.server, func(o *Options) { o.InfraDir = dir })
		wantSubjects := "records and infra|records|seed"
		if dir == "" {
			wantSubjects = "other infra|" + wantSubjects // ops/infra is only infra when it is the configured directory
		}
		if got := subjects(act(t, s, ActivityQuery{})); got != wantSubjects {
			t.Errorf("%s: activity %s, want %s", name, got, wantSubjects)
		}
		// a commit that touches records and infra/ is listed, and its diff is the record part
		var mixed ActivityCommit
		for _, c := range act(t, s, ActivityQuery{}) {
			if c.Subject == "records and infra" {
				mixed = c
			}
		}
		d, err := s.CommitDiff(ctx, mixed.Hash, false)
		if err != nil {
			t.Fatal(name, err)
		}
		var paths []string
		for _, f := range d.Files {
			paths = append(paths, f.Path)
			if strings.Contains(f.Patch, "a: 2") {
				t.Errorf("%s: the infra part of a mixed commit is in its patch", name)
			}
		}
		slices.Sort(paths)
		if strings.Join(paths, ",") != "docs/ledger/todo.yml,notes.txt" {
			t.Errorf("%s: the mixed commit shows %v", name, paths)
		}
		// a commit of infra/ only does not exist for the ledger
		infraOnly := sh(t, e.server, "log", "--format=%H", "--grep=^infra only$")
		if _, err := s.CommitDiff(ctx, infraOnly, true); !errors.Is(err, ErrNoCommit) {
			t.Errorf("%s: infra-only commit: %v", name, err)
		}
		if _, err := s.CommitChanges(ctx, infraOnly); !errors.Is(err, ErrNoCommit) {
			t.Errorf("%s: infra-only commit (changes): %v", name, err)
		}
		// history, with and without a collection
		h, err := s.History(ctx, 20, "", "")
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, c := range h {
			got = append(got, c.Subject)
		}
		if strings.Join(got, "|") != wantSubjects {
			t.Errorf("%s: history %v", name, got)
		}
		h, _ = s.History(ctx, 20, "todo", "")
		got = nil
		for _, c := range h {
			got = append(got, c.Subject)
		}
		if strings.Join(got, "|") != "records and infra|records|seed" {
			t.Errorf("%s: collection history %v", name, got)
		}
	}
}

func TestInfraDirectoryOfARecordFileIsRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	cfg := filepath.Join(e.server, "rackbook.yml")
	b, _ := os.ReadFile(cfg)
	bad := strings.Replace(string(b), "file: docs/ledger/todo.yml", "file: infra/todo.yml", 1)
	if bad == string(b) {
		t.Skip("the example's todo file moved")
	}
	if err := os.WriteFile(cfg, []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Load(cfg); err == nil || !strings.Contains(err.Error(), "infra") {
		t.Fatalf("a collection inside infra/ loads: %v", err)
	}
}

// Every writer of the data repository goes through the store's commit loop or Repo.Commit; none of them may
// commit a file under infra/ (or the configured directory), whatever it writes.
func TestNoWriterCommitsUnderInfra(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, dir := range []string{"", "ops/infra"} {
		e := newEnv(t)
		s := open(t, e.server, func(o *Options) { o.InfraDir = dir })
		before := sh(t, e.bare, "rev-parse", "main")
		for _, rel := range []string{"infra/evil.txt", "INFRA/evil.txt", "./infra/a/../evil.txt", "ops/infra/evil.txt"} {
			if rel == "ops/infra/evil.txt" && dir == "" {
				continue
			}
			_, err := s.WriteFunc(ctx, func(cfg *config.Config) (*edit.Result, error) {
				p := filepath.Join(cfg.Dir, filepath.FromSlash(rel))
				_ = os.MkdirAll(filepath.Dir(p), 0o755)
				if err := os.WriteFile(p, []byte("x\n"), 0o644); err != nil {
					return nil, err
				}
				return &edit.Result{Files: []string{rel}, SubjectText: "ledger(test): x"}, nil
			}, editor, WriteOptions{})
			if !errors.Is(err, ErrInfraPath) {
				t.Errorf("dir %q, %s: %v", dir, rel, err)
			}
			// the refused file is taken back, the clone is clean and the remote did not move
			if st := sh(t, e.server, "status", "--porcelain", "--untracked-files=all"); st != "" {
				t.Errorf("dir %q, %s: the clone is dirty: %s", dir, rel, st)
			}
			if sh(t, e.bare, "rev-parse", "main") != before {
				t.Fatalf("dir %q, %s: a commit reached the remote", dir, rel)
			}
		}
		// a state file never leads there either, and the ordinary record edit still works
		if _, err := s.Write(ctx, sshEdit(t, s, "TCP 22"), editor); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRepoCommitRefusesInfraInAnyClone(t *testing.T) {
	t.Parallel()
	dir := localRepo(t)
	if err := os.MkdirAll(filepath.Join(dir, "infra"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "infra", "x.yml"), []byte("a: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := &Repo{Dir: dir}
	if _, err := r.Commit(context.Background(), []string{"infra/x.yml"}, "m", Identity{"A", "a@x"}, Identity{"A", "a@x"}); !errors.Is(err, ErrInfraPath) {
		t.Fatalf("%v", err)
	}
	// the command line's own commit path is the same one
	if _, err := CommitFiles(context.Background(), dir, []string{"infra/x.yml"}, "rackbook: x", &auth.Identity{ID: "a@x", Name: "A", Email: "a@x"}, ""); !errors.Is(err, ErrInfraPath) {
		t.Fatalf("%v", err)
	}
	if n := sh(t, dir, "rev-list", "--count", "HEAD"); n != "1" {
		t.Fatalf("a commit was made: %s", n)
	}
}

func TestWriteInfraCommitsOnlyUnderTheInfraDirectory(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t)
	commitAt(t, e, "2026-03-01T10:00:00Z", "add infra", map[string]string{"infra/site.yml": "a: 1\n"})
	s := open(t, e.server, func(o *Options) { o.InfraDir = "infra" })
	if !s.CanWriteInfra() || s.InfraDir() != "infra" || s.Branch() != "main" {
		t.Fatalf("%v %q %q", s.CanWriteInfra(), s.InfraDir(), s.Branch())
	}
	var after string
	write := func(rel, body string) error {
		return s.WriteInfra(ctx, editor, func() (*InfraChange, error) {
			if _, err := WriteFiles(filepath.Join(s.Config().Dir, "infra"), map[string][]byte{rel: []byte(body)}); err != nil {
				return nil, err
			}
			return &InfraChange{Files: []string{rel}, Subject: "infra(site): edit", Trailers: []string{"Files: " + rel}}, nil
		}, func(full string) { after = full })
	}
	if err := write("site.yml", "a: 2\n"); err != nil {
		t.Fatal(err)
	}
	tip := sh(t, e.bare, "rev-parse", "main")
	if after != tip || len(after) != 40 {
		t.Fatalf("after %q, tip %q", after, tip)
	}
	if files := sh(t, e.bare, "show", "--name-only", "--format=", "main"); files != "infra/site.yml" {
		t.Fatalf("the commit touches %q", files)
	}
	msg := sh(t, e.bare, "show", "--no-patch", "--format=%an <%ae>|%cn|%B", "main")
	if !strings.Contains(msg, "Ann Editor <ann@example.com>|Rackbook|infra(site): edit") || !strings.Contains(msg, "Files: site.yml") || !strings.Contains(msg, "Edited-by: ann@example.com") {
		t.Fatalf("%s", msg)
	}
	// the ledger does not list it, the infra pages' view of the clone does
	if got := subjects(act(t, s, ActivityQuery{})); got != "seed" {
		t.Fatalf("the ledger lists an infra commit: %s", got)
	}
	// a record edit afterwards works, and never touches infra/
	if _, err := s.Write(ctx, sshEdit(t, s, "TCP 22"), editor); err != nil {
		t.Fatal(err)
	}
	// what an infra edit may not do
	for _, rel := range []string{"../evil.yml", "/etc/evil", "a/../../evil"} {
		err := s.WriteInfra(ctx, editor, func() (*InfraChange, error) {
			return &InfraChange{Files: []string{rel}, Subject: "x"}, nil
		}, nil)
		if err == nil {
			t.Errorf("%s: an infra file outside the infra directory was accepted", rel)
		}
	}
	if err := s.WriteInfra(ctx, editor, func() (*InfraChange, error) { return nil, errors.New("refused") }, nil); err == nil || err.Error() != "refused" {
		t.Fatalf("%v", err)
	}
	if st := sh(t, e.server, "status", "--porcelain", "--untracked-files=all"); st != "" {
		t.Fatalf("dirty: %s", st)
	}
}

func TestWriteInfraNeedsTheDirectory(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	s := open(t, e.server, nil)
	if s.CanWriteInfra() {
		t.Fatal("no directory, and writes are on")
	}
	if err := s.WriteInfra(context.Background(), editor, func() (*InfraChange, error) { return &InfraChange{Files: []string{"a"}}, nil }, nil); !errors.Is(err, ErrNoInfraDir) {
		t.Fatalf("%v", err)
	}
}

// A push that the remote rejects because the branch moved replays the edit on the new tip; a branch that keeps
// moving ends in ErrRemoteBusy, with nothing committed.
func TestWriteInfraReplaysOnAMovedRemote(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t)
	commitAt(t, e, "2026-03-01T10:00:00Z", "add infra", map[string]string{"infra/site.yml": "a: 1\n"})
	s := open(t, e.server, func(o *Options) { o.InfraDir = "infra" })
	moves := 0
	s.beforePush = func() {
		if moves < 1 {
			moves++
			commitAt(t, e, "2026-03-02T10:00:00Z", "someone else", map[string]string{"notes.txt": "n\n"})
		}
	}
	calls := 0
	err := s.WriteInfra(ctx, editor, func() (*InfraChange, error) {
		calls++
		if _, err := WriteFiles(filepath.Join(s.Config().Dir, "infra"), map[string][]byte{"site.yml": []byte("a: 2\n")}); err != nil {
			return nil, err
		}
		return &InfraChange{Files: []string{"site.yml"}, Subject: "infra(site): edit"}, nil
	}, nil)
	if err != nil || calls != 2 {
		t.Fatalf("%v after %d calls", err, calls)
	}
	if got := sh(t, e.bare, "log", "--format=%s", "-3", "main"); got != "infra(site): edit\nsomeone else\nadd infra" {
		t.Fatalf("%s", got)
	}

	before := sh(t, e.bare, "rev-parse", "main")
	n := 0
	s.beforePush = func() {
		n++
		commitAt(t, e, "2026-03-03T10:00:00Z", "again "+strings.Repeat("x", n), map[string]string{"notes.txt": "n" + strings.Repeat("x", n) + "\n"})
	}
	err = s.WriteInfra(ctx, editor, func() (*InfraChange, error) {
		if _, err := WriteFiles(filepath.Join(s.Config().Dir, "infra"), map[string][]byte{"site.yml": []byte("a: 3\n")}); err != nil {
			return nil, err
		}
		return &InfraChange{Files: []string{"site.yml"}, Subject: "infra(site): edit again"}, nil
	}, nil)
	if !errors.Is(err, ErrRemoteBusy) {
		t.Fatalf("%v", err)
	}
	if strings.Contains(sh(t, e.bare, "log", "--format=%s", before+"..main"), "edit again") {
		t.Fatal("a commit of the busy edit reached the remote")
	}
}

// A mirror of a directory never fetches, resets or writes the clone it is in.
func TestScopedMirrorLeavesTheCloneToItsOwner(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t)
	commitAt(t, e, "2026-03-01T10:00:00Z", "add infra", map[string]string{"infra/site.yml": "a: 1\n"})
	m := &Mirror{Dir: filepath.Join(e.server, "infra"), Branch: "main", Scoped: true, WriteAuth: &GitAuth{}}
	sh(t, e.server, "pull", "--quiet")
	if m.CanWrite() {
		t.Fatal("a scoped mirror is writable")
	}
	for name, err := range map[string]error{"fetch": m.Fetch(ctx), "fetch for write": m.FetchForWrite(ctx), "push": m.PushCommits(ctx)} {
		if !errors.Is(err, ErrScoped) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := m.Checkout(ctx); !errors.Is(err, ErrScoped) {
		t.Errorf("checkout: %v", err)
	}
	if _, err := m.CommitChanges(ctx, map[string][]byte{"x": []byte("y")}, "m", Identity{"A", "a@x"}, Identity{"A", "a@x"}); !errors.Is(err, ErrScoped) {
		t.Errorf("commit: %v", err)
	}
	// it reads the directory: its commits only, and its paths relative to it
	commitAt(t, e, "2026-03-02T10:00:00Z", "records", map[string]string{"notes.txt": "n\n"})
	sh(t, e.server, "pull", "--quiet")
	log, err := m.Log(ctx, 10)
	if err != nil || len(log) != 1 || log[0].Subject != "add infra" {
		t.Fatalf("%v %+v", err, log)
	}
	ch, err := m.Touched(ctx, log[0].Hash)
	if err != nil || len(ch) != 1 || ch[0].Path != "site.yml" || ch[0].Status != "A" {
		t.Fatalf("%v %+v", err, ch)
	}
	if id, err := m.BlobID(ctx, "HEAD", "site.yml"); err != nil || id == "" {
		t.Fatalf("%q %v", id, err)
	}
	t1, err := m.TreeID(ctx, "HEAD")
	if err != nil || t1 == "" {
		t.Fatalf("%q %v", t1, err)
	}
	// a record edit changes the tip but not the tree of the directory
	t0, _ := m.TreeID(ctx, log[0].Hash)
	if t0 != t1 {
		t.Fatalf("the tree of the directory changed with a record edit: %s %s", t0, t1)
	}
	if got, err := m.TreeID(ctx, "0123456789abcdef0123456789abcdef01234567"); err != nil || got != "" {
		t.Fatalf("an unknown commit has a tree: %q %v", got, err)
	}
}
