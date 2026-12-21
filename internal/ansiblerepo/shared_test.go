package ansiblerepo

// The Repo as a directory of the data repository (--infra-dir): the data
// repository's store fetches, resets and commits, the Repo reads and plans.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/gitstore"
	"github.com/kazuhahub/rackbook/internal/testutil"
)

type sharedFix struct {
	bare, laptop, server string
	store                *gitstore.Store
	repo                 *Repo
	hook                 *hook
	audit                *auditSink

	mu      sync.Mutex
	commits []string // OnCommit: the hashes
}

func (f *sharedFix) commitHashes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.commits...)
}

// newSharedFix is a data repository (the example ledger) with the Ansible tree under infra/, a server clone with a
// store that follows it, and a Repo on its infra/ directory.
func newSharedFix(t *testing.T, write bool) *sharedFix {
	t.Helper()
	root := t.TempDir()
	f := &sharedFix{bare: filepath.Join(root, "origin.git"), laptop: filepath.Join(root, "laptop"), server: filepath.Join(root, "server"), hook: &hook{}, audit: &auditSink{}}
	seed := testutil.CopyExample(t)
	for rel, body := range map[string]string{
		"infra/inventory/hosts.yml":       wInv,
		"infra/inventory/host_vars/a.yml": wVarsA,
		"infra/inventory/host_vars/b.yml": "ip: 100.64.0.2\n",
		"infra/secrets/a.sops.yaml":       "sops: {}\n",
		"infra/secrets/b.sops.yaml":       "sops: {}\n",
		"infra/features/demo/feature.yml": featSpec,
		"infra/roles/x/tasks.yml":         "- debug: {}\n",
	} {
		write2(t, seed, rel, body)
	}
	git(t, root, "init", "--bare", "--initial-branch=main", f.bare)
	git(t, seed, "init", "--initial-branch=main")
	git(t, seed, "add", ".")
	git(t, seed, "commit", "-m", "seed")
	git(t, seed, "remote", "add", "origin", f.bare)
	git(t, seed, "push", "origin", "main")
	git(t, root, "clone", f.bare, f.server)
	git(t, root, "clone", f.bare, f.laptop)
	st, err := gitstore.Open(context.Background(), gitstore.Options{ConfigPath: filepath.Join(f.server, "rackbook.yml"), InfraDir: "infra", Runner: f.hook,
		Committer: gitstore.Identity{Name: "Rackbook", Email: "rackbook@example.org"}})
	if err != nil {
		t.Fatal(err)
	}
	f.store = st
	f.repo, err = New(Options{Dir: filepath.Join(f.server, "infra"), Shared: st, SharedWrite: write, Audit: f.audit,
		OnCommit: func(hash string, who *auth.Identity, scope string) {
			f.mu.Lock()
			f.commits = append(f.commits, hash+" "+scope)
			f.mu.Unlock()
		}})
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// push makes a commit on the laptop clone and pushes it; the store pulls it with pull.
func (f *sharedFix) push(t *testing.T, msg string, files map[string]string) {
	t.Helper()
	git(t, f.laptop, "pull", "--quiet", "origin", "main")
	for rel, body := range files {
		write(t, f.laptop, rel, body)
	}
	git(t, f.laptop, "add", "-A")
	git(t, f.laptop, "commit", "-m", msg)
	git(t, f.laptop, "push", "--quiet", "origin", "HEAD:refs/heads/main")
}

func (f *sharedFix) pull(t *testing.T) {
	t.Helper()
	if err := f.store.Pull(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func (f *sharedFix) edit(path, content string) Edit {
	id, _ := f.repo.mirror.BlobID(context.Background(), "HEAD", path)
	return Edit{Scope: scopeFor(path), Action: "edit", Who: alice, Files: []FileEdit{{Path: path, Base: id, Make: func([]byte) ([]byte, error) { return []byte(content), nil }}}}
}

func TestSharedReadsTheDirectoryAndItsOwnHistory(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newSharedFix(t, false)
	hosts, err := f.repo.Hosts()
	if err != nil || len(hosts) != 2 || hosts[0].Name != "a" || !hosts[0].HasVars {
		t.Fatalf("%v %+v", err, hosts)
	}
	f.push(t, "records only", map[string]string{"notes.txt": "n\n"})
	f.push(t, "infra edit", map[string]string{"infra/inventory/host_vars/b.yml": "ip: 100.64.0.9\n"})
	f.push(t, "both", map[string]string{"notes.txt": "m\n", "infra/inventory/host_vars/b.yml": "ip: 100.64.0.10\n"})
	f.pull(t)

	st := f.repo.State()
	if st.Branch != "main" || st.Head != git(t, f.server, "rev-parse", "HEAD") || st.Error != "" || st.SyncedAt.IsZero() {
		t.Fatalf("%+v", st)
	}
	cs, err := f.repo.Commits(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range cs {
		got = append(got, c.Subject)
	}
	if strings.Join(got, "|") != "both|infra edit|seed" {
		t.Fatalf("the infra history lists %v", got)
	}
	pg, err := f.repo.Activity(ctx, gitstore.ActivityQuery{})
	if err != nil || len(pg.Commits) != 3 {
		t.Fatalf("%v %+v", err, pg.Commits)
	}
	// a commit of both: the infra files only, relative to the directory
	d, err := f.repo.CommitDiff(ctx, pg.Commits[0].Hash)
	if err != nil || len(d.Files) != 1 || d.Files[0].Path != "inventory/host_vars/b.yml" || !strings.Contains(d.Files[0].Patch, "100.64.0.10") {
		t.Fatalf("%v %+v", err, d)
	}
	// the seed commit holds the whole ledger as well: none of it is infra
	d, err = f.repo.CommitDiff(ctx, pg.Commits[2].Hash)
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range d.Files {
		if strings.HasPrefix(fd.Path, "docs/") || fd.Path == "rackbook.yml" || strings.HasPrefix(fd.Path, "infra/") {
			t.Errorf("the seed commit shows %s", fd.Path)
		}
	}
	// the Repo cannot be made to fetch or write the clone itself
	if err := f.repo.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if f.repo.CanWrite() || !f.repo.Shared() {
		t.Fatal("writes are on without SharedWrite")
	}
	if _, err := f.repo.Apply(ctx, f.edit("inventory/host_vars/a.yml", "x: 1\n"), false); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("%v", err)
	}
}

func TestSharedApplyCommitsUnderInfraOnly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newSharedFix(t, true)
	if !f.repo.CanWrite() {
		t.Fatal("writes are off")
	}
	out, err := f.repo.Apply(ctx, f.edit("inventory/host_vars/a.yml", wVarsA+"extra: 1\n"), false)
	if err != nil {
		t.Fatal(err)
	}
	tip := git(t, f.bare, "rev-parse", "main")
	if out.Commit != tip || len(out.Diffs) != 1 || !strings.Contains(out.Diffs[0].Diff, "+extra: 1") {
		t.Fatalf("%+v (tip %s)", out, tip)
	}
	if files := git(t, f.bare, "show", "--name-only", "--format=", "main"); files != "infra/inventory/host_vars/a.yml" {
		t.Fatalf("the commit touches %q", files)
	}
	body := git(t, f.bare, "show", "--no-patch", "--format=%an|%cn|%B", "main")
	if !strings.HasPrefix(body, "Kazuha Mo|Rackbook|infra(host_vars/a): edit") || !strings.Contains(body, "Files: inventory/host_vars/a.yml") || !strings.Contains(body, "Edited-by: me@kazuha.org") {
		t.Fatalf("%s", body)
	}
	if got := f.commitHashes(); len(got) != 1 || got[0] != tip+" host_vars/a" {
		t.Fatalf("OnCommit: %v", got)
	}
	// the work tree has it, and the next edit sees the new base
	if b, _ := os.ReadFile(filepath.Join(f.server, "infra/inventory/host_vars/a.yml")); !strings.Contains(string(b), "extra: 1") {
		t.Fatal("the work tree does not have the edit")
	}
	// a stale base is a conflict, and nothing is pushed
	stale := f.edit("inventory/host_vars/a.yml", "y: 2\n")
	stale.Files[0].Base = "0000000000000000000000000000000000000000"
	var ce *ConflictError
	if _, err := f.repo.Apply(ctx, stale, false); !errors.As(err, &ce) || git(t, f.bare, "rev-parse", "main") != tip {
		t.Fatalf("%v", err)
	}
	// a preview commits nothing
	if out, err := f.repo.Apply(ctx, f.edit("inventory/host_vars/a.yml", wVarsA+"extra: 3\n"), true); err != nil || out.Commit != "" || git(t, f.bare, "rev-parse", "main") != tip {
		t.Fatalf("%v %+v", err, out)
	}
	// a file the editors do not own is refused before anything is written
	if _, err := f.repo.Apply(ctx, Edit{Scope: "x", Action: "edit", Who: alice, Files: []FileEdit{{Path: "roles/x/tasks.yml", Make: func([]byte) ([]byte, error) { return []byte("x"), nil }}}}, false); err == nil || git(t, f.bare, "rev-parse", "main") != tip {
		t.Fatalf("%v", err)
	}
	// the ledger does not list these commits, and the record writers still work
	if got := subjectsOf(t, f.store); strings.Contains(got, "infra(") {
		t.Fatalf("the ledger lists an infra edit: %s", got)
	}
}

func subjectsOf(t *testing.T, s *gitstore.Store) string {
	t.Helper()
	pg, err := s.Activity(context.Background(), gitstore.ActivityQuery{})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, c := range pg.Commits {
		out = append(out, c.Subject)
	}
	return strings.Join(out, "|")
}

func TestSharedApplyReplaysOnAMovedRemoteAndKeepsConflicts(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newSharedFix(t, true)
	moved := 0
	f.hook.before = func(c gitstore.Cmd) {
		for _, a := range c.Args {
			if a == "push" && moved == 0 {
				moved++
				f.push(t, "records meanwhile", map[string]string{"notes.txt": "n\n"})
			}
		}
	}
	if out, err := f.repo.Apply(ctx, f.edit("inventory/host_vars/a.yml", wVarsA+"extra: 1\n"), false); err != nil || out.Commit == "" {
		t.Fatalf("%v %+v", err, out)
	}
	if got := git(t, f.bare, "log", "--format=%s", "-3", "main"); !strings.HasPrefix(got, "infra(host_vars/a): edit\nrecords meanwhile\nseed") {
		t.Fatalf("%s", got)
	}
	if n := len(f.hook.pushes()); n != 2 {
		t.Fatalf("%d pushes", n)
	}
	// somebody changes the same file meanwhile: the edit is a conflict, not a silent overwrite
	moved = 0
	f.hook.before = func(c gitstore.Cmd) {
		for _, a := range c.Args {
			if a == "push" && moved == 0 {
				moved++
				f.push(t, "same file", map[string]string{"infra/inventory/host_vars/a.yml": "other: 1\n"})
			}
		}
	}
	before := git(t, f.bare, "rev-parse", "main")
	var ce *ConflictError
	if _, err := f.repo.Apply(ctx, f.edit("inventory/host_vars/a.yml", wVarsA+"extra: 2\n"), false); !errors.As(err, &ce) {
		t.Fatalf("%v", err)
	}
	if got := git(t, f.bare, "log", "--format=%s", before+"..main"); got != "same file" {
		t.Fatalf("%s", got)
	}
	if got := f.audit.outcomes(); len(got) == 0 || got[len(got)-1] != "conflict" {
		t.Fatalf("%v", got)
	}
	// and a branch that keeps moving is busy
	f.hook.before = func(c gitstore.Cmd) {
		for _, a := range c.Args {
			if a == "push" {
				f.push(t, "again "+strings.Repeat("x", moved), map[string]string{"notes.txt": "n" + strings.Repeat("x", moved) + "\n"})
				moved++
			}
		}
	}
	if _, err := f.repo.Apply(ctx, f.edit("inventory/host_vars/a.yml", "other: 1\nextra: 3\n"), false); !errors.Is(err, ErrBusy) {
		t.Fatalf("%v", err)
	}
}

// With the data repository's configuration broken, the infra editors pause with the other writers.
func TestSharedWritesPauseWhenTheConfigurationDoesNotLoad(t *testing.T) {
	t.Parallel()
	f := newSharedFix(t, true)
	f.push(t, "break it", map[string]string{"rackbook.yml": "title: [\n"})
	before := git(t, f.bare, "rev-parse", "main")
	_, err := f.repo.Apply(context.Background(), f.edit("inventory/host_vars/a.yml", wVarsA+"extra: 1\n"), false)
	if !errors.Is(err, gitstore.ErrConfig) || git(t, f.bare, "rev-parse", "main") != before {
		t.Fatalf("%v", err)
	}
	if got := f.audit.outcomes(); len(got) == 0 || got[len(got)-1] != "paused" {
		t.Fatalf("audited as %v", got)
	}
}

func TestSharedRevertRestoresTheFilesOfAnInfraCommit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newSharedFix(t, true)
	if _, err := f.repo.Apply(ctx, f.edit("inventory/host_vars/a.yml", wVarsA+"extra: 1\n"), false); err != nil {
		t.Fatal(err)
	}
	edit := git(t, f.bare, "rev-parse", "main")
	hist, err := f.repo.History(ctx, 5)
	if err != nil || len(hist) != 2 || hist[0].Hash != edit || !hist[0].Revertible || len(hist[0].Files) != 1 || hist[0].Files[0] != "inventory/host_vars/a.yml" {
		t.Fatalf("%v %+v", err, hist)
	}
	// the seed commit holds the whole ledger: it is not revertible from here, and says no more than that
	if hist[1].Revertible {
		t.Fatalf("the seed commit is revertible: %+v", hist[1])
	}
	out, err := f.repo.Revert(ctx, edit, alice, false)
	if err != nil {
		t.Fatal(err)
	}
	if files := git(t, f.bare, "show", "--name-only", "--format=", out.Commit); files != "infra/inventory/host_vars/a.yml" {
		t.Fatalf("%q", files)
	}
	if b, _ := os.ReadFile(filepath.Join(f.server, "infra/inventory/host_vars/a.yml")); string(b) != wVarsA {
		t.Fatalf("not restored: %s", b)
	}
}

func TestSharedBehindComparesTheInfraTreeNotCommitIDs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newSharedFix(t, false)
	applied := git(t, f.server, "rev-parse", "HEAD")
	behindOf := func(a string) bool { b, _ := f.repo.BehindTree(ctx, a); return b }
	if behindOf(applied) {
		t.Fatal("behind at the tip")
	}
	// record edits move the tip, not the infra tree
	f.push(t, "records", map[string]string{"notes.txt": "n\n"})
	f.push(t, "records again", map[string]string{"docs/ledger/todo.yml": "- {item: z, status: 完成}\n"})
	f.pull(t)
	if f.store.HeadCommit(ctx) == applied {
		t.Fatal("the tip did not move")
	}
	if behindOf(applied) || behindOf(applied[:7]) {
		t.Fatal("a record edit makes the host look behind")
	}
	// an infra edit does
	f.push(t, "infra", map[string]string{"infra/inventory/host_vars/b.yml": "ip: 100.64.0.9\n"})
	f.pull(t)
	if !behindOf(applied) {
		t.Fatal("an infra edit does not make the host behind")
	}
	// and the host that applied the newest tree is not behind, whatever came after
	newest := git(t, f.server, "rev-parse", "HEAD")
	f.push(t, "records 3", map[string]string{"notes.txt": "m\n"})
	f.pull(t)
	if behindOf(newest) {
		t.Fatal("a record edit after the applied commit makes the host behind")
	}
	// what cannot be shown equal is behind: an unknown commit, one that is not a hash, a short one
	for _, a := range []string{"0123456789abcdef0123456789abcdef01234567", "nothex", "abc", ""} {
		if b, unknown := f.repo.BehindTree(ctx, a); !b || !unknown {
			t.Errorf("%q: behind %v, unknown %v", a, b, unknown)
		}
	}
	// a known commit with another infra tree is behind, and not unknown
	if b, unknown := f.repo.BehindTree(ctx, applied); !b || unknown {
		t.Errorf("an old commit: behind %v, unknown %v", b, unknown)
	}
}
