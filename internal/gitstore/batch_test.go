package gitstore

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/edit"
	"github.com/kazuhahub/rackbook/internal/roles"
)

func todoAdd(item string) edit.Op {
	return edit.Op{Kind: edit.Add, Collection: "todo", Data: map[string]any{"item": item, "status": "待办"}}
}

func TestBatchIsOneCommitWithARecordLinePerRecord(t *testing.T) {
	t.Parallel()
	var calls []string
	e := newEnv(t)
	s := open(t, e.server, func(o *Options) {
		o.OnCommit = func(_ string, _ *auth.Identity, record string) { calls = append(calls, record) }
	})
	ctx := context.Background()
	// The remote moves before the first push: the whole batch is applied again.
	raced := false
	s.beforePush = func() {
		if raced {
			return
		}
		raced = true
		other := open(t, e.laptop, nil)
		if _, err := other.Write(ctx, todoAdd("theirs"), editor); err != nil {
			t.Error(err)
		}
	}
	ops := []edit.Op{todoAdd("one"), todoAdd("two"), sshEdit(t, s, "TCP 22")}
	res, err := s.WriteFunc(ctx, ApplyOpsAs(editor, ops, false), editor, WriteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := sh(t, e.bare, "rev-list", "--count", "main"); got != "3" || !raced {
		t.Fatalf("seed, theirs and the batch: %s", got)
	}
	ssh := "services/web-hostco-ashburn-va-us-dc/SSH"
	msg := sh(t, e.bare, "log", "-1", "--format=%B", "main")
	if !strings.HasPrefix(msg, "ledger: apply 3 changes (todo, services)\n") || !strings.Contains(msg, "Record: todo/one\nRecord: todo/two\nRecord: "+ssh) {
		t.Fatal(msg)
	}
	if len(calls) != 1 || calls[0] != "todo/one,todo/two,"+ssh {
		t.Fatalf("%q", calls)
	}
	for _, id := range []string{"one", "two"} {
		h, err := s.History(ctx, 10, "todo", id)
		if err != nil || len(h) != 1 || h[0].Hash != res.Commit {
			t.Fatalf("%s: %v %+v", id, err, h)
		}
		page, err := s.Activity(ctx, ActivityQuery{Collection: "todo", ID: id, Limit: 10})
		if err != nil || len(page.Commits) != 1 || len(page.Commits[0].Records) != 3 {
			t.Fatalf("%s: %v %+v", id, err, page)
		}
	}
}

func TestConfirmedRecordsNamesTheRecordInACommitOfSeveral(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	commit := func(msg string) {
		if err := os.WriteFile(filepath.Join(e.server, "note.txt"), []byte(msg), 0o644); err != nil {
			t.Fatal(err)
		}
		sh(t, e.server, "add", "note.txt")
		sh(t, e.server, "commit", "-m", msg)
	}
	confirm := "Secret-scan: confirmed-not-secret by ann (secret-assignment)"
	commit("old\n\nRecord: todo/old\n" + confirm)
	commit("batch\n\nRecord: todo/a\nRecord: todo/b\n" + confirm + " record todo/a")
	commit("several, unnamed\n\nRecord: todo/c\nRecord: todo/d\n" + confirm)
	// the only Record trailer is another record's than the one named
	commit("one\n\nRecord: todo/e\n" + confirm + " record todo/f")
	got, err := ConfirmedRecords(context.Background(), e.server)
	if err != nil {
		t.Fatal(err)
	}
	for ref, want := range map[string]bool{"todo/old": true, "todo/a": true, "todo/b": false, "todo/c": false, "todo/d": false, "todo/e": false} {
		if got[ref] != want {
			t.Errorf("%s: confirmed=%v, want %v", ref, got[ref], want)
		}
	}
}

func TestBatchWriteOptionsAndConfirmation(t *testing.T) {
	t.Parallel()
	ops := []edit.Op{{Kind: edit.Add, Collection: "todo"}, {Kind: edit.Edit, Collection: "sites"}}
	cfg := &config.Config{}
	cfg.Auth.MCP.DirectPush = []config.DirectPush{{Roles: []string{"editor"}, Collections: []string{"todo"}}}
	who := &auth.Identity{ID: "ed", Method: auth.MethodOAuth, Role: roles.Editor}
	if o := WriteOptionsForAll(who, cfg, ops[:1]); o.ForcePR {
		t.Fatalf("%+v", o)
	}
	for _, list := range [][]edit.Op{ops, {ops[1], ops[0]}} {
		if o := WriteOptionsForAll(who, cfg, list); !o.ForcePR || o.BranchPrefix != "rackbook/mcp/ed" {
			t.Fatalf("one change needs a pull request: %+v", o)
		}
	}
	// A token that may confirm the first change alone may not confirm the batch.
	cfg.Modules = map[string]*config.Module{"m": {Token: "t", Collection: "todo", DirectPush: true}}
	tok := &auth.Identity{ID: "boss", Method: auth.MethodToken, Token: "t", Role: roles.Admin}
	if !MayConfirm(tok, cfg, edit.Add, "todo") || MayConfirmWith(tok, cfg, WriteOptionsForAll(tok, cfg, ops)) {
		t.Fatal("the batch is a pull request: no confirmation")
	}
	// The module rules apply to every change, before anything is read.
	_, err := ApplyOpsAs(tok, ops, false)(cfg)
	be, ok := err.(*edit.BatchError)
	if !ok || len(be.Items) != 1 || be.Items[0].Index != 1 {
		t.Fatalf("%v", err)
	}
}

// cancelAfterApply cancels the request once the files are written.
func cancelAfterApply(apply ApplyFunc, cancel context.CancelFunc) ApplyFunc {
	return func(cfg *config.Config) (*edit.Result, error) {
		res, err := apply(cfg)
		cancel()
		return res, err
	}
}

// level fails unless the clone is clean and at the remote's tip.
func level(t *testing.T, s *Store, e env) {
	t.Helper()
	if err := s.repo.cloneProblem(context.Background()); err != nil {
		t.Fatal(err)
	}
	if head, tip := sh(t, e.server, "rev-parse", "HEAD"), sh(t, e.bare, "rev-parse", "main"); head != tip {
		t.Fatalf("clone at %s, remote at %s", head, tip)
	}
}

// Once the files are written the write is finished, and reported as what happened.
func TestAWriteThatHasStartedIsFinished(t *testing.T) {
	t.Parallel()
	// when the request is cancelled
	for name, when := range map[string]string{"before the commit": "apply", "after the push landed": "pushed", "push landed, error seen": "lost"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			calls := 0
			s := open(t, e.server, func(o *Options) { o.OnCommit = func(string, *auth.Identity, string) { calls++ } })
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			apply := ApplyOpsAs(editor, []edit.Op{todoAdd("cancelled")}, false)
			if when == "apply" {
				apply = cancelAfterApply(apply, cancel)
			} else {
				s.pushFn = func(pctx context.Context, branch string) error {
					if err := s.repo.Push(pctx, branch); err != nil {
						return err
					}
					cancel()
					if when == "lost" {
						return errors.New("connection reset")
					}
					return nil
				}
			}
			res, err := s.WriteFunc(ctx, apply, editor, WriteOptions{})
			if err != nil || res.Commit == "" || calls != 1 {
				t.Fatalf("%v %+v, OnCommit %d times", err, res, calls)
			}
			level(t, s, e)
		})
	}
}

func TestCancelledWriteIsNotRetried(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	s := open(t, e.server, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	applied := 0
	s.beforePush = func() {
		// someone else pushes first, and the request goes away
		if _, err := open(t, e.laptop, nil).Write(context.Background(), todoAdd("theirs"), editor); err != nil {
			t.Error(err)
		}
		cancel()
	}
	apply := ApplyOpsAs(editor, []edit.Op{todoAdd("cancelled")}, false)
	_, err := s.WriteFunc(ctx, func(cfg *config.Config) (*edit.Result, error) {
		applied++
		return apply(cfg)
	}, editor, WriteOptions{})
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "nothing was committed") || applied != 1 {
		t.Fatalf("applied %d times: %v", applied, err)
	}
	if err := s.repo.cloneProblem(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := sh(t, e.server, "rev-list", "--count", "origin/main..HEAD"); n != "0" {
		t.Fatalf("%s unpushed commits are left", n)
	}
}

func TestATimedOutAttemptStillCleansUp(t *testing.T) {
	t.Parallel()
	for name, landed := range map[string]bool{"nothing landed": false, "the push landed": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			s := open(t, e.server, nil)
			s.attemptTimeout = 3 * time.Second
			s.pushFn = func(ctx context.Context, branch string) error {
				if landed {
					if err := s.repo.Push(ctx, branch); err != nil {
						return err
					}
				}
				<-ctx.Done()
				return ctx.Err()
			}
			res, err := s.WriteFunc(context.Background(), ApplyOpsAs(editor, []edit.Op{todoAdd("slow")}, false), editor, WriteOptions{})
			if landed != (err == nil) || landed && res.Commit == "" {
				t.Fatalf("%v %+v", err, res)
			}
			level(t, s, e)
		})
	}
}

// The pull request path: the attempt runs out while GitHub does not answer.
func TestATimedOutPullRequestStillCleansUp(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	release := make(chan struct{})
	gh := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer gh.Close()
	defer close(release)
	s := open(t, e.server, func(o *Options) {
		o.GitHubToken, o.GitHubRepo, o.GitHubAPI = "t", "acme/ledger", gh.URL
	})
	s.attemptTimeout = 3 * time.Second
	_, err := s.WriteFunc(context.Background(), ApplyOpsAs(editor, []edit.Op{todoAdd("slow")}, false), editor, WriteOptions{ForcePR: true})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	level(t, s, e)
}

func TestCancelledInfraWrite(t *testing.T) {
	t.Parallel()
	for name, fails := range map[string]bool{"written": false, "failed half way": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			commitAt(t, e, "2026-03-01T10:00:00Z", "add infra", map[string]string{"infra/site.yml": "a: 1\n"})
			s := open(t, e.server, func(o *Options) { o.InfraDir = "infra" })
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			after := ""
			err := s.WriteInfra(ctx, editor, func() (*InfraChange, error) {
				if _, err := WriteFiles(filepath.Join(s.Config().Dir, "infra"), map[string][]byte{"site.yml": []byte("a: 2\n")}); err != nil {
					return nil, err
				}
				cancel()
				ic := &InfraChange{Files: []string{"site.yml"}, Subject: "infra(site): edit"}
				if fails {
					return ic, errors.New("half way")
				}
				return ic, nil
			}, func(full string) { after = full })
			if fails != (err != nil) || fails == (after != "") {
				t.Fatalf("%v, after %q", err, after)
			}
			level(t, s, e)
		})
	}
}
