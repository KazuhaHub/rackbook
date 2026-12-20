package gitstore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/auth"
)

// A write that waited for the store's lock is checked again once it has it: a person removed (or the
// file broken) in the meantime does not get through on an answer given before.
func TestWriteInfraChecksTheGateAfterTheLock(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t)
	commitAt(t, e, "2026-03-01T10:00:00Z", "add infra", map[string]string{"infra/site.yml": "a: 1\n"})
	s := open(t, e.server, func(o *Options) { o.InfraDir = "infra" })
	allowed := true
	s.SetInfraWriteGate(func(*auth.Identity) bool { return allowed })
	applied := 0
	write := func() error {
		return s.WriteInfra(ctx, editor, func() (*InfraChange, error) {
			applied++
			if _, err := WriteFiles(filepath.Join(s.Config().Dir, "infra"), map[string][]byte{"site.yml": []byte("a: 2\n")}); err != nil {
				return nil, err
			}
			return &InfraChange{Files: []string{"site.yml"}, Subject: "infra(site): edit"}, nil
		}, nil)
	}
	tip := sh(t, e.bare, "rev-parse", "main")

	s.mu.Lock() // a write is already running
	done := make(chan error, 1)
	go func() { done <- write() }()
	time.Sleep(50 * time.Millisecond)
	allowed = false // the person is taken out while the write waits
	s.mu.Unlock()
	if err := <-done; !errors.Is(err, ErrInfraRevoked) {
		t.Fatalf("a queued write of someone revoked: %v", err)
	}
	if applied != 0 || sh(t, e.bare, "rev-parse", "main") != tip {
		t.Fatalf("the revoked write ran (%d) or committed", applied)
	}

	allowed = true
	// a configuration that does not load pauses it as well
	if err := os.WriteFile(filepath.Join(e.server, "rackbook.yml"), []byte("branding: 5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	_ = s.reload()
	s.mu.Unlock()
	if err := write(); !errors.Is(err, ErrConfig) {
		t.Fatalf("a write while the file does not load: %v", err)
	}
}

// The state of a configuration that does not load is one value: the problem and, with --infra-dir, the
// lists of the file as it is now come together, and a fixed file clears both at once.
func TestConfigStateIsOneValue(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	s := open(t, e.server, func(o *Options) { o.InfraDir = "infra" })
	good, err := os.ReadFile(filepath.Join(e.server, "rackbook.yml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, problem, lists := s.ConfigState()
	if cfg == nil || problem != "" || lists != nil {
		t.Fatalf("healthy: %v %q %v", cfg, problem, lists)
	}
	broken := "branding: 5\nauth:\n  roles:\n    admin: [a@x.org]\n  auditors: [b@x.org]\n"
	if err := os.WriteFile(filepath.Join(e.server, "rackbook.yml"), []byte(broken), 0o644); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	_ = s.reload()
	s.mu.Unlock()
	cfg2, problem, lists := s.ConfigState()
	if cfg2 != cfg || problem == "" || lists == nil || !lists.AdminOK || len(lists.Admin) != 1 || lists.Admin[0] != "a@x.org" || lists.Auditors[0] != "b@x.org" {
		t.Fatalf("broken: same config %v, %q %+v", cfg2 == cfg, problem, lists)
	}
	if err := os.WriteFile(filepath.Join(e.server, "rackbook.yml"), good, 0o644); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	err = s.reload()
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	cfg3, problem, lists := s.ConfigState()
	if cfg3 == cfg || problem != "" || lists != nil || s.ConfigProblem() != "" {
		t.Fatalf("fixed: %q %v", problem, lists)
	}

	// without --infra-dir the lists are not read at all
	s2 := open(t, e.server, nil)
	if err := os.WriteFile(filepath.Join(e.server, "rackbook.yml"), []byte(broken), 0o644); err != nil {
		t.Fatal(err)
	}
	s2.mu.Lock()
	_ = s2.reload()
	s2.mu.Unlock()
	if _, problem, lists := s2.ConfigState(); problem == "" || lists != nil {
		t.Fatalf("without --infra-dir: %q %v", problem, lists)
	}
}

// A revocation that is only on origin when the write starts (the clone has not pulled it) is seen once the
// write has synced, and a revocation that lands while the push is rejected is seen on the replay.
func TestWriteInfraChecksTheGateAfterEverySync(t *testing.T) {
	t.Parallel()
	for _, onReplay := range []bool{false, true} {
		ctx := context.Background()
		e := newEnv(t)
		commitAt(t, e, "2026-03-01T10:00:00Z", "add infra", map[string]string{"infra/site.yml": "a: 1\n"})
		s := open(t, e.server, func(o *Options) { o.InfraDir = "infra" })
		// the person is revoked once a marker file is in the clone
		s.SetInfraWriteGate(func(*auth.Identity) bool {
			_, err := os.Stat(filepath.Join(e.server, "infra", "revoked"))
			return err != nil
		})
		revoke := func() {
			commitAt(t, e, "2026-03-02T10:00:00Z", "revoke", map[string]string{"infra/revoked": "x\n"})
		}
		if onReplay {
			done := false
			s.beforePush = func() {
				if !done {
					done = true
					revoke() // the push is rejected, and the write is replayed on the new tip
				}
			}
		} else {
			revoke()
		}
		tip := sh(t, e.bare, "rev-parse", "main")
		applied := 0
		err := s.WriteInfra(ctx, editor, func() (*InfraChange, error) {
			applied++
			if _, err := WriteFiles(filepath.Join(s.Config().Dir, "infra"), map[string][]byte{"site.yml": []byte("a: 2\n")}); err != nil {
				return nil, err
			}
			return &InfraChange{Files: []string{"site.yml"}, Subject: "infra(site): edit"}, nil
		}, nil)
		if !errors.Is(err, ErrInfraRevoked) {
			t.Fatalf("onReplay=%v: %v", onReplay, err)
		}
		wantApplied := 0
		if onReplay {
			wantApplied = 1
		}
		if applied != wantApplied {
			t.Errorf("onReplay=%v: apply ran %d times", onReplay, applied)
		}
		if got := sh(t, e.bare, "log", "--format=%s", tip+"..main"); onReplay && got != "revoke" || !onReplay && got != "" {
			t.Errorf("onReplay=%v: commits after the tip: %q", onReplay, got)
		}
		if st := sh(t, e.server, "status", "--porcelain", "--untracked-files=all"); st != "" {
			t.Errorf("onReplay=%v: dirty: %s", onReplay, st)
		}
	}
}
