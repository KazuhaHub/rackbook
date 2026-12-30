package gitstore

// The infra editors with --infra-dir: infra lives in a directory of the data
// repository, so its edits are commits of this store, made through the same
// loop as every other write (sync to origin, apply, commit, push, replay on a
// moved remote), under the same lock and with the same credential. What sets
// them apart is the one thing they may do and the others may not: write under
// the infra directory, and nothing outside it.

import (
	"context"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/config"
)

// ErrNoInfraDir is returned by WriteInfra on a store opened without InfraDir.
var ErrNoInfraDir = errors.New("the data repository has no infra directory (--infra-dir)")

// InfraDir is the directory of the data repository the infra pages follow
// (Options.InfraDir, cleaned), or "".
func (s *Store) InfraDir() string { return s.infraDir }

// Branch is the branch the store follows ("" without Git).
func (s *Store) Branch() string { return s.branch }

// CanWriteInfra reports whether the infra editors can commit: there is an infra
// directory and the clone has an origin to push to.
func (s *Store) CanWriteInfra() bool { return s.infraDir != "" && s.HasRemote() }

// InfraState says how fresh the infra directory is: the commit the clone is at,
// when the clone last synced with origin (a pull or the start of a write) and
// why the latest attempt failed ("" = it worked). The infra pages show it.
func (s *Store) InfraState(ctx context.Context) (head string, syncedAt time.Time, errText string) {
	s.pullMu.Lock()
	syncedAt, errText = s.pullAt, s.pullErr
	s.pullMu.Unlock()
	return s.HeadCommit(ctx), syncedAt, errText
}

func (s *Store) notePull(err error) {
	s.pullMu.Lock()
	defer s.pullMu.Unlock()
	if err != nil {
		s.pullErr = err.Error()
		return
	}
	s.pullAt, s.pullErr = time.Now(), ""
}

// checkReserved refuses a config that names a file or directory inside the
// infra directory (the literal one is also refused when the config loads).
func (s *Store) checkReserved(cfg *config.Config) error {
	if err := cfg.ReserveDirs(s.repo.Reserved...); err != nil {
		return err
	}
	if s.infraDir != "" {
		// /infra is in this repository: its administrators and auditors are the admin list and
		// auth.auditors of this very file, so they must be exact entries
		return cfg.RequireExactInfraLists()
	}
	return nil
}

// InfraChange is what an infra edit did to the work tree.
type InfraChange struct {
	// Files are the files it wrote or removed, relative to the infra directory.
	Files []string
	// Subject and Trailers make the commit message (see CommitMessage).
	Subject  string
	Trailers []string
}

// ErrInfraRevoked is returned by WriteInfra when, once the write had its turn, the person was no
// longer allowed to make infra commits (the gate set with SetInfraWriteGate).
var ErrInfraRevoked = errors.New("this person may no longer change infra")

// SetInfraWriteGate sets a check that WriteInfra makes again after it has the write lock, so that a
// write that waited for the lock while the configuration changed (a person removed, or the file broken)
// does not go through on an answer given earlier. Call it before the server takes requests.
func (s *Store) SetInfraWriteGate(f func(who *auth.Identity) bool) { s.infraGate = f }

// infraAllowed is the check made under the write lock, before the first sync and again after each one:
// the configuration loads, and the person is still allowed to change infra.
func (s *Store) infraAllowed(who *auth.Identity) error {
	if p := s.ConfigProblem(); p != "" {
		return &ConfigError{Err: errors.New(p)}
	}
	if s.infraGate != nil && !s.infraGate(who) {
		return ErrInfraRevoked
	}
	return nil
}

// WriteInfra makes one infra commit as who: it syncs the clone to origin, calls
// apply (which changes files under the infra directory and says which), commits
// exactly those files and pushes. When the push is rejected because the branch
// moved, apply runs again on the new tip, at most MaxAttempts times (then
// ErrRemoteBusy). apply returning an error, or no files, commits nothing; an
// error it returns is returned as it is.
//
// after is called, under the store's lock, with the full hash of the commit that
// reached the branch. The edit goes to the tracked branch directly whatever
// write.mode says: infra edits are never a pull request. A config that does not
// load pauses it like every other write (the clone is not touched then).
func (s *Store) WriteInfra(ctx context.Context, who *auth.Identity, apply func() (*InfraChange, error), after func(full string)) error {
	if s.infraDir == "" {
		return ErrNoInfraDir
	}
	if !s.git || !s.HasRemote() {
		return errors.New("infra edits need the data repository to be a Git clone with an origin to push to")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.infraAllowed(who); err != nil {
		return err
	}
	abs := filepath.Join(s.cur.Load().Config.Dir, filepath.FromSlash(s.infraDir))
	if err := noSymlinkOnTheWay(s.cur.Load().Config.Dir, abs); err != nil {
		return err
	}
	_, _, err := s.commitLoop(ctx, who, WriteOptions{Direct: true}, func() (*change, error) {
		// commitLoop has synced with origin just before this runs (on every attempt, a replay on a moved
		// remote included), so a revocation that was only on origin is in force now
		if err := s.infraAllowed(who); err != nil {
			return nil, err
		}
		ic, err := apply()
		var files []string
		if ic != nil {
			for _, f := range ic.Files {
				clean := path.Clean(filepath.ToSlash(f))
				if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
					return nil, fmt.Errorf("infra file %q leaves the infra directory", f)
				}
				files = append(files, s.infraDir+"/"+clean)
			}
		}
		if err != nil {
			if len(files) > 0 { // it failed half way: take back what it wrote
				// files are written, as in commitLoop: the cleanup no longer follows the request
				ctx, cancel := detached(ctx, cleanupTimeout)
				defer cancel()
				parent, _ := s.repo.Head(ctx)
				s.discard(ctx, parent, files)
			}
			return nil, err
		}
		if len(files) == 0 {
			return &change{}, nil
		}
		return &change{Files: files, Subject: ic.Subject, Trailers: ic.Trailers, infra: true, after: after}, nil
	})
	return err
}
