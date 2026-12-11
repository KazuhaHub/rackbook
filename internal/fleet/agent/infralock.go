//go:build linux

package agent

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"
)

// HoldInfraLock takes infra-pull's lock at path (waiting up to timeout; zero means one try) and follows infra-pull's
// protocol: the holder writes lock.since (epoch seconds, from now(), read after the lock was got) atomically, and
// removes it when it lets go; a waiting infra-pull reads its age to tell a stuck holder from a working one. release
// removes lock.since and then the lock; it may be called more than once. The error is ErrLockTimeout when the lock was
// still held when the wait ended, and ctx.Err() when ctx ended first.
func HoldInfraLock(ctx context.Context, path string, timeout time.Duration, now func() time.Time) (release func(), err error) {
	lock, err := LockFile(ctx, path, timeout)
	if err != nil {
		return nil, err
	}
	since := filepath.Join(filepath.Dir(path), "lock.since")
	if err := writeSince(since, now().Unix()); err != nil {
		slog.Warn("cannot write lock.since", "path", since, "err", err)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			removeSince(since)
			lock.Close()
		})
	}, nil
}

// writeSince writes "<epoch>\n" to path through path+".new" and a rename, as infra-pull does.
func writeSince(path string, epoch int64) error {
	if err := os.WriteFile(path+".new", []byte(strconv.FormatInt(epoch, 10)+"\n"), 0o644); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}

func removeSince(path string) {
	os.Remove(path)
	os.Remove(path + ".new")
}
