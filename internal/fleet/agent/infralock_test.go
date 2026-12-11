//go:build linux

package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHoldInfraLockWritesAndRemovesLockSince(t *testing.T) {
	path := filepath.Join(t.TempDir(), "infra", "lock")
	since := filepath.Join(filepath.Dir(path), "lock.since")
	calls := 0
	now := func() time.Time { calls++; return time.Unix(1700000123, 0) }
	release, err := HoldInfraLock(context.Background(), path, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Errorf("the clock was read %d times", calls)
	}
	data, err := os.ReadFile(since)
	if err != nil || strings.TrimSpace(string(data)) != "1700000123" {
		t.Fatalf("lock.since %q %v", data, err)
	}
	if _, err := HoldInfraLock(context.Background(), path, 0, now); !errors.Is(err, ErrLockTimeout) {
		t.Errorf("a second holder: %v", err)
	}
	release()
	release() // more than once is fine
	if _, err := os.Stat(since); !os.IsNotExist(err) {
		t.Errorf("lock.since is left: %v", err)
	}
	if _, err := os.Stat(since + ".new"); !os.IsNotExist(err) {
		t.Errorf("lock.since.new is left: %v", err)
	}
	again, err := HoldInfraLock(context.Background(), path, 0, now)
	if err != nil {
		t.Fatalf("the lock is still held: %v", err)
	}
	again()
}

func TestHoldInfraLockWaitsForTheHolder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	first, err := HoldInfraLock(context.Background(), path, 0, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	go func() { time.Sleep(300 * time.Millisecond); first() }()
	second, err := HoldInfraLock(context.Background(), path, 10*time.Second, time.Now)
	if err != nil {
		t.Fatalf("did not get the lock after the holder let go: %v", err)
	}
	second()
}

func TestHoldInfraLockStopsWithItsContext(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	first, err := HoldInfraLock(context.Background(), path, 0, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	defer first()
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(200 * time.Millisecond); cancel() }()
	if _, err := HoldInfraLock(ctx, path, time.Minute, time.Now); !errors.Is(err, context.Canceled) {
		t.Errorf("%v", err)
	}
}
