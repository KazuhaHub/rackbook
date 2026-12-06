package fsutil

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestWinLongPath(t *testing.T) {
	long := strings.Repeat("d", 120)
	cases := []struct{ name, in, want string }{
		{"short stays as it is", `C:\data\state\x.tmp`, `C:\data\state\x.tmp`},
		{"slashes and doubled separators", `C:/data//state/./x.tmp`, `C:\data\state\x.tmp`},
		{"dot dot", `C:\data\old\..\state\x`, `C:\data\state\x`},
		{"dot dot stops at the root", `C:\..\..\x`, `C:\x`},
		{"drive root", `C:\`, `C:\`},
		{"short UNC", `\\srv\share\a\b`, `\\srv\share\a\b`},
		{"not absolute", `state\x`, `state\x`},
		{"already extended", `\\?\C:\` + long + `\` + long + `\x`, `\\?\C:\` + long + `\` + long + `\x`},
		{"long drive path gets the prefix", `C:\` + long + `\` + long + `\x.tmp`, `\\?\C:\` + long + `\` + long + `\x.tmp`},
		{"long path is cleaned before the prefix", `C:/` + long + `//` + long + `/./x.tmp`, `\\?\C:\` + long + `\` + long + `\x.tmp`},
		{"long UNC path", `\\srv\share\` + long + `\` + long + `\x`, `\\?\UNC\srv\share\` + long + `\` + long + `\x`},
	}
	for _, c := range cases {
		if got := winLongPath(c.in); got != c.want {
			t.Errorf("%s: winLongPath(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
	// the length rule: the prefix starts at 248 characters
	base := `C:\` + strings.Repeat("a", longPathMin-1-3) // 247
	if got := winLongPath(base); got != base {
		t.Errorf("247 characters got the prefix: %q", got)
	}
	if got := winLongPath(base + "a"); !strings.HasPrefix(got, `\\?\C:\`) {
		t.Errorf("248 characters did not get the prefix: %q", got)
	}
}

type fakeInfo struct{ mode fs.FileMode }

func (f fakeInfo) Name() string       { return "f" }
func (f fakeInfo) Size() int64        { return 0 }
func (f fakeInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeInfo) Sys() any           { return nil }

// files maps a name to its mode; a name that is not there does not exist.
func statOf(files map[string]fs.FileMode) func(string) (fs.FileInfo, error) {
	return func(p string) (fs.FileInfo, error) {
		if m, ok := files[p]; ok {
			return fakeInfo{m}, nil
		}
		return nil, &fs.PathError{Op: "stat", Path: p, Err: fs.ErrNotExist}
	}
}

// run moves with a move function that fails with errs in turn (then succeeds), and returns the number of calls, the time
// slept and the error.
func run(files map[string]fs.FileMode, errs ...error) (calls int, slept time.Duration, err error) {
	r := retrier{
		move: func(string, string) error {
			calls++
			if calls <= len(errs) {
				return errs[calls-1]
			}
			return nil
		},
		stat:  statOf(files),
		sleep: func(d time.Duration) { slept += d },
	}
	err = r.rename("src", "dst")
	return
}

func TestRetryDecision(t *testing.T) {
	sharing := fmt.Errorf("MoveFileEx: %w", errorSharingViolation)
	lock := fmt.Errorf("MoveFileEx: %w", errorLockViolation)
	denied := fmt.Errorf("MoveFileEx: %w", errorAccessDenied)
	other := syscall.Errno(2)
	const regular, readonly = fs.FileMode(0o666), fs.FileMode(0o444)
	cases := []struct {
		name  string
		files map[string]fs.FileMode
		err   error
		retry bool
	}{
		{"sharing violation", map[string]fs.FileMode{"src": regular, "dst": regular}, sharing, true},
		{"lock violation", map[string]fs.FileMode{"src": regular, "dst": regular}, lock, true},
		{"sharing violation even for a directory", map[string]fs.FileMode{"src": fs.ModeDir | 0o777}, sharing, true},
		{"denied, writable regular target", map[string]fs.FileMode{"src": regular, "dst": regular}, denied, true},
		{"denied, read-only target", map[string]fs.FileMode{"src": regular, "dst": readonly}, denied, false},
		{"denied, target is a directory", map[string]fs.FileMode{"src": regular, "dst": fs.ModeDir | 0o777}, denied, false},
		{"denied, no target, regular source (scanner on the fresh temp file, target pending deletion)", map[string]fs.FileMode{"src": regular}, denied, true},
		{"denied, no target, source is a directory", map[string]fs.FileMode{"src": fs.ModeDir | 0o777}, denied, false},
		{"denied, no target and no source", map[string]fs.FileMode{}, denied, false},
		{"another error", map[string]fs.FileMode{"src": regular, "dst": regular}, other, false},
		{"not an errno", map[string]fs.FileMode{"src": regular, "dst": regular}, errors.New("boom"), false},
	}
	for _, c := range cases {
		calls, _, err := run(c.files, c.err)
		if c.retry && (err != nil || calls != 2) {
			t.Errorf("%s: should be retried and then pass: err=%v calls=%d", c.name, err, calls)
		}
		if !c.retry && (err == nil || calls != 1) {
			t.Errorf("%s: should fail at once: err=%v calls=%d", c.name, err, calls)
		}
	}
}

func TestRetryIsBounded(t *testing.T) {
	always := make([]error, 100)
	for i := range always {
		always[i] = errorSharingViolation
	}
	calls, slept, err := run(map[string]fs.FileMode{"src": 0o666, "dst": 0o666}, always...)
	if err == nil {
		t.Fatal("a move that always fails must fail")
	}
	if calls != maxRetries+1 {
		t.Errorf("%d calls, want %d", calls, maxRetries+1)
	}
	if slept > 160*time.Millisecond {
		t.Errorf("slept %v: the callers hold a lock meanwhile", slept)
	}
	var le *os.LinkError
	var en syscall.Errno
	if !errors.As(err, &le) || !errors.As(err, &en) || en != errorSharingViolation || le.Old != "src" || le.New != "dst" {
		t.Errorf("the error does not name the move and its cause: %#v", err)
	}
}

func TestFlushRetriesOnSharingAndGivesUpAtTheBound(t *testing.T) {
	var slept time.Duration
	sleep := func(d time.Duration) { slept += d }
	calls := 0
	err := retryFlush(func() error {
		calls++
		if calls < 3 {
			return fmt.Errorf("flush: %w", errorSharingViolation)
		}
		return nil
	}, sleep)
	if err != nil || calls != 3 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
	// access denied, or another error, is not retried here
	for _, e := range []error{errorAccessDenied, syscall.Errno(2), errors.New("boom")} {
		calls = 0
		if err := retryFlush(func() error { calls++; return e }, sleep); err == nil || calls != 1 {
			t.Errorf("%v: err=%v calls=%d", e, err, calls)
		}
	}
	calls, slept = 0, 0
	err = retryFlush(func() error { calls++; return errorLockViolation }, sleep)
	if err == nil || calls != maxRetries+1 || slept > 160*time.Millisecond {
		t.Fatalf("err=%v calls=%d slept=%v", err, calls, slept)
	}
}

// A flush that fails after the file is in place is logged and is not an error, so no caller can undo what was done.
func TestAFailedFlushAfterTheMoveIsNotAnError(t *testing.T) {
	old := flushFile
	t.Cleanup(func() { flushFile = old })
	var got string
	flushFile = func(p string) error { got = p; return errorSharingViolation }
	FlushLogged("the-file") // no result to check: it cannot fail
	if got != "the-file" {
		t.Fatalf("the flush was not tried: %q", got)
	}
}
