package fsutil

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"strings"
	"syscall"
	"time"
)

// The parts of the Windows rename that are plain logic live here, without a build tag, so that the tests run on every
// system: the path rules of the Windows API and the decision of which failures are worth another try.

// Windows error numbers, as syscall.Errno on any system (errors.As finds them in a wrapped error).
const (
	errorAccessDenied     syscall.Errno = 5
	errorSharingViolation syscall.Errno = 32
	errorLockViolation    syscall.Errno = 33
)

// longPathMin is the length from which an absolute path gets the \\?\ prefix, as os.Rename does (a directory path over
// 248 characters, or a file path over 259, does not work without it).
const longPathMin = 248

// winLongPath turns an absolute Windows path into the form the Win32 calls take: backslashes only, cleaned (no ".",
// "..", or doubled separators, which the \\?\ form does not tolerate), and prefixed with \\?\ (\\?\UNC\ for a UNC path)
// when it is long. A path that already has a \\?\ or \\.\ prefix, or that is not absolute, is returned as it is.
func winLongPath(p string) string {
	p = strings.ReplaceAll(p, "/", `\`)
	if strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\\.\`) {
		return p
	}
	vol, rest := "", p
	unc := false
	switch {
	case strings.HasPrefix(p, `\\`):
		// \\server\share\dir: the volume is the first two names
		unc = true
		parts := strings.SplitN(strings.TrimLeft(p, `\`), `\`, 3)
		if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
			return p
		}
		vol = `\\` + parts[0] + `\` + parts[1]
		rest = ""
		if len(parts) == 3 {
			rest = `\` + parts[2]
		}
	case len(p) >= 3 && p[1] == ':' && p[2] == '\\':
		vol, rest = p[:2], p[2:]
	default:
		return p
	}
	var segs []string
	for _, s := range strings.Split(rest, `\`) {
		switch s {
		case "", ".":
		case "..":
			if len(segs) > 0 {
				segs = segs[:len(segs)-1]
			}
		default:
			segs = append(segs, s)
		}
	}
	clean := vol + `\` + strings.Join(segs, `\`)
	if len(segs) == 0 && unc {
		clean = vol + `\`
	}
	if len(clean) < longPathMin {
		return clean
	}
	if unc {
		return `\\?\UNC\` + clean[2:]
	}
	return `\\?\` + clean
}

// flushFile is FlushFile, a variable so that the tests can replace it.
var flushFile = FlushFile

// FlushLogged flushes the file as FlushFile does and, if that still fails, logs it (on the default logger, which the
// server sets to its own) and goes on. It is only for the flush that follows a rename done with MOVEFILE_WRITE_THROUGH:
// a flush that fails then (a scanner holding the file) must not turn a completed rename into an error, and never lead a
// caller to delete a file that is in place. A step that is not written through (a link) must use FlushFile and fail.
func FlushLogged(path string) {
	if err := flushFile(path); err != nil {
		slog.Warn("could not flush a file after a write-through rename put it in place", "file", path, "err", err)
	}
}

// ReadFile is os.ReadFile, tried again for at most 155 ms while Windows answers that another process is using the file, which
// happens when Git or a rename replaces it at that moment. It does not judge what it read: a file being replaced can also be
// missing or empty for an instant, on every system.
func ReadFile(path string) ([]byte, error) {
	var b []byte
	err := retryShared(func() (err error) {
		b, err = os.ReadFile(path)
		return err
	}, time.Sleep)
	return b, err
}

// retryShared runs op and runs it again while it fails with a sharing or lock violation. For a flush, its retries are a budget
// of their own, after the rename's: a rename and its flush can together take about twice the 155 ms of maxRetries.
func retryShared(op func() error, sleep func(time.Duration)) error {
	delay := 5 * time.Millisecond
	for i := 0; ; i++ {
		err := op()
		if err == nil {
			return nil
		}
		var en syscall.Errno
		if i == maxRetries || !errors.As(err, &en) || (en != errorSharingViolation && en != errorLockViolation) {
			return err
		}
		sleep(delay)
		delay *= 2
	}
}

// retrier moves a file and tries again, for a short time, over the failures that pass. The seams are what the tests use.
type retrier struct {
	move  func(from, to string) error
	stat  func(string) (fs.FileInfo, error)
	sleep func(time.Duration)
}

// maxRetries and the doubling delay from 5 ms add up to 155 ms at most. Callers rename while they hold a writer lock (the audit
// log, the account store), so a long wait here would stall every other writer.
const maxRetries = 5

func (r retrier) rename(from, to string) error {
	delay := 5 * time.Millisecond
	for i := 0; ; i++ {
		err := r.move(from, to)
		if err == nil {
			return nil
		}
		if i == maxRetries || !r.transient(err, from, to) {
			return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
		}
		r.sleep(delay)
		delay *= 2
	}
}

// transient says whether another try can help. A sharing or lock violation is another handle on the target, which passes.
// "Access denied" is also what a handle held without delete sharing gives, or a target that is pending deletion, or a
// fresh temporary file that a virus scanner has open; it is retried when
//   - the target is a regular file that is not read-only (a read-only one is a refusal that will not pass), or
//   - the target is not there, or cannot be looked at, and the source is a regular file.
//
// A directory, or anything else, is a real refusal.
func (r retrier) transient(err error, from, to string) bool {
	var en syscall.Errno
	if !errors.As(err, &en) {
		return false
	}
	switch en {
	case errorSharingViolation, errorLockViolation:
		return true
	case errorAccessDenied:
		if st, serr := r.stat(to); serr == nil {
			return st.Mode().IsRegular() && st.Mode().Perm()&0o200 != 0
		}
		st, serr := r.stat(from)
		return serr == nil && st.Mode().IsRegular()
	}
	return false
}
