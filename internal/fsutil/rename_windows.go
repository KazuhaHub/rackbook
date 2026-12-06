//go:build windows

package fsutil

import (
	"errors"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// Rename on Windows is MoveFileEx with MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH: it replaces an existing file and
// does not return until the move is on disk. os.Rename does not write through, and NTFS flushes its journal lazily, so
// without the flag a power cut shortly after a rename could undo it. This, with the fsync of the file's contents before it,
// is what stands in for the directory fsync that Windows does not offer (see SyncDir).
//
// A rename fails with a sharing or lock violation while another process or handle (a virus scanner, a concurrent reader)
// has the target open without delete sharing, and for the same reason sometimes with "access denied". It is retried for
// at most about 150 ms in all: callers such as the audit log rename while they hold their writer lock, so a long wait here
// would stall every other writer. "Access denied" on a read-only target or a directory is a real refusal and is not retried.
const (
	errorAccessDenied     syscall.Errno = 5
	errorSharingViolation syscall.Errno = 32
	errorLockViolation    syscall.Errno = 33
)

const moveFlags = windows.MOVEFILE_REPLACE_EXISTING | windows.MOVEFILE_WRITE_THROUGH

func transient(err error, target string) bool {
	var en syscall.Errno
	if !errors.As(err, &en) {
		return false
	}
	switch en {
	case errorSharingViolation, errorLockViolation:
		return true
	case errorAccessDenied:
		st, serr := os.Stat(target)
		return serr == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o200 != 0
	}
	return false
}

func rename(oldpath, newpath string) error {
	from, err := windows.UTF16PtrFromString(oldpath)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	to, err := windows.UTF16PtrFromString(newpath)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	delay := 5 * time.Millisecond
	for i := 0; ; i++ {
		err = windows.MoveFileEx(from, to, moveFlags)
		if err == nil {
			return nil
		}
		if i == 5 || !transient(err, newpath) {
			return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
		}
		time.Sleep(delay)
		delay *= 2
	}
}
