//go:build windows

package fsutil

import (
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
)

// Rename on Windows is MoveFileEx with MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH, and then a flush of the renamed
// file. os.Rename does not write through, and NTFS flushes its journal lazily, so without this a power cut shortly after a
// rename could undo it.
//
// What is and is not promised. Microsoft documents MOVEFILE_WRITE_THROUGH for a move that is done as a copy and a delete
// (across volumes); for a rename on the same volume, which is what this is, that it reaches the disk is how NTFS behaves, not a
// documented guarantee. So the file is also opened and flushed with FlushFileBuffers after the move: that makes the data
// and, on NTFS, the metadata of that file durable. It is the nearest thing to the directory fsync that Windows does not offer
// (see SyncDir), and it is not a proof that the directory entry is on disk.
//
// os.Rename's long-path handling is rebuilt in winLongPath. Failures that can pass are retried by retrier, for at most about
// 150 ms in all.
func rename(oldpath, newpath string) error {
	from, err := winPath(oldpath)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	to, err := winPath(newpath)
	if err != nil {
		return &os.LinkError{Op: "rename", Old: oldpath, New: newpath, Err: err}
	}
	src, serr := os.Stat(oldpath)
	r := retrier{
		move: func(string, string) error {
			f, e := windows.UTF16PtrFromString(from)
			if e != nil {
				return e
			}
			t, e := windows.UTF16PtrFromString(to)
			if e != nil {
				return e
			}
			return windows.MoveFileEx(f, t, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
		},
		stat:  os.Stat,
		sleep: time.Sleep,
	}
	if err := r.rename(oldpath, newpath); err != nil {
		return err
	}
	if serr == nil && src.Mode().IsRegular() {
		// the move is done and was written through: a flush that fails now is logged, not returned
		FlushLogged(newpath)
	}
	return nil
}

func winPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return winLongPath(abs), nil
}
