//go:build windows

package fsutil

import (
	"os"
	"time"
)

// SyncDir does nothing on Windows. A directory cannot be opened and fsynced there (the call fails with "Access is
// denied"), and there is no other call that flushes one. What is done instead: callers fsync the file's contents, and a
// rename goes through Rename, which uses MoveFileEx with MOVEFILE_WRITE_THROUGH and then flushes the renamed file (how far
// that goes on the same volume is described there; it is not a documented guarantee for the directory entry). A
// file that is created in place and not renamed (a new audit month file) has its directory entry written by NTFS's journal,
// which is flushed lazily, so a power cut very soon after can lose it even though its contents were fsynced.
func SyncDir(dir string) error { return nil }

// FlushFile opens the file and flushes it (FlushFileBuffers), trying again for a short time over a sharing or lock violation. Rename does it for the file it moved, and the key file of
// "rekey --generate", which is hard-linked into place and not renamed, is flushed with it after the link.
func FlushFile(path string) error {
	return retryShared(func() error {
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		serr := f.Sync()
		if cerr := f.Close(); serr == nil {
			serr = cerr
		}
		return serr
	}, time.Sleep)
}
