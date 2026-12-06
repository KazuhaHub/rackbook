//go:build windows

package fsutil

// SyncDir does nothing on Windows. A directory cannot be opened and fsynced there (the call fails with "Access is
// denied"), and there is no other call that flushes one. What is done instead: callers fsync the file's contents, and a
// rename goes through Rename, which uses MoveFileEx with MOVEFILE_WRITE_THROUGH so that it is on disk when it returns. A
// file that is created in place and not renamed (a new audit month file) has its directory entry written by NTFS's journal,
// which is flushed lazily, so a power cut very soon after can lose it even though its contents were fsynced.
func SyncDir(dir string) error { return nil }
