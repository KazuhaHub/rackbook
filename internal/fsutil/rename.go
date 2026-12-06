// Package fsutil holds the few filesystem helpers that behave differently on
// Windows.
package fsutil

// Rename moves oldpath over newpath. On POSIX systems this is os.Rename, which replaces an existing file atomically
// (SyncDir then makes it durable). On Windows it is MoveFileEx with write-through, retried briefly while another handle
// holds the target; see rename_windows.go.
func Rename(oldpath, newpath string) error { return rename(oldpath, newpath) }
