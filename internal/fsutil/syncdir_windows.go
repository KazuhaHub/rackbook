//go:build windows

package fsutil

// SyncDir does nothing on Windows. A directory cannot be opened and fsynced there (the call fails with "Access is
// denied"), and NTFS journals its metadata, so a completed rename is durable without it. File contents are still
// fsynced by the callers.
func SyncDir(dir string) error { return nil }
