//go:build !windows

package fsutil

import "os"

// SyncDir flushes a directory, so that a rename or a new file in it survives a power cut.
func SyncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// FlushFile has nothing to do beyond the fsync of the file's contents and SyncDir on these systems. See the Windows
// version, where it stands in for the directory fsync.
func FlushFile(path string) error { return nil }
