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
