//go:build linux

package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/kazuhahub/rackbook/modsettings"
)

// collect reads the files on the allow list and writes files.json into dir,
// owned by the directory's owner, mode 0600.
func collect(cfg *Config, dir string) error {
	if dir == "" {
		return errors.New("RUNTIME_DIRECTORY is not set (systemd sets it with RuntimeDirectory=)")
	}
	var paths []string
	for _, p := range cfg.Files.Allow {
		m, err := filepath.Glob(p)
		if err != nil {
			return fmt.Errorf("pattern %q: %w", p, err)
		}
		paths = append(paths, m...)
	}
	slices.Sort(paths)
	paths = slices.Compact(paths)
	out := collected{Collected: time.Now().UTC(), Files: []collectedFile{}}
	if len(paths) > maxFiles {
		paths, out.Truncated = paths[:maxFiles], true
	}
	total := 0
	for _, p := range paths {
		f := collectedFile{Path: p}
		if data, code := readAllowed(p); code != "" {
			f.Error = code
		} else {
			f.Certs, f.Error = certificatesIn(data)
			f.limit(&total)
		}
		out.Files = append(out.Files, f)
	}
	b, err := json.Marshal(out)
	if err != nil {
		return err
	}
	return writeForOwner(dir, collectedName, b)
}

// readAllowed reads a regular file of at most maxFileSize. No part of the path
// may be a symlink: whoever may create one must not point the root step at
// another file.
func readAllowed(path string) (data []byte, code string) {
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC | unix.O_NOCTTY,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	switch {
	case errors.Is(err, unix.ENOENT):
		return nil, modsettings.ErrFileMissing
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENXIO):
		return nil, modsettings.ErrNotRegular
	case err != nil:
		return nil, modsettings.ErrOther
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, modsettings.ErrOther
	}
	if !st.Mode().IsRegular() {
		return nil, modsettings.ErrNotRegular
	}
	data, err = io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return nil, modsettings.ErrOther
	}
	if len(data) > maxFileSize {
		return nil, modsettings.ErrTooLarge
	}
	return data, ""
}

// writeForOwner replaces name in dir with data. The directory belongs to the
// unprivileged user and the writer is root: no symlink is followed, the file is
// created under a new name (O_EXCL), given to the directory's owner and renamed
// into place.
func writeForOwner(dir, name string, data []byte) error {
	fd, err := unix.Openat2(unix.AT_FDCWD, dir, &unix.OpenHow{Flags: unix.O_DIRECTORY | unix.O_RDONLY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return fmt.Errorf("open %s: %w", dir, err)
	}
	d := os.NewFile(uintptr(fd), dir)
	defer d.Close()
	st, err := d.Stat()
	if err != nil {
		return err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot read the owner of the directory")
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := "." + name + ".tmp-" + hex.EncodeToString(rnd[:])
	ffd, err := unix.Openat(int(d.Fd()), tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", tmp, err)
	}
	f := os.NewFile(uintptr(ffd), tmp)
	done := false
	defer func() {
		f.Close()
		if !done {
			_ = unix.Unlinkat(int(d.Fd()), tmp, 0)
		}
	}()
	if err := f.Chown(int(owner.Uid), int(owner.Gid)); err != nil {
		return fmt.Errorf("chown %s: %w", name, err)
	}
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := unix.Renameat(int(d.Fd()), tmp, int(d.Fd()), name); err != nil {
		return fmt.Errorf("rename to %s: %w", name, err)
	}
	done = true
	return nil
}
