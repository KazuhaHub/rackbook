package gitstore

// The infra directory of the data repository. The ledger repository carries
// the hosts' Ansible tree under infra/ (docs/design-infra-roles.md), which is
// root on every host: it is classified by path, whatever the flags say.
//
//   - Reading: the ledger's activity, history, diffs and exports never list a
//     file under it. A commit that touches records and infra/ is shown with its
//     record files only (the infra part of the diff is hidden); a commit that
//     touches only infra/ is not part of the ledger's history at all. The
//     infra pages read that content themselves (ansiblerepo, with --infra-dir).
//   - Writing: nothing but the infra editors may commit a file under it.
//     Repo.Commit refuses it, which is the one place every writer of the data
//     repository passes (record edits, settings, types, state files, the
//     command line); the infra editors use WriteInfra.

import (
	"errors"
	"path"
	"path/filepath"
	"strings"

	"github.com/kazuhahub/rackbook/internal/config"
)

// ReservedDir is the infra directory that is infra even when no flag names it.
const ReservedDir = config.InfraDir

// ErrInfraPath is matched by errors.Is when a write would put a file under the
// infra directory and is not an infra edit.
var ErrInfraPath = errors.New("the infra directory is written only by the infra editors")

// cleanRel normalises a data-directory-relative path for comparison.
func cleanRel(rel string) string {
	return strings.ToLower(strings.TrimPrefix(path.Clean(filepath.ToSlash(rel)), "./"))
}

// ReservedPath reports whether rel (relative to the data directory) is the
// infra directory (ReservedDir or one of extra) or inside one. The comparison
// ignores case, so a checkout on a case-insensitive file system cannot be used
// to reach it by another spelling.
func ReservedPath(rel string, extra ...string) bool {
	p := cleanRel(rel)
	for _, d := range append([]string{ReservedDir}, extra...) {
		d = cleanRel(d)
		if d == "." || d == "" {
			continue
		}
		if p == d || strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}

// reservedDirs is ReservedDir plus the configured infra directory.
func reservedDirs(extra string) []string {
	if extra == "" || cleanRel(extra) == ReservedDir {
		return nil
	}
	return []string{extra}
}

// excludeSpecs are the git pathspecs that leave the infra directories out of a
// history walk. They are relative to the directory git runs in (the data
// directory), literal and case-insensitive like ReservedPath.
func excludeSpecs(extra []string) []string {
	out := []string{":(exclude,icase,literal)" + ReservedDir}
	for _, d := range extra {
		if d = path.Clean(filepath.ToSlash(d)); d != "." && d != "" && !strings.EqualFold(d, ReservedDir) {
			out = append(out, ":(exclude,icase,literal)"+d)
		}
	}
	return out
}

// ValidInfraDir checks a --infra-dir value: a plain relative path of one or
// more segments inside the data repository, not .git or Rackbook's own state.
func ValidInfraDir(dir string) (string, error) {
	if dir == "" {
		return "", errors.New("empty path")
	}
	if filepath.IsAbs(dir) || strings.ContainsAny(dir, "\x00\n\r\\") {
		return "", errors.New("must be a path relative to the data repository, with / between its parts")
	}
	p := path.Clean(dir)
	if p == "." || p == ".." || strings.HasPrefix(p, "../") || strings.HasPrefix(p, "/") {
		return "", errors.New("must be a directory inside the data repository")
	}
	for _, seg := range strings.Split(p, "/") {
		l := strings.ToLower(seg)
		if l == ".git" || l == ".rackbook" || strings.HasPrefix(seg, "-") || strings.HasPrefix(seg, ":") {
			return "", errors.New("must not be inside .git/ or .rackbook/ or start with \"-\" or \":\" (it is a path, not an option)")
		}
	}
	return p, nil
}
