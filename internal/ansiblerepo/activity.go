package ansiblerepo

import (
	"context"
	"path"
	"strings"

	"github.com/kazuhahub/rackbook/internal/gitstore"
)

// Activity lists the newest commits of the branch for the activity view.
func (r *Repo) Activity(ctx context.Context, q gitstore.ActivityQuery) (gitstore.ActivityPage, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.mirror.Activity(ctx, q)
}

// ActivityWalk streams the commits of the branch to each (see gitstore.Mirror.ActivityWalk).
func (r *Repo) ActivityWalk(ctx context.Context, q gitstore.ActivityQuery, onStart func(tip string), each func(gitstore.ActivityCommit) bool) error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.mirror.ActivityWalk(ctx, q, onStart, each)
}

// CommitDiff shows what a commit of the branch changed, for the activity view.
// A file the repository treats as secret (SOPS files, vault files, anything
// under secrets/) is listed as changed without its patch, and what looks like
// a secret in the other files is hidden the way the edit previews hide it: the
// patch of a YAML or JSON file with something to hide is built from the file
// before and after the commit (a value can span lines, which the lines of a
// patch alone do not tell), and left out when the file cannot be masked. Git's
// patch of any other file is searched line by line.
func (r *Repo) CommitDiff(ctx context.Context, hash string) (*gitstore.CommitDiff, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.mirror.CommitDiff(ctx, hash, gitstore.DiffOptions{HidePatch: IsSecretFile, Redact: redactPatch, Built: isDataFile, Build: maskedPatch})
}

// isDataFile reports whether p may be a YAML or JSON file: by its extension, or
// as a host or group variables file, which needs none.
func isDataFile(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".yml", ".yaml", ".json":
		return true
	}
	return strings.HasPrefix(p, hostVarsDir+"/") || strings.HasPrefix(p, groupVarsDir+"/")
}

// maskedPatch is the patch of a file with something to hide; hidden when its
// content must not be shown. ok is false when neither side has any.
func maskedPatch(p string, before, after []byte) (patch string, hidden, ok bool) {
	va, vb := viewFile(before, true), viewFile(after, true)
	if va.hidden == 0 && vb.hidden == 0 {
		return "", false, false
	}
	d, shown := compareViews(p, before, after, va, vb, true)
	return d.Diff, !shown, true
}

// IsSecretFile reports whether the file at p (relative to the repository) holds
// secrets that must not be shown even where they are encrypted: SOPS files,
// vault files and anything under a secrets/ directory. .sops.yaml itself (the
// public recipients) is not one.
func IsSecretFile(p string) bool {
	p = strings.ToLower(p)
	base := path.Base(p)
	if base == ".sops.yaml" || base == ".sops.yml" {
		return false
	}
	if strings.Contains(base, ".sops.") || strings.HasSuffix(base, ".sops") || strings.Contains(base, "vault") {
		return true
	}
	for _, seg := range strings.Split(path.Dir(p), "/") {
		if seg == "secrets" || seg == "vault" {
			return true
		}
	}
	return false
}

// redactPatch hides what looks like a secret in the changed and context lines
// of a unified diff; the file headers and hunk headers stay.
func redactPatch(patch string) string {
	patch = gitstore.StripHunkContext(patch)
	lines := strings.Split(patch, "\n")
	var at []int
	var body []string
	inHunk := false
	for i, l := range lines {
		switch {
		case strings.HasPrefix(l, "diff --git "):
			inHunk = false
		case strings.HasPrefix(l, "@@"):
			inHunk = true
		case inHunk && l != "" && (l[0] == ' ' || l[0] == '+' || l[0] == '-'):
			at, body = append(at, i), append(body, l[1:])
		}
	}
	red := redactLines(body, newSalt())
	for k, i := range at {
		lines[i] = lines[i][:1] + red[k]
	}
	return strings.Join(lines, "\n")
}
