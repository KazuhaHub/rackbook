package gitstore

// The write side of a Mirror: what the infra editors need to commit to the
// followed branch of the clone. Every command still goes through the guarded
// runner (safegit.go): the only push is the fast-forward push of HEAD to the
// branch, and nothing here rewrites history.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// CanWrite reports whether the mirror has a write credential.
func (m *Mirror) CanWrite() bool { return m.WriteAuth != nil && !m.Scoped }

func (m *Mirror) writeRepo() *Repo {
	return &Repo{Dir: m.Dir, Runner: m.Runner, IgnoreUserConfig: true, Auth: m.WriteAuth}
}

// FetchForWrite fetches origin with the write credential.
func (m *Mirror) FetchForWrite(ctx context.Context) error {
	if m.Scoped {
		return ErrScoped
	}
	if !m.CanWrite() {
		return errors.New("the repository has no write credential")
	}
	if _, err := m.check(ctx); err != nil {
		return err
	}
	_, err := m.writeRepo().run(ctx, m.env(), "", "fetch", "--quiet", "origin")
	return err
}

var hexRevRe = regexp.MustCompile(`^[0-9a-f]{7,64}$`)

// ValidRev reports whether s is a commit hash (7 to 64 hex digits).
func ValidRev(s string) bool { return hexRevRe.MatchString(s) }

func validRevOrHead(rev string) error {
	if rev != "HEAD" && !ValidRev(rev) {
		return fmt.Errorf("unusable revision %q", rev)
	}
	return nil
}

// BlobID is the object ID of the file at path in rev ("" when the file does not exist there).
func (m *Mirror) BlobID(ctx context.Context, rev, path string) (string, error) {
	if err := safeRelWith(path, readRelRe); err != nil {
		return "", err
	}
	if err := validRevOrHead(rev); err != nil {
		return "", err
	}
	spec := rev + ":" + path
	if m.Scoped {
		spec = rev + ":./" + path // relative to the directory, not to the root of the clone
	}
	out, err := m.repo().git(ctx, "rev-parse", "--verify", "--quiet", spec)
	if err != nil {
		var ge *GitError
		if errors.As(err, &ge) && ge.ExitCode() == 1 {
			return "", nil
		}
		return "", err
	}
	return out, nil
}

// TreeID is the object ID of the directory the mirror follows as it is in rev
// (HEAD or a commit hash): the whole tree of a clone of its own, the directory's
// subtree of a scoped one. It is "" when rev is no commit of the clone (an
// unknown or ambiguous hash). Two commits with the same ID have the same files
// in that directory, whatever else they changed.
func (m *Mirror) TreeID(ctx context.Context, rev string) (string, error) {
	if err := validRevOrHead(rev); err != nil {
		return "", err
	}
	spec := rev + "^{tree}"
	if m.Scoped {
		spec = rev + ":./"
	}
	out, err := m.repo().git(ctx, "rev-parse", "--verify", "--quiet", spec)
	if err != nil {
		var ge *GitError
		if errors.As(err, &ge) && ge.ExitCode() == 1 {
			return "", nil
		}
		return "", err
	}
	return out, nil
}

// TrackedTreeID is TreeID of the remote-tracking branch (origin/<Branch>), the
// tip the clone follows. It is "" when the clone has no such ref (nothing
// fetched yet), and then the caller uses HEAD.
func (m *Mirror) TrackedTreeID(ctx context.Context) (string, error) {
	if err := validBranch(m.Branch); err != nil {
		return "", err
	}
	spec := "refs/remotes/origin/" + m.Branch + "^{tree}"
	if m.Scoped {
		spec = "refs/remotes/origin/" + m.Branch + ":./"
	}
	out, err := m.repo().git(ctx, "rev-parse", "--verify", "--quiet", spec)
	if err != nil {
		var ge *GitError
		if errors.As(err, &ge) && ge.ExitCode() == 1 {
			return "", nil
		}
		return "", err
	}
	return out, nil
}

// ShowFile is the content of the file at path in rev (nil, nil when it does not exist there).
func (m *Mirror) ShowFile(ctx context.Context, rev, path string) ([]byte, error) {
	id, err := m.BlobID(ctx, rev, path)
	if err != nil || id == "" {
		return nil, err
	}
	out, err := m.repo().runRaw(ctx, nil, "", "cat-file", "blob", id)
	if err != nil {
		return nil, err
	}
	return []byte(out), nil
}

// DirEntry is one entry of a directory in a commit: its name and its Git mode
// (100644 or 100755 a file, 040000 a directory, 120000 a symlink, 160000 a submodule).
type DirEntry struct{ Name, Mode string }

// ListDir lists what is directly inside dir in rev, a full commit hash (empty
// when dir is not there). A dir that is there but is not a directory (a symlink
// or a submodule) is an error, not an empty listing.
func (m *Mirror) ListDir(ctx context.Context, rev, dir string) ([]DirEntry, error) {
	if err := safeRelWith(dir, readRelRe); err != nil {
		return nil, err
	}
	if !fullRevRe.MatchString(rev) {
		return nil, fmt.Errorf("unusable revision %q (a full commit hash is needed)", rev)
	}
	// "dir" names the entry itself, "dir/" what is inside it
	out, err := m.repo().runRaw(ctx, nil, "", "ls-tree", "-z", rev, "--", dir, dir+"/")
	if err != nil {
		return nil, err
	}
	var ents []DirEntry
	for _, rec := range strings.Split(out, "\x00") {
		meta, name, ok := strings.Cut(rec, "\t")
		if !ok {
			continue
		}
		mode, _, _ := strings.Cut(meta, " ")
		if name == dir {
			if mode != "040000" {
				return nil, fmt.Errorf("%s is not a directory in %s", dir, rev)
			}
			continue
		}
		ents = append(ents, DirEntry{Name: path.Base(name), Mode: mode})
	}
	return ents, nil
}

// FileChange is one file a commit touched.
type FileChange struct {
	Status string `json:"status"` // A, M or D
	Path   string `json:"path"`
}

// Parents lists the parents of a commit.
func (m *Mirror) Parents(ctx context.Context, commit string) ([]string, error) {
	if !ValidRev(commit) {
		return nil, fmt.Errorf("unusable commit %q", commit)
	}
	out, err := m.repo().git(ctx, "log", "-n", "1", "--format=%P", commit)
	if err != nil {
		return nil, err
	}
	return strings.Fields(out), nil
}

// Subject is the first line of a commit message.
func (m *Mirror) Subject(ctx context.Context, commit string) (string, error) {
	if !ValidRev(commit) {
		return "", fmt.Errorf("unusable commit %q", commit)
	}
	return m.repo().git(ctx, "log", "-n", "1", "--format=%s", commit)
}

// OnBranch reports whether commit is reachable from HEAD.
func (m *Mirror) OnBranch(ctx context.Context, commit string) (bool, error) {
	if !ValidRev(commit) {
		return false, fmt.Errorf("unusable commit %q", commit)
	}
	_, err := m.repo().git(ctx, "merge-base", "--is-ancestor", commit, "HEAD")
	if err == nil {
		return true, nil
	}
	var ge *GitError
	if errors.As(err, &ge) && ge.ExitCode() == 1 {
		return false, nil
	}
	return false, err
}

// Touched lists the files a (non-merge) commit changed against its parent.
func (m *Mirror) Touched(ctx context.Context, commit string) ([]FileChange, error) {
	if !ValidRev(commit) {
		return nil, fmt.Errorf("unusable commit %q", commit)
	}
	args := []string{"diff-tree", "--no-commit-id", "--name-status", "-r", "-z", "--root", "--no-renames", commit}
	prefix := ""
	if m.Scoped {
		var err error
		if prefix, err = m.repo().git(ctx, "rev-parse", "--show-prefix"); err != nil {
			return nil, err
		}
		args = append(args, "--", ".")
	}
	out, err := m.repo().runRaw(ctx, nil, "", args...)
	if err != nil {
		return nil, err
	}
	f := strings.Split(strings.TrimRight(out, "\x00"), "\x00")
	var res []FileChange
	for i := 0; i+1 < len(f); i += 2 {
		res = append(res, FileChange{Status: f[i], Path: strings.TrimPrefix(f[i+1], prefix)})
	}
	return res, nil
}

// ChangedSince lists the commits after `commit` (up to HEAD) that touched any of paths, newest first.
func (m *Mirror) ChangedSince(ctx context.Context, commit string, paths []string) ([]string, error) {
	if !ValidRev(commit) || len(paths) == 0 {
		return nil, fmt.Errorf("unusable commit %q", commit)
	}
	args := []string{"log", "--format=%H", commit + "..HEAD", "--"}
	for _, p := range paths {
		if err := safeRel(p); err != nil {
			return nil, err
		}
		args = append(args, p)
	}
	out, err := m.repo().git(ctx, args...)
	if err != nil {
		return nil, err
	}
	return strings.Fields(out), nil
}

var relRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@+/-]*$`)

// safeRel accepts only a plain relative path inside the clone.
func safeRel(p string) error { return safeRelWith(p, relRe) }

// readRelRe is relRe for reading: a segment may also start with a dot (.sops.yaml), as the checks below still refuse ".", ".."
// and anything starting with ".git".
var readRelRe = regexp.MustCompile(`^[A-Za-z0-9.][A-Za-z0-9._@+/-]*$`)

func safeRelWith(p string, re *regexp.Regexp) error {
	if !re.MatchString(p) || len(p) > 300 {
		return fmt.Errorf("unusable path %q", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, ".git") {
			return fmt.Errorf("unusable path %q", p)
		}
	}
	return nil
}

// CommitChanges writes the files (a nil value removes the file), commits exactly
// those paths and returns the new commit. It does not push. The clone must be at
// the branch tip with a clean work tree.
func (m *Mirror) CommitChanges(ctx context.Context, files map[string][]byte, message string, author, committer Identity) (string, error) {
	if m.Scoped {
		return "", ErrScoped
	}
	if !m.CanWrite() {
		return "", errors.New("the repository has no write credential")
	}
	r, err := m.check(ctx)
	if err != nil {
		return "", err
	}
	paths, err := WriteFiles(m.Dir, files)
	if err != nil {
		return "", err
	}
	if _, err := r.commit(ctx, paths, message, author, committer); err != nil {
		return "", err
	}
	return r.Head(ctx)
}

// WriteFiles writes the files (paths relative to dir, a nil value removes the
// file) and returns their paths. A path must be a plain relative one, and none
// of its existing parts may be a symbolic link.
func WriteFiles(dir string, files map[string][]byte) ([]string, error) {
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	var paths []string
	for rel, content := range files {
		if err := safeRel(rel); err != nil {
			return nil, err
		}
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := noSymlinkOnTheWay(root, p); err != nil {
			return nil, err
		}
		if content == nil {
			if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
				return nil, err
			}
		} else {
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				return nil, err
			}
			if err := os.WriteFile(p, content, 0o644); err != nil {
				return nil, err
			}
		}
		paths = append(paths, rel)
	}
	sort.Strings(paths)
	return paths, nil
}

// noSymlinkOnTheWay refuses a path whose existing parts are symlinks.
func noSymlinkOnTheWay(root, p string) error {
	rel, err := filepath.Rel(root, p)
	if err != nil || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("%s leaves the repository", p)
	}
	cur := root
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, seg)
		st, err := os.Lstat(cur)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symbolic link", rel)
		}
	}
	return nil
}

// PushCommits pushes HEAD to the branch (a fast-forward; the remote refuses it
// when the branch moved).
func (m *Mirror) PushCommits(ctx context.Context) error {
	if m.Scoped {
		return ErrScoped
	}
	if !m.CanWrite() {
		return errors.New("the repository has no write credential")
	}
	if _, err := m.check(ctx); err != nil {
		return err
	}
	args, err := pushArgs(m.Branch)
	if err != nil {
		return err
	}
	_, err = m.writeRepo().run(ctx, m.env(), "", args...)
	return err
}

// IsPushRejected reports whether err is a push the remote refused because the branch moved.
func IsPushRejected(err error) bool {
	var ge *GitError
	if !errors.As(err, &ge) {
		return false
	}
	s := ge.Stderr
	// "[rejected]" is the remote refusing a non-fast-forward; "[remote rejected]" (a protected branch, a hook) is a refusal retrying cannot fix.
	return strings.Contains(s, "[rejected]") || strings.Contains(s, "non-fast-forward") || strings.Contains(s, "fetch first")
}
