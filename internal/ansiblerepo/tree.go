package ansiblerepo

import (
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Tree is a read-only view of the repository's files, as they are now or as
// they would be after an edit. Paths are slash-separated and relative to the
// repository root.
type Tree interface {
	// Read returns a file's content; ok is false when it does not exist.
	Read(rel string) (b []byte, ok bool)
	// List returns the names of the regular files directly inside dir.
	List(dir string) []string
}

// dirTree is the work tree of the clone.
type dirTree struct{ r *Repo }

func (t dirTree) Read(rel string) ([]byte, bool) {
	b, err := t.r.readFile(rel)
	return b, err == nil
}

func (t dirTree) List(dir string) []string {
	ents, err := os.ReadDir(filepath.Join(t.r.o.Dir, filepath.FromSlash(dir)))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		if e.Type().IsRegular() {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

// entryKind is what a path is in the tree, symlinks not followed.
type entryKind int

const (
	entryNone  entryKind = iota
	entryFile            // a regular file
	entryDir             // a directory
	entryOther           // a symlink or anything else that is not a regular file
)

// treeProber is what a Tree can say beyond Read and List, for the group_vars
// checks: what a path is (Lstat style), and whether a directory holds an entry
// Ansible would load that List leaves out.
type treeProber interface {
	Kind(rel string) entryKind
	HasOddEntries(dir string) bool
}

// treeLister is a Tree that can list everything directly inside a directory,
// whatever it is, for the host_vars and group_vars file checks; ok is false when
// it cannot say. A Tree without it is checked through List only.
type treeLister interface {
	Entries(dir string) (ents []treeEntry, ok bool)
}

// treeEntry is one name inside a directory and what it is (symlinks not followed).
type treeEntry struct {
	Name string
	Kind entryKind
}

var (
	_ treeProber = dirTree{}
	_ treeProber = overlay{}
	_ treeLister = dirTree{}
	_ treeLister = overlay{}
)

// oddEntry applies the rules of Ansible's _get_dir_vars_files to an entry List does
// not return: hidden names and names ending in "~" are skipped; a directory is
// searched only when its name has no extension; a symlink (or other entry) is
// loaded when its name has no extension or .yml, .yaml or .json.
func oddEntry(name string, k entryKind) bool {
	switch k {
	case entryDir:
		return !strings.HasPrefix(name, ".") && !strings.HasSuffix(name, "~") && path.Ext(name) == ""
	case entryOther:
		return ansibleVarsFileName(name)
	}
	return false
}

func (t dirTree) Kind(rel string) entryKind {
	st, err := os.Lstat(filepath.Join(t.r.o.Dir, filepath.FromSlash(rel)))
	switch {
	case err != nil:
		return entryNone
	case st.Mode().IsRegular():
		return entryFile
	case st.IsDir():
		return entryDir
	}
	return entryOther
}

func (t dirTree) HasOddEntries(dir string) bool {
	ents, err := os.ReadDir(filepath.Join(t.r.o.Dir, filepath.FromSlash(dir)))
	if err != nil {
		return false
	}
	for _, e := range ents {
		k := entryOther
		if e.IsDir() {
			k = entryDir
		} else if e.Type().IsRegular() {
			continue
		}
		if oddEntry(e.Name(), k) {
			return true
		}
	}
	return false
}

func (t dirTree) Entries(dir string) ([]treeEntry, bool) {
	ents, err := os.ReadDir(filepath.Join(t.r.o.Dir, filepath.FromSlash(dir)))
	if err != nil {
		return nil, true // a directory that is not there has no entries
	}
	out := make([]treeEntry, 0, len(ents))
	for _, e := range ents {
		k := entryOther
		switch {
		case e.IsDir():
			k = entryDir
		case e.Type().IsRegular():
			k = entryFile
		}
		out = append(out, treeEntry{e.Name(), k})
	}
	return out, true
}

func (o overlay) Entries(dir string) ([]treeEntry, bool) {
	b, ok := o.base.(treeLister)
	if !ok {
		return nil, false
	}
	base, ok := b.Entries(dir)
	if !ok {
		return nil, false
	}
	set := map[string]entryKind{}
	for _, e := range base {
		set[e.Name] = e.Kind
	}
	prefix := dir + "/"
	if dir == "" {
		prefix = ""
	}
	for p, c := range o.over {
		rest, found := strings.CutPrefix(p, prefix)
		if !found {
			continue
		}
		if i := strings.Index(rest, "/"); i >= 0 {
			if c != nil {
				set[rest[:i]] = entryDir
			}
			continue
		}
		if c == nil {
			delete(set, rest)
		} else {
			set[rest] = entryFile
		}
	}
	out := make([]treeEntry, 0, len(set))
	for n, k := range set {
		out = append(out, treeEntry{n, k})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, true
}

func (o overlay) Kind(rel string) entryKind {
	if b, ok := o.over[rel]; ok {
		if b == nil {
			return entryNone
		}
		return entryFile
	}
	for p, b := range o.over {
		if b != nil && strings.HasPrefix(p, rel+"/") {
			return entryDir
		}
	}
	if b, ok := o.base.(treeProber); ok {
		return b.Kind(rel)
	}
	return entryOther // a base that cannot say: not trusted
}

func (o overlay) HasOddEntries(dir string) bool {
	if b, ok := o.base.(treeProber); !ok || b.HasOddEntries(dir) {
		return true
	}
	for p, b := range o.over {
		if rest, found := strings.CutPrefix(p, dir+"/"); found && b != nil && strings.Contains(rest, "/") {
			if oddEntry(rest[:strings.Index(rest, "/")], entryDir) {
				return true
			}
		}
	}
	return false
}

// overlay is a Tree with some files replaced (a nil value = removed).
type overlay struct {
	base Tree
	over map[string][]byte
}

func (o overlay) Read(rel string) ([]byte, bool) {
	if b, ok := o.over[rel]; ok {
		return b, b != nil
	}
	return o.base.Read(rel)
}

func (o overlay) List(dir string) []string {
	set := map[string]bool{}
	for _, n := range o.base.List(dir) {
		set[n] = true
	}
	for p, b := range o.over {
		if path.Dir(p) != dir {
			continue
		}
		if b == nil {
			delete(set, path.Base(p))
		} else {
			set[path.Base(p)] = true
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func isYAMLName(n string) bool { return strings.HasSuffix(n, ".yml") || strings.HasSuffix(n, ".yaml") }
