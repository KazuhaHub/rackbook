package ansiblerepo

import (
	"fmt"
	"path"
	"strings"
)

// varsFile is something Ansible loads as host or group variables from host_vars/
// or group_vars/. Unchecked says Rackbook cannot read it as a plain file: a symlink
// or other special entry, or a subdirectory below the host's or group's directory
// (Ansible loads those too).
type varsFile struct {
	Path      string
	Unchecked bool
}

func skippedVarsName(n string) bool { return strings.HasPrefix(n, ".") || strings.HasSuffix(n, "~") }

// varsFilesIn lists what Ansible would load directly from dir (host_vars or
// group_vars): the files whose names ansibleVarsFileName accepts, and any entry
// named in known (a host or group may have a name that looks like it has an
// extension, such as web.example.com); a directory is searched one level down
// with the rules of _get_dir_vars_files. Ansible also loads deeper levels; a
// subdirectory is reported as Unchecked instead. A tree that cannot list
// everything is read through List only.
func varsFilesIn(t Tree, dir string, known map[string]bool) []varsFile {
	loaded := func(n string) bool { return known[n] || ansibleVarsFileName(n) }
	ls, ok := t.(treeLister)
	var ents []treeEntry
	if ok {
		ents, ok = ls.Entries(dir)
	}
	if !ok {
		var out []varsFile
		for _, n := range t.List(dir) {
			if loaded(n) {
				out = append(out, varsFile{Path: dir + "/" + n})
			}
		}
		return out
	}
	var out []varsFile
	for _, e := range ents {
		if skippedVarsName(e.Name) || !loaded(e.Name) {
			continue
		}
		p := dir + "/" + e.Name
		switch e.Kind {
		case entryFile:
			out = append(out, varsFile{Path: p})
		case entryOther:
			out = append(out, varsFile{Path: p, Unchecked: true})
		case entryDir:
			sub, ok := ls.Entries(p)
			if !ok {
				out = append(out, varsFile{Path: p, Unchecked: true})
				continue
			}
			for _, se := range sub {
				if skippedVarsName(se.Name) {
					continue
				}
				switch {
				case se.Kind == entryDir && oddEntry(se.Name, entryDir):
					out = append(out, varsFile{Path: p + "/" + se.Name, Unchecked: true})
				case se.Kind == entryFile && ansibleVarsFileName(se.Name):
					out = append(out, varsFile{Path: p + "/" + se.Name})
				case se.Kind == entryOther && ansibleVarsFileName(se.Name):
					out = append(out, varsFile{Path: p + "/" + se.Name, Unchecked: true})
				}
			}
		}
	}
	return out
}

// hostVarsForms lists the paths Ansible would look at for a host's variables
// that exist, of any kind: host_vars/<host> (a file or a directory) and the
// same with .yml, .yaml and .json.
func hostVarsForms(t Tree, host string) []string {
	var out []string
	for _, ext := range []string{"", ".yml", ".yaml", ".json"} {
		p := hostVarsDir + "/" + host + ext
		if hostVarsKind(t, p) != entryNone {
			out = append(out, p)
		}
	}
	return out
}

func hostVarsKind(t Tree, p string) entryKind {
	if pr, ok := t.(treeProber); ok {
		return pr.Kind(p)
	}
	if _, ok := t.Read(p); ok {
		return entryFile
	}
	return entryNone
}

// hostVarsEditProblem says why the editors cannot safely edit a host's
// variables, or "" when they can: the host has no variables yet (the editor
// creates host_vars/<host>.yml) or has exactly one regular .yml or .yaml file
// that can be read. Any other form would make a write shadow, or be shadowed by,
// what Ansible also loads.
func hostVarsEditProblem(t Tree, host string) string {
	forms := hostVarsForms(t, host)
	if len(forms) == 0 {
		return ""
	}
	if len(forms) > 1 {
		return fmt.Sprintf("%s has its variables in more than one place (%s); Ansible loads them all, so they are not edited here", host, strings.Join(forms, ", "))
	}
	p := forms[0]
	switch ext := path.Ext(p); {
	case hostVarsKind(t, p) == entryDir:
		return fmt.Sprintf("%s is a directory of variables files; it is not edited here", p)
	case ext != ".yml" && ext != ".yaml" || path.Base(p) != host+ext:
		return fmt.Sprintf("%s is not a .yml or .yaml file; it is not edited here", p)
	case hostVarsKind(t, p) != entryFile:
		return fmt.Sprintf("%s is not a regular file; it is not edited here", p)
	}
	if _, ok := t.Read(p); !ok {
		return fmt.Sprintf("%s cannot be read here (it is over 1 MiB); it is not edited here", p)
	}
	return ""
}
