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

var varsExts = []string{"", ".yml", ".yaml", ".json"}

func skippedVarsName(n string) bool { return strings.HasPrefix(n, ".") || strings.HasSuffix(n, "~") }

// varsFilesIn lists what Ansible would load directly from dir (host_vars or
// group_vars): the files whose names ansibleVarsFileName accepts, and any entry
// named in known (a host or group may have a name that looks like it has an
// extension, such as web.example.com); a directory is searched one level down
// with the rules of _get_dir_vars_files. Ansible also loads deeper levels; a
// subdirectory is reported as Unchecked instead. A tree that cannot list
// everything is read through List only.
func varsFilesIn(t Tree, dir string, known map[string]bool) []varsFile {
	// Ansible looks up a host or group by name plus an extension, and applies no
	// hidden-name rule there; that rule is only for names found inside a directory.
	top := map[string]bool{}
	for k := range known {
		if strings.ContainsAny(k, "/\\") {
			continue
		}
		for _, ext := range varsExts {
			top[k+ext] = true
		}
	}
	loaded := func(n string) bool { return top[n] || (!skippedVarsName(n) && ansibleVarsFileName(n)) }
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
		if !loaded(e.Name) {
			continue
		}
		p := dir + "/" + e.Name
		switch e.Kind {
		case entryFile:
			out = append(out, varsFile{Path: p})
		case entryOther:
			out = append(out, varsFile{Path: p, Unchecked: true})
		case entryDir:
			out = append(out, dirVarsFiles(ls, p)...)
		}
	}
	return out
}

// dirVarsFiles lists what Ansible loads from inside the directory p (a host's or
// group's directory form), with the rules of _get_dir_vars_files. A subdirectory
// (Ansible loads deeper levels too) or a listing that cannot be had is Unchecked.
func dirVarsFiles(ls treeLister, p string) []varsFile {
	sub, ok := ls.Entries(p)
	if !ok {
		return []varsFile{{Path: p, Unchecked: true}}
	}
	var out []varsFile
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
	return out
}

// hostVarsForms lists the paths Ansible would look at for a host's variables
// that exist, of any kind: host_vars/<host> (a file or a directory) and the
// same with .yml, .yaml and .json.
func hostVarsForms(t Tree, host string) []string {
	var out []string
	for _, ext := range varsExts {
		p := hostVarsDir + "/" + host + ext
		if hostVarsKind(t, p) != entryNone {
			out = append(out, p)
		}
	}
	return out
}

func hostVarsKind(t Tree, p string) entryKind {
	if k, ok := t.(interface{ Kind(string) entryKind }); ok {
		return k.Kind(p)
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
func hostVarsEditProblem(t Tree, host string, isHost func(string) bool) string {
	if why := hostNameClash(host, isHost); why != "" {
		return why
	}
	return hostVarsFormProblem(t, host)
}

// hostNameClash says why two hosts of the inventory would share a host_vars file
// (a and a.yml), or "".
func hostNameClash(host string, isHost func(string) bool) string {
	for _, ext := range varsExts[1:] {
		if isHost(host + ext) {
			return fmt.Sprintf("%s and %s share host_vars/%s%s; they are not edited here", host, host+ext, host, ext)
		}
		if b, ok := strings.CutSuffix(host, ext); ok && isHost(b) {
			return fmt.Sprintf("%s and %s share host_vars/%s; they are not edited here", host, b, host)
		}
	}
	return ""
}

func hostVarsFormProblem(t Tree, host string) string {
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

// inventoryHostSet is the host names of the inventory in the tree (names that
// could not be a file name are not in it).
func inventoryHostSet(t Tree) func(string) bool {
	set := map[string]bool{}
	if b, ok := t.Read(inventoryFile); ok {
		if hs, err := ParseInventory(b, nil); err == nil {
			for _, h := range hs {
				set[h.Name] = true
			}
		}
	}
	return func(h string) bool { return set[h] }
}

// hostVarsFilesOf lists the files Ansible would load as one host's variables, in
// any of the forms host_vars/<host> (a file or a directory) and the same with
// .yml, .yaml and .json.
func hostVarsFilesOf(t Tree, host string) []varsFile {
	ls, _ := t.(treeLister)
	var out []varsFile
	for _, p := range hostVarsForms(t, host) {
		switch hostVarsKind(t, p) {
		case entryFile:
			out = append(out, varsFile{Path: p})
		case entryDir:
			if ls == nil {
				out = append(out, varsFile{Path: p, Unchecked: true})
				continue
			}
			out = append(out, dirVarsFiles(ls, p)...)
		default:
			out = append(out, varsFile{Path: p, Unchecked: true})
		}
	}
	return out
}
