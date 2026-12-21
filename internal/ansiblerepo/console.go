package ansiblerepo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"

	"go.yaml.in/yaml/v3"
)

// The remote console (docs/design-remote-console.md) challenges a machine with a message that only its age key opens. The key
// is the one the infra repository keeps in the machine's host_vars (age_public_key). It must also be one of the recipients of
// the machine's SOPS file, so that a host_vars edit alone cannot point the challenge at a key that may not read this machine's
// secrets. That proves the key is one that may read them, not that it is this machine's own key (an administrator's key would
// pass it too), so a key that is the committed age_public_key of another machine is refused as well.

var (
	// ErrNoAgeKey: the host has no usable age_public_key in its host_vars.
	ErrNoAgeKey = errors.New("the host has no age_public_key in its host_vars")
	// ErrAgeKeyNotInRule: the host's age_public_key is not a recipient of the .sops.yaml creation rule of its secrets file.
	ErrAgeKeyNotInRule = errors.New("the host's age_public_key is not a recipient of the .sops.yaml rule of its secrets file")
	// ErrAgeKeyOfOtherHost: the host's age_public_key is also the age_public_key of another host of the inventory.
	ErrAgeKeyOfOtherHost = errors.New("the host's age_public_key is the age_public_key of another host")
)

var ageKeyRe = regexp.MustCompile(`^age1[a-z0-9]{58}$`)

// ConsoleRecipient is the age public key to challenge the console of host with, and the commit it was read from (for the audit
// trail). The commit is resolved once, as the head of the clone, and every file is read at that commit from the Git objects
// (never from the work tree): with --infra-dir the work tree of the data repository's clone can hold what an infra edit has
// written and validated but not yet committed and pushed, and the store's sync resets it, neither under this Repo's lock. So the
// key, the inventory, the other hosts' keys and .sops.yaml all come from one committed state, and the commit returned is that one.
// The key is the committed age_public_key of the host's host_vars; it is returned only when it is also a recipient of the
// .sops.yaml creation rule for the host's secrets file (so it is a key that may read this host's secrets) and is not the
// age_public_key of another host. ErrNoHost, ErrNoAgeKey, ErrAgeKeyOfOtherHost and ErrAgeKeyNotInRule say what is wrong.
func (r *Repo) ConsoleRecipient(ctx context.Context, host string) (key, head string, err error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	head, err = r.mirror.Head(ctx)
	if err != nil {
		return "", "", err
	}
	t := &commitTree{ctx: ctx, r: r, rev: head}
	raw, ok := t.Read("inventory/hosts.yml")
	if !ok {
		if t.err != nil {
			return "", "", t.err
		}
		return "", "", fmt.Errorf("inventory/hosts.yml: %w", os.ErrNotExist)
	}
	hosts, err := ParseInventory(raw, func(h string) bool { return len(hostVarsForms(t, h)) > 0 })
	if err == nil {
		err = t.err
	}
	if err != nil {
		return "", "", err
	}
	found := false
	for _, h := range hosts {
		found = found || h.Name == host
	}
	if !found {
		return "", "", ErrNoHost
	}
	if !hostFileSafe(host) {
		return "", "", ErrNoAgeKey
	}
	// Every host name of the raw inventory must map to a file: ParseInventory drops
	// the ones that do not (a range, a port, a path), and one of those could carry
	// this host's key.
	if inv, _ := parseInventoryShape(raw); inv == nil {
		return "", "", fmt.Errorf("%w (the inventory cannot be read)", ErrAgeKeyOfOtherHost)
	} else {
		for _, hs := range inv.direct {
			for _, h := range hs {
				if !hostNameRe.MatchString(h.name) {
					return "", "", fmt.Errorf("%w (host name %q is not a plain name)", ErrAgeKeyOfOtherHost, h.name)
				}
			}
		}
	}
	isHost := func(n string) bool {
		for _, h := range hosts {
			if h.Name == n {
				return true
			}
		}
		return false
	}
	// The key may come from any form Ansible loads, as long as all of them can be
	// read and agree; the committed key is what the host would be challenged with.
	if why := hostNameClash(host, isHost); why != "" {
		return "", "", fmt.Errorf("%w (%s)", ErrNoAgeKey, why)
	}
	keys, badKey, why := hostAgeKeys(t, host)
	if t.err != nil {
		return "", "", t.err
	}
	switch {
	case why != "":
		return "", "", fmt.Errorf("%w (%s)", ErrNoAgeKey, why)
	case badKey || len(keys) == 0:
		return "", "", ErrNoAgeKey
	case len(keys) > 1:
		return "", "", fmt.Errorf("%w (the host's variable files give different keys)", ErrNoAgeKey)
	}
	key = keys[0]
	for _, h := range hosts {
		if h.Name == host {
			continue
		}
		// another host: any readable form counts; what cannot be read cannot be told apart from this key
		other, _, why := hostAgeKeys(t, h.Name)
		if t.err != nil {
			return "", "", t.err
		}
		if why != "" {
			return "", "", fmt.Errorf("%w (%s)", ErrAgeKeyOfOtherHost, why)
		}
		for _, k := range other {
			if k == key {
				return "", "", ErrAgeKeyOfOtherHost
			}
		}
	}
	recipients, ok := creationRecipients(t, r.secretsRel(host))
	if t.err != nil {
		return "", "", t.err
	}
	if !ok {
		return "", "", ErrAgeKeyNotInRule
	}
	for _, rc := range recipients {
		if rc == key {
			return key, head, nil
		}
	}
	return "", "", ErrAgeKeyNotInRule
}

func firstErr(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

// commitTree is a Tree of the files as one commit has them. A file the commit does not have is not there; a failure of Git is
// kept in err (the first one), so that it is not mistaken for a missing file. It has no directory listing (nothing here lists).
type commitTree struct {
	ctx context.Context
	r   *Repo
	rev string
	err error
	dir map[string][]treeEntry // listings already read
}

// Entries lists a directory of the commit, from its Git tree. A failure of Git is
// kept in err and reported as "cannot say".
func (t *commitTree) Entries(dir string) ([]treeEntry, bool) {
	if ents, ok := t.dir[dir]; ok {
		return ents, true
	}
	des, err := t.r.mirror.ListDir(t.ctx, t.rev, dir)
	if err != nil {
		if t.err == nil {
			t.err = err
		}
		return nil, false
	}
	ents := make([]treeEntry, 0, len(des))
	for _, d := range des {
		k := entryOther
		switch d.Mode {
		case "100644", "100755":
			k = entryFile
		case "040000":
			k = entryDir
		}
		ents = append(ents, treeEntry{d.Name, k})
	}
	if t.dir == nil {
		t.dir = map[string][]treeEntry{}
	}
	t.dir[dir] = ents
	return ents, true
}

// Kind is what a path is in the commit; a path Git cannot be asked about is
// "other" (not trusted).
func (t *commitTree) Kind(rel string) entryKind {
	ents, ok := t.Entries(path.Dir(rel))
	if !ok {
		return entryOther
	}
	for _, e := range ents {
		if e.Name == path.Base(rel) {
			return e.Kind
		}
	}
	return entryNone
}

func (t *commitTree) Read(rel string) ([]byte, bool) {
	b, err := t.r.mirror.ShowFile(t.ctx, t.rev, rel)
	if err != nil {
		if t.err == nil {
			t.err = err
		}
		return nil, false
	}
	if b == nil || len(b) > maxFile {
		return nil, false
	}
	return b, true
}

func (t *commitTree) List(string) []string { return nil }

// hostAgeKeys reads the committed age_public_key from every file Ansible loads as the host's variables (a single file, several
// forms, or a directory). keys are the valid age keys found, distinct and in order; badKey says some file has the variable
// with a value that is not an age key; why is not empty when something Ansible loads cannot be read as a plain mapping (a
// symlink or other special entry, a subdirectory, a file over the limit, a vault, YAML that does not parse, merge keys), so the
// answer cannot be trusted.
func hostAgeKeys(t Tree, host string) (keys []string, badKey bool, why string) {
	for _, vf := range hostVarsFilesOf(t, host) {
		var b []byte
		ok := false
		if !vf.Unchecked { // an unchecked entry may be a directory: nothing to read
			b, ok = t.Read(vf.Path)
		}
		if vf.Unchecked || !ok {
			return nil, false, vf.Path + " cannot be read here (a symlink or other special file, a subdirectory, or a file over 1 MiB)"
		}
		if bytes.HasPrefix(bytes.TrimLeft(b, " \t\r\n"), []byte("$ANSIBLE_VAULT;")) {
			return nil, false, vf.Path + " is a vault"
		}
		root, iss := parseMapFile(vf.Path, b)
		// Any issue (not a mapping, does not parse, a duplicate key: Ansible keeps the
		// last of two equal keys, mapGet finds the first) means the answer cannot be trusted.
		if len(iss) > 0 {
			return nil, false, vf.Path + " is not a plain YAML mapping: " + iss[0].Message
		}
		if root == nil {
			continue // empty
		}
		if mapGet(root, "<<") != nil {
			return nil, false, vf.Path + " merges keys with <<"
		}
		n := mapGet(root, "age_public_key")
		if n == nil {
			continue
		}
		if n.Kind != yaml.ScalarNode || !ageKeyRe.MatchString(n.Value) {
			badKey = true
			continue
		}
		dup := false
		for _, k := range keys {
			dup = dup || k == n.Value
		}
		if !dup {
			keys = append(keys, n.Value)
		}
	}
	return keys, badKey, ""
}
