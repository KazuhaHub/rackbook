package ansiblerepo

import (
	"context"
	"errors"
	"fmt"
	"os"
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
	hosts, err := ParseInventory(raw, func(h string) bool { _, ok := hostVarsPath(t, h); return ok })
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
	key, ok = hostAgeKey(t, host)
	if !ok {
		return "", "", firstErr(t.err, ErrNoAgeKey)
	}
	for _, h := range hosts {
		if h.Name == host || !hostFileSafe(h.Name) {
			continue
		}
		if other, ok := hostAgeKey(t, h.Name); ok && other == key {
			return "", "", ErrAgeKeyOfOtherHost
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

// hostAgeKey is the committed age_public_key of a host's host_vars, when it is there and has the form of an age key.
func hostAgeKey(t Tree, host string) (string, bool) {
	p, ok := hostVarsPath(t, host)
	if !ok {
		return "", false
	}
	raw, _ := t.Read(p)
	_, root, err := parseDoc(raw)
	if err != nil {
		return "", false
	}
	n := mapGet(root, "age_public_key")
	if n == nil || n.Kind != yaml.ScalarNode || !ageKeyRe.MatchString(n.Value) {
		return "", false
	}
	return n.Value, true
}
