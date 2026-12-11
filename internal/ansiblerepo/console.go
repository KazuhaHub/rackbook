package ansiblerepo

import (
	"errors"
	"regexp"

	"go.yaml.in/yaml/v3"
)

// The remote console (docs/design-remote-console.md) challenges a machine with a message that only its age key opens. The key
// is the one the infra repository keeps in the machine's host_vars (age_public_key), and it must also be one of the recipients
// of the machine's SOPS file, so that a host_vars edit alone can never point the challenge at another key.

var (
	// ErrNoAgeKey: the host has no usable age_public_key in its host_vars.
	ErrNoAgeKey = errors.New("the host has no age_public_key in its host_vars")
	// ErrAgeKeyNotInRule: the host's age_public_key is not a recipient of the .sops.yaml creation rule of its secrets file.
	ErrAgeKeyNotInRule = errors.New("the host's age_public_key is not a recipient of the .sops.yaml rule of its secrets file")
)

var ageKeyRe = regexp.MustCompile(`^age1[a-z0-9]{58}$`)

// ConsoleRecipient is the age public key to challenge the console of host with, and the commit of the clone it was read from
// (for the audit trail). The key is the committed age_public_key of the host's host_vars; it is returned only when it is also a
// recipient of the .sops.yaml creation rule for the host's secrets file. The clone is reset to the followed branch by Refresh,
// so this is always committed content. ErrNoHost, ErrNoAgeKey and ErrAgeKeyNotInRule say what is wrong.
func (r *Repo) ConsoleRecipient(host string) (key, head string, err error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	hosts, err := r.hostsLocked()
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
	t := dirTree{r}
	p, ok := hostVarsPath(t, host)
	if !ok {
		return "", "", ErrNoAgeKey
	}
	raw, _ := t.Read(p)
	_, root, err := parseDoc(raw)
	if err != nil {
		return "", "", ErrNoAgeKey
	}
	n := mapGet(root, "age_public_key")
	if n == nil || n.Kind != yaml.ScalarNode || !ageKeyRe.MatchString(n.Value) {
		return "", "", ErrNoAgeKey
	}
	key = n.Value
	recipients, ok := creationRecipients(t, r.secretsRel(host))
	if !ok {
		return "", "", ErrAgeKeyNotInRule
	}
	for _, rc := range recipients {
		if rc == key {
			return key, r.head, nil
		}
	}
	return "", "", ErrAgeKeyNotInRule
}
