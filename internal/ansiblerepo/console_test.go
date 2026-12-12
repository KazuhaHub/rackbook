package ansiblerepo

import (
	"errors"
	"strings"
	"testing"

	"filippo.io/age"
)

func newAgeKey(t *testing.T) string {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	return id.Recipient().String()
}

func TestConsoleRecipient(t *testing.T) {
	t.Parallel()
	hostKey, otherKey, adminKey := newAgeKey(t), newAgeKey(t), newAgeKey(t)
	rule := func(path, age string) string {
		return "creation_rules:\n  - path_regex: " + path + "\n    age: " + age + "\n"
	}
	groupsRule := "creation_rules:\n  - path_regex: ^secrets/alpha\\.sops\\.yaml$\n    key_groups:\n      - age: [" + adminKey + ", " + hostKey + "]\n"
	for name, c := range map[string]struct {
		files map[string]string
		host  string
		want  error // nil: the key is returned
	}{
		"good": {map[string]string{
			"inventory/host_vars/alpha.yml": "tailscale_ip: 1.2.3.4\nage_public_key: " + hostKey + "\n",
			".sops.yaml":                    rule(`^secrets/alpha\.sops\.yaml$`, adminKey+","+hostKey),
		}, "alpha", nil},
		"a .yaml file and a quoted key": {map[string]string{
			"inventory/host_vars/beta.yaml": "age_public_key: \"" + hostKey + "\"\n",
			".sops.yaml":                    rule(`^secrets/beta\.sops\.yaml$`, hostKey),
		}, "beta", nil},
		"key groups": {map[string]string{
			"inventory/host_vars/alpha.yml": "age_public_key: " + hostKey + "\n",
			".sops.yaml":                    groupsRule,
		}, "alpha", nil},
		"the host is not in the inventory": {map[string]string{}, "nobody", ErrNoHost},
		"no host_vars file":                {map[string]string{".sops.yaml": rule(`^secrets/alpha\.sops\.yaml$`, hostKey)}, "beta", ErrNoAgeKey},
		"no key": {map[string]string{
			"inventory/host_vars/alpha.yml": "tailscale_ip: 1.2.3.4\n",
			".sops.yaml":                    rule(`^secrets/alpha\.sops\.yaml$`, hostKey),
		}, "alpha", ErrNoAgeKey},
		"the key is nested": {map[string]string{
			"inventory/host_vars/alpha.yml": "x:\n  age_public_key: " + hostKey + "\n",
			".sops.yaml":                    rule(`^secrets/alpha\.sops\.yaml$`, hostKey),
		}, "alpha", ErrNoAgeKey},
		"not a key": {map[string]string{
			"inventory/host_vars/alpha.yml": "age_public_key: age1short\n",
			".sops.yaml":                    rule(`^secrets/alpha\.sops\.yaml$`, hostKey),
		}, "alpha", ErrNoAgeKey},
		"upper case": {map[string]string{
			"inventory/host_vars/alpha.yml": "age_public_key: " + strings.ToUpper(hostKey) + "\n",
			".sops.yaml":                    rule(`^secrets/alpha\.sops\.yaml$`, hostKey),
		}, "alpha", ErrNoAgeKey},
		"a list": {map[string]string{
			"inventory/host_vars/alpha.yml": "age_public_key: [" + hostKey + "]\n",
			".sops.yaml":                    rule(`^secrets/alpha\.sops\.yaml$`, hostKey),
		}, "alpha", ErrNoAgeKey},
		"not valid YAML": {map[string]string{
			"inventory/host_vars/alpha.yml": "age_public_key: [\n",
			".sops.yaml":                    rule(`^secrets/alpha\.sops\.yaml$`, hostKey),
		}, "alpha", ErrNoAgeKey},
		"not in the rule": {map[string]string{
			"inventory/host_vars/alpha.yml": "age_public_key: " + hostKey + "\n",
			".sops.yaml":                    rule(`^secrets/alpha\.sops\.yaml$`, adminKey+","+otherKey),
		}, "alpha", ErrAgeKeyNotInRule},
		"the rule is for another file": {map[string]string{
			"inventory/host_vars/alpha.yml": "age_public_key: " + hostKey + "\n",
			".sops.yaml":                    rule(`^secrets/beta\.sops\.yaml$`, hostKey),
		}, "alpha", ErrAgeKeyNotInRule},
		"the key of another host": {map[string]string{
			"inventory/host_vars/alpha.yml": "age_public_key: " + hostKey + "\n",
			"inventory/host_vars/beta.yml":  "age_public_key: " + hostKey + "\n",
			".sops.yaml":                    rule(`^secrets/alpha\.sops\.yaml$`, hostKey),
		}, "alpha", ErrAgeKeyOfOtherHost},
		"another host has another key": {map[string]string{
			"inventory/host_vars/alpha.yml": "age_public_key: " + hostKey + "\n",
			"inventory/host_vars/beta.yml":  "age_public_key: " + otherKey + "\n",
			".sops.yaml":                    rule(`^secrets/alpha\.sops\.yaml$`, hostKey),
		}, "alpha", nil},
		"no .sops.yaml": {map[string]string{
			"inventory/host_vars/alpha.yml": "age_public_key: " + hostKey + "\n",
		}, "alpha", ErrAgeKeyNotInRule},
	} {
		dir := t.TempDir()
		write(t, dir, "inventory/hosts.yml", inventory)
		for rel, body := range c.files {
			write(t, dir, rel, body)
		}
		r, err := New(Options{Dir: dir, Branch: "main"})
		if err != nil {
			t.Fatal(err)
		}
		r.head = "0123456789abcdef"
		key, head, err := r.ConsoleRecipient(c.host)
		if c.want != nil {
			if !errors.Is(err, c.want) || key != "" {
				t.Errorf("%s: %q %v, want %v", name, key, err, c.want)
			}
			continue
		}
		if err != nil || key != hostKey || head != "0123456789abcdef" {
			t.Errorf("%s: %q %q %v", name, key, head, err)
		}
	}
}
