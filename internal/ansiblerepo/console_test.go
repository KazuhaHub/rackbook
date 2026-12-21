package ansiblerepo

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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
		git(t, dir, "init", "--initial-branch=main")
		git(t, dir, "add", "-A")
		git(t, dir, "commit", "-m", "seed")
		wantHead := git(t, dir, "rev-parse", "HEAD")
		r, err := New(Options{Dir: dir, Branch: "main"})
		if err != nil {
			t.Fatal(err)
		}
		key, head, err := r.ConsoleRecipient(context.Background(), c.host)
		if c.want != nil {
			if !errors.Is(err, c.want) || key != "" {
				t.Errorf("%s: %q %v, want %v", name, key, err, c.want)
			}
			continue
		}
		if err != nil || key != hostKey || head != wantHead {
			t.Errorf("%s: %q %q %v", name, key, head, err)
		}
	}
}

// The key, the inventory and .sops.yaml are read at one commit, not from the work tree: content that is written but not
// committed is not used, and the commit returned is the one that was read.
func TestConsoleRecipientReadsOneCommit(t *testing.T) {
	t.Parallel()
	hostKey, newKey, adminKey := newAgeKey(t), newAgeKey(t), newAgeKey(t)
	rule := func(keys string) string {
		return "creation_rules:\n  - path_regex: ^secrets/alpha\\.sops\\.yaml$\n    age: " + keys + "\n"
	}
	dir := t.TempDir()
	write(t, dir, "inventory/hosts.yml", inventory)
	write(t, dir, "inventory/host_vars/alpha.yml", "age_public_key: "+hostKey+"\n")
	write(t, dir, ".sops.yaml", rule(adminKey+","+hostKey))
	git(t, dir, "init", "--initial-branch=main")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-m", "one")
	first := git(t, dir, "rev-parse", "HEAD")
	r, err := New(Options{Dir: dir, Branch: "main"})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// written, validated, not committed: a new key, and a rule that no longer lists the old one
	write(t, dir, "inventory/host_vars/alpha.yml", "age_public_key: "+newKey+"\n")
	write(t, dir, ".sops.yaml", rule(adminKey+","+newKey))
	key, head, err := r.ConsoleRecipient(ctx, "alpha")
	if err != nil || key != hostKey || head != first {
		t.Fatalf("uncommitted content was used: %q %q %v", key, head, err)
	}

	// committed: the next commit is the one read, and the one returned
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-m", "two")
	second := git(t, dir, "rev-parse", "HEAD")
	key, head, err = r.ConsoleRecipient(ctx, "alpha")
	if err != nil || key != newKey || head != second || head == first {
		t.Fatalf("after the commit: %q %q %v", key, head, err)
	}

	// a file removed from the work tree but still in the commit is still read
	if err := os.Remove(filepath.Join(dir, "inventory/host_vars/alpha.yml")); err != nil {
		t.Fatal(err)
	}
	if key, head, err = r.ConsoleRecipient(ctx, "alpha"); err != nil || key != newKey || head != second {
		t.Fatalf("a deleted work-tree file: %q %q %v", key, head, err)
	}
}

// With --infra-dir the same holds for the infra directory inside the data repository's clone.
func TestConsoleRecipientSharedReadsTheCommit(t *testing.T) {
	t.Parallel()
	f := newSharedFix(t, false)
	hostKey, newKey := newAgeKey(t), newAgeKey(t)
	f.push(t, "key", map[string]string{
		"infra/inventory/host_vars/a.yml": "age_public_key: " + hostKey + "\n",
		"infra/.sops.yaml":                "creation_rules:\n  - path_regex: ^secrets/a\\.sops\\.yaml$\n    age: " + hostKey + "\n",
	})
	f.pull(t)
	ctx := context.Background()
	want := git(t, f.server, "rev-parse", "HEAD")
	key, head, err := f.repo.ConsoleRecipient(ctx, "a")
	if err != nil || key != hostKey || head != want {
		t.Fatalf("%q %q %v, want %q %q", key, head, err, hostKey, want)
	}
	// an edit that is in the work tree and not yet committed
	write(t, f.server, "infra/inventory/host_vars/a.yml", "age_public_key: "+newKey+"\n")
	write(t, f.server, "infra/.sops.yaml", "creation_rules:\n  - path_regex: ^secrets/a\\.sops\\.yaml$\n    age: "+newKey+"\n")
	key, head, err = f.repo.ConsoleRecipient(ctx, "a")
	if err != nil || key != hostKey || head != want {
		t.Fatalf("uncommitted content was used: %q %q %v", key, head, err)
	}
}
