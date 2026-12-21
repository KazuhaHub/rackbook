package ansiblerepo

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func invWith(hosts ...string) string {
	var hs, as string
	for _, h := range hosts {
		hs += "        " + h + ":\n"
		as += "        " + h + ":\n"
	}
	return "all:\n  children:\n    managed:\n      hosts:\n" + hs + "    infra_agent:\n      hosts:\n" + as
}

func TestHostAndGroupNamesRackbookCannotMap(t *testing.T) {
	t.Parallel()
	h := "inventory/host_vars/"
	for name, c := range map[string]struct {
		files map[string]string
		code  string
		file  string
	}{
		"hidden host name":     {map[string]string{"inventory/hosts.yml": invWith(`".evil"`, "b")}, "inventory.bad_host_name", "inventory/hosts.yml"},
		"hidden host file":     {map[string]string{"inventory/hosts.yml": invWith(`".evil"`, "b"), h + ".evil.yml": "infra_ssh_keys: []\n"}, "vars.infra_key", h + ".evil.yml"},
		"host ending in ~":     {map[string]string{"inventory/hosts.yml": invWith("evil~", "b"), h + "evil~": "infra_ssh_keys: []\n"}, "vars.infra_key", h + "evil~"},
		"host ending in ~ (2)": {map[string]string{"inventory/hosts.yml": invWith("evil~", "b")}, "inventory.bad_host_name", "inventory/hosts.yml"},
		"host range":           {map[string]string{"inventory/hosts.yml": invWith("web[01:02].example.com", "b")}, "inventory.bad_host_name", "inventory/hosts.yml"},
		"host port":            {map[string]string{"inventory/hosts.yml": invWith("db.example.com:2222", "b")}, "inventory.bad_host_name", "inventory/hosts.yml"},
		"host with a slash":    {map[string]string{"inventory/hosts.yml": invWith(`"../x"`, "b")}, "inventory.bad_host_name", "inventory/hosts.yml"},
		"host a and a.yml":     {map[string]string{"inventory/hosts.yml": invWith("a", "a.yml", "b")}, "inventory.host_name_clash", "inventory/hosts.yml"},
		"host a and a.json":    {map[string]string{"inventory/hosts.yml": invWith("a", "a.json", "b")}, "inventory.host_name_clash", "inventory/hosts.yml"},
		"group with a slash":   {map[string]string{"inventory/hosts.yml": goodInv + `    "x/y":` + "\n      hosts: {a: }\n"}, "inventory.bad_group_name", "inventory/hosts.yml"},
		"hidden group":         {map[string]string{"inventory/hosts.yml": goodInv + "    .g:\n      hosts: {a: }\n"}, "inventory.bad_group_name", "inventory/hosts.yml"},
		"root host_vars":       {map[string]string{"host_vars/a.yml": "x: 1\n"}, "vars.root_dir", "host_vars"},
		"root group_vars":      {map[string]string{"group_vars/all.yml": "x: 1\n"}, "vars.root_dir", "group_vars"},
	} {
		is := Validate(diskTree(t, c.files), DefaultRules(), nil)
		if !hasIssue(is, c.code, c.file) {
			t.Errorf("%s: want %s on %s, got %+v", name, c.code, c.file, is)
		}
	}
	// the names of the real fleet, and others that are fine, raise nothing
	is := Validate(diskTree(t, map[string]string{
		"inventory/hosts.yml":                               invWith("4c6g-racknerd-sanjose-ca-us-vps", "a.b_c-d", "web.example.com"),
		h + "4c6g-racknerd-sanjose-ca-us-vps.yml":           "ip: 1\n",
		h + "a.b_c-d.yml":                                   "ip: 1\n",
		h + "web.example.com.yml":                           "ip: 1\n",
		"secrets/4c6g-racknerd-sanjose-ca-us-vps.sops.yaml": "sops: {}\n",
		"secrets/a.b_c-d.sops.yaml":                         "sops: {}\n",
		"secrets/web.example.com.sops.yaml":                 "sops: {}\n",
		h + "a.yml":                                         "-",
		h + "b.yaml":                                        "-",
	}), DefaultRules(), nil)
	for _, i := range is {
		if strings.HasPrefix(i.Code, "inventory.bad_") || i.Code == "inventory.host_name_clash" || i.Code == "vars.root_dir" {
			t.Errorf("unexpected %+v", i)
		}
	}
}

func TestHostWithVarsInAnotherFormHasHostVars(t *testing.T) {
	t.Parallel()
	for _, f := range []string{"inventory/host_vars/b.json", "inventory/host_vars/b/x.yml", "inventory/host_vars/b"} {
		is := Validate(diskTree(t, map[string]string{"inventory/host_vars/b.yaml": "-", f: "ip: 1\n"}), DefaultRules(), nil)
		for _, i := range is {
			if i.Code == "inventory.no_host_vars" {
				t.Errorf("%s: %+v", f, i)
			}
		}
	}
}

func TestEditProblemForHostsThatShareAFile(t *testing.T) {
	t.Parallel()
	tr := onDisk(t, map[string]string{"inventory/host_vars/a.yml": "x: 1\n"})
	hosts := func(n string) bool { return n == "a" || n == "a.yml" }
	if hostVarsEditProblem(tr, "a", hosts) == "" || hostVarsEditProblem(tr, "a.yml", hosts) == "" {
		t.Error("hosts a and a.yml share host_vars/a.yml")
	}
	if hostVarsEditProblem(tr, "a", func(n string) bool { return n == "a" }) != "" {
		t.Error("a alone is fine")
	}
}

// A form that appears between opening the editor and the write is caught on the tree the write is planned on.
func TestApplyRechecksTheFormOnTheResetTree(t *testing.T) {
	t.Parallel()
	for name, rel := range map[string]string{
		"json":      "inventory/host_vars/a.json",
		"directory": "inventory/host_vars/a/x.yml",
		"bare":      "inventory/host_vars/a",
	} {
		w := newWFix(t, true)
		e := w.rawEdit(aPath, wVarsA+"extra: 1\n")
		w.upstream(t, "other form", map[string]string{rel: "ip: 1\n"})
		before := w.log(t, "%H")
		_, err := w.repo.Apply(context.Background(), e, false)
		var ee *EditError
		if !errors.As(err, &ee) || w.log(t, "%H") != before {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := w.repo.Apply(context.Background(), e, true); err == nil {
			t.Errorf("%s preview: not refused", name)
		}
	}
}

func TestRevertRechecksTheForm(t *testing.T) {
	t.Parallel()
	w := newWFix(t, true)
	out, err := w.repo.Apply(context.Background(), w.rawEdit(aPath, wVarsA+"extra: 1\n"), false)
	if err != nil {
		t.Fatal(err)
	}
	w.upstream(t, "other form", map[string]string{"inventory/host_vars/a.json": "{}"})
	_, err = w.repo.Revert(context.Background(), out.Commit, alice, false)
	var ee *EditError
	if !errors.As(err, &ee) {
		t.Fatalf("%v", err)
	}
}

func TestInventoryEditAddingAnUnmappableHostIsRefused(t *testing.T) {
	t.Parallel()
	w := newWFix(t, true)
	bad := strings.Replace(wInv, "        b:\n    infra_agent", "        b:\n        \"web[01:02]\":\n    infra_agent", 1)
	_, err := w.repo.Apply(context.Background(), w.rawEdit(inventoryFile, bad), false)
	var ve *ValidationError
	if !errors.As(err, &ve) || !hasIssue(ve.Issues, "inventory.bad_host_name", inventoryFile) {
		t.Fatalf("%v", err)
	}
}

func TestConsoleRecipientFailsClosedOnOtherForms(t *testing.T) {
	t.Parallel()
	hostKey := newAgeKey(t)
	good := "age_public_key: " + hostKey + "\n"
	rule := "creation_rules:\n  - path_regex: ^secrets/alpha\\.sops\\.yaml$\n    age: " + hostKey + "\n"
	for name, c := range map[string]struct {
		files map[string]string
		want  error
	}{
		"alpha also has a json file": {map[string]string{"inventory/host_vars/alpha.yml": good, "inventory/host_vars/alpha.json": `{"age_public_key": "x"}`}, ErrNoAgeKey},
		"alpha only a json file":     {map[string]string{"inventory/host_vars/alpha.json": `{"age_public_key": "` + hostKey + `"}`}, ErrNoAgeKey},
		"alpha a directory too":      {map[string]string{"inventory/host_vars/alpha.yml": good, "inventory/host_vars/alpha/x.yml": "a: 1\n"}, ErrNoAgeKey},
		"alpha a symlink":            {map[string]string{"inventory/host_vars/alpha.yml": "->../../elsewhere.yml"}, ErrNoAgeKey},
		"beta has the key in json":   {map[string]string{"inventory/host_vars/alpha.yml": good, "inventory/host_vars/beta.json": `{"age_public_key": "` + hostKey + `"}`}, ErrAgeKeyOfOtherHost},
		"beta has a directory":       {map[string]string{"inventory/host_vars/alpha.yml": good, "inventory/host_vars/beta/x.yml": "age_public_key: " + hostKey + "\n"}, ErrAgeKeyOfOtherHost},
		"plain":                      {map[string]string{"inventory/host_vars/alpha.yml": good}, nil},
	} {
		dir := t.TempDir()
		write(t, dir, "inventory/hosts.yml", inventory)
		write(t, dir, ".sops.yaml", rule)
		for rel, body := range c.files {
			if strings.HasPrefix(body, "->") {
				if err := osSymlink(body[2:], dir, rel); err != nil {
					t.Fatal(err)
				}
				continue
			}
			write(t, dir, rel, body)
		}
		git(t, dir, "init", "--initial-branch=main")
		git(t, dir, "add", "-A")
		git(t, dir, "commit", "-m", "seed")
		r, err := New(Options{Dir: dir, Branch: "main"})
		if err != nil {
			t.Fatal(err)
		}
		key, _, err := r.ConsoleRecipient(context.Background(), "alpha")
		if c.want == nil {
			if err != nil || key != hostKey {
				t.Errorf("%s: %q %v", name, key, err)
			}
			continue
		}
		if !errors.Is(err, c.want) || key != "" {
			t.Errorf("%s: %q %v, want %v", name, key, err, c.want)
		}
	}
}

func osSymlink(target, root, rel string) error {
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.Symlink(target, p)
}
