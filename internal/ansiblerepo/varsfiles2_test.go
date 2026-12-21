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

func TestConsoleRecipientReadsEveryFormAndFailsClosedOnWhatItCannotRead(t *testing.T) {
	t.Parallel()
	hostKey, otherKey := newAgeKey(t), newAgeKey(t)
	good := "age_public_key: " + hostKey + "\n"
	hv := "inventory/host_vars/"
	rule := "creation_rules:\n  - path_regex: ^secrets/alpha\\.sops\\.yaml$\n    age: " + hostKey + "\n"
	for name, c := range map[string]struct {
		files map[string]string
		inv   string
		want  error
	}{
		"plain":                           {files: map[string]string{hv + "alpha.yml": good}},
		"alpha only a json file":          {files: map[string]string{hv + "alpha.json": `{"age_public_key": "` + hostKey + `"}`}},
		"alpha a bare file":               {files: map[string]string{hv + "alpha": good}},
		"alpha a directory":               {files: map[string]string{hv + "alpha/x.yml": good}},
		"alpha yml and a directory":       {files: map[string]string{hv + "alpha.yml": good, hv + "alpha/x.yml": "a: 1\n"}},
		"alpha the same key twice":        {files: map[string]string{hv + "alpha.yml": good, hv + "alpha.json": `{"age_public_key": "` + hostKey + `"}`}},
		"alpha different keys":            {files: map[string]string{hv + "alpha.yml": good, hv + "alpha.json": `{"age_public_key": "` + otherKey + `"}`}, want: ErrNoAgeKey},
		"alpha another form, bad value":   {files: map[string]string{hv + "alpha.yml": good, hv + "alpha.json": `{"age_public_key": "x"}`}, want: ErrNoAgeKey},
		"alpha a symlink":                 {files: map[string]string{hv + "alpha.yml": "->../../elsewhere.yml"}, want: ErrNoAgeKey},
		"alpha a symlink beside the key":  {files: map[string]string{hv + "alpha.yml": good, hv + "alpha.json": "->alpha.yml"}, want: ErrNoAgeKey},
		"alpha a deeper subdirectory":     {files: map[string]string{hv + "alpha.yml": good, hv + "alpha/sub/x.yml": "a: 1\n"}, want: ErrNoAgeKey},
		"alpha a vault":                   {files: map[string]string{hv + "alpha.yml": good, hv + "alpha.json": "$ANSIBLE_VAULT;1.1;AES256\n6162\n"}, want: ErrNoAgeKey},
		"beta has the key in json":        {files: map[string]string{hv + "alpha.yml": good, hv + "beta.json": `{"age_public_key": "` + hostKey + `"}`}, want: ErrAgeKeyOfOtherHost},
		"beta has the key in a directory": {files: map[string]string{hv + "alpha.yml": good, hv + "beta/x.yml": good}, want: ErrAgeKeyOfOtherHost},
		"beta has the key in a bare file": {files: map[string]string{hv + "alpha.yml": good, hv + "beta": good}, want: ErrAgeKeyOfOtherHost},
		"beta has another key in json":    {files: map[string]string{hv + "alpha.yml": good, hv + "beta.json": `{"age_public_key": "` + otherKey + `"}`}},
		"beta has a directory, no key":    {files: map[string]string{hv + "alpha.yml": good, hv + "beta/x.yml": "a: 1\n"}},
		"beta a symlink":                  {files: map[string]string{hv + "alpha.yml": good, hv + "beta.yml": "->alpha.yml"}, want: ErrAgeKeyOfOtherHost},
		"beta a deeper subdirectory":      {files: map[string]string{hv + "alpha.yml": good, hv + "beta/sub/x.yml": "a: 1\n"}, want: ErrAgeKeyOfOtherHost},
		"a host name that is a range":     {files: map[string]string{hv + "alpha.yml": good}, inv: strings.Replace(inventory, "        beta:\n", "        beta:\n        \"web[01:02]\":\n", 1), want: ErrAgeKeyOfOtherHost},
	} {
		dir := t.TempDir()
		write(t, dir, "inventory/hosts.yml", firstNonEmpty(c.inv, inventory))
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

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// A group or host an inventory already has that Rackbook cannot map does not stop an edit of the memberships.
func TestInventoryEditIsNotBlockedByAnOldUnmappableName(t *testing.T) {
	t.Parallel()
	w := newWFix(t, true)
	old := strings.Replace(wInv, "        b:\n    infra_agent", "        b:\n        \"web[01:02]\":\n    infra_agent", 1)
	old = strings.Replace(old, "    infra_agent:\n      hosts:\n", "    infra_agent:\n      hosts:\n        \"web[01:02]\":\n", 1)
	old = strings.Replace(old, "    derp:\n", "    _x.y~:\n      hosts:\n        a:\n    derp:\n", 1)
	w.upstream(t, "old names", map[string]string{inventoryFile: old})
	if err := w.repo.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	next := strings.Replace(old, "    derp:\n      hosts:\n        a:\n", "    derp:\n      hosts:\n        a:\n        b:\n", 1)
	if next == old {
		t.Fatal("test inventory not edited")
	}
	if _, err := w.repo.Apply(context.Background(), w.rawEdit(inventoryFile, next), false); err != nil {
		t.Fatalf("an old bad name blocks an unrelated edit: %v", err)
	}
	// a name the edit adds still blocks
	more := strings.Replace(next, "    derp:\n      hosts:\n", "    derp:\n      hosts:\n        \"db:2222\":\n", 1)
	_, err := w.repo.Apply(context.Background(), w.rawEdit(inventoryFile, more), false)
	var ve *ValidationError
	if !errors.As(err, &ve) || !hasIssue(ve.Issues, "inventory.bad_host_name", inventoryFile) {
		t.Fatalf("%v", err)
	}
}

func TestVarsDirsNextToAPlaybookAreRefused(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		files map[string]string
		bad   string
	}{
		"next to tests/play.yml":      {map[string]string{"tests/play.yml": "- hosts: all\n", "tests/group_vars/all.yml": "a: 1\n"}, "tests/group_vars"},
		"next to a .yaml in a subdir": {map[string]string{"ops/x/site.yaml": "- hosts: all\n", "ops/x/host_vars/a.yml": "a: 1\n"}, "ops/x/host_vars"},
		"next to no yaml file":        {map[string]string{"docs/host_vars/a.txt": "x"}, ""},
		"under inventory":             {map[string]string{"inventory/notes.yml": "a: 1\n"}, ""},
	} {
		is := Validate(diskTree(t, c.files), DefaultRules(), nil)
		found := ""
		for _, i := range is {
			if i.Code == "vars.root_dir" {
				found = i.File
			}
		}
		if found != c.bad {
			t.Errorf("%s: got %q want %q (%+v)", name, found, c.bad, is)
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

// Reverting a commit that created a file deletes it, which is allowed even when another form of the host's variables has appeared.
func TestRevertMayDeleteAFileWhenAnotherFormAppeared(t *testing.T) {
	t.Parallel()
	w := newWFix(t, true)
	p := "inventory/host_vars/z.yml"
	out, err := w.repo.Apply(context.Background(), w.rawEdit(p, "ip: 1\n"), false)
	if err != nil {
		t.Fatal(err)
	}
	w.upstream(t, "other form", map[string]string{"inventory/host_vars/z.json": "{}"})
	if _, err := w.repo.Revert(context.Background(), out.Commit, alice, false); err != nil {
		t.Fatalf("%v", err)
	}
}

func TestConsoleRecipientRefusesASymlinkedHostVarsDirectory(t *testing.T) {
	t.Parallel()
	hostKey := newAgeKey(t)
	dir := t.TempDir()
	write(t, dir, "inventory/hosts.yml", inventory)
	write(t, dir, "elsewhere/alpha.yml", "age_public_key: "+hostKey+"\n")
	write(t, dir, ".sops.yaml", "creation_rules:\n  - path_regex: ^secrets/alpha\\.sops\\.yaml$\n    age: "+hostKey+"\n")
	if err := osSymlink("../elsewhere", dir, "inventory/host_vars"); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "init", "--initial-branch=main")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-m", "seed")
	r, err := New(Options{Dir: dir, Branch: "main"})
	if err != nil {
		t.Fatal(err)
	}
	if key, _, err := r.ConsoleRecipient(context.Background(), "alpha"); err == nil || key != "" || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("%q %v", key, err)
	}
}

func TestConsoleRecipientRefusesDuplicateKeys(t *testing.T) {
	t.Parallel()
	hostKey, otherKey := newAgeKey(t), newAgeKey(t)
	hv := "inventory/host_vars/"
	good := "age_public_key: " + hostKey + "\n"
	for name, c := range map[string]struct {
		files map[string]string
		want  error
	}{
		"other host repeats the key, ours last": {map[string]string{hv + "alpha.yml": good, hv + "beta.yml": "age_public_key: " + otherKey + "\nage_public_key: " + hostKey + "\n"}, ErrAgeKeyOfOtherHost},
		"own host repeats the key":              {map[string]string{hv + "alpha.yml": "age_public_key: " + hostKey + "\nage_public_key: " + otherKey + "\n"}, ErrNoAgeKey},
	} {
		dir := t.TempDir()
		write(t, dir, "inventory/hosts.yml", inventory)
		write(t, dir, ".sops.yaml", "creation_rules:\n  - path_regex: ^secrets/alpha\\.sops\\.yaml$\n    age: "+hostKey+"\n")
		for rel, body := range c.files {
			write(t, dir, rel, body)
		}
		git(t, dir, "init", "--initial-branch=main")
		git(t, dir, "add", "-A")
		git(t, dir, "commit", "-m", "seed")
		r, err := New(Options{Dir: dir, Branch: "main"})
		if err != nil {
			t.Fatal(err)
		}
		if key, _, err := r.ConsoleRecipient(context.Background(), "alpha"); !errors.Is(err, c.want) || key != "" {
			t.Errorf("%s: %q %v", name, key, err)
		}
	}
}
