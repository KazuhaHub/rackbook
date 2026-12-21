package ansiblerepo

import (
	"errors"
	"strings"
	"testing"
)

const pemVars = "k: |\n  -----BEGIN OPENSSH PRIVATE KEY-----\n  AAAAB3NzaC1yc2EAAAADAQABAAAB\n  -----END OPENSSH PRIVATE KEY-----\n"

// diskTree is the good tree on disk with extra entries ("->target" is a symlink,
// "dir" a directory) and some of its files removed by listing them with "".
func diskTree(t *testing.T, extra map[string]string) Tree {
	t.Helper()
	files := map[string]string{}
	for k, v := range goodTree() {
		files[k] = v
	}
	for k, v := range extra {
		if v == "-" {
			delete(files, k)
			continue
		}
		files[k] = v
	}
	return onDisk(t, files)
}

func hasIssue(is []Issue, code, file string) bool {
	for _, i := range is {
		if i.Code == code && i.File == file {
			return true
		}
	}
	return false
}

func TestHostAndGroupVarsInEveryFormAreChecked(t *testing.T) {
	t.Parallel()
	big := "ntp: x\n" + strings.Repeat("# padding\n", (maxFile/10)+10)
	h, g := "inventory/host_vars/", "inventory/group_vars/"
	for name, c := range map[string]struct {
		files map[string]string
		code  string
		file  string
	}{
		"infra key in host json":               {map[string]string{h + "b.json": `{"infra_ssh_keys": ["x"]}`}, "vars.infra_key", h + "b.json"},
		"infra key in extensionless host file": {map[string]string{h + "c": "infra_console_enabled: true\n"}, "vars.infra_key", h + "c"},
		"infra key in host dir yml":            {map[string]string{h + "b/x.yml": "infra_agent_token: x\n"}, "vars.infra_key", h + "b/x.yml"},
		"infra key in host dir json":           {map[string]string{h + "b/x.json": `{"infra_hub_url": "u"}`}, "vars.infra_key", h + "b/x.json"},
		"infra key in host dir bare file":      {map[string]string{h + "b/x": "infra_ssh_keys: []\n"}, "vars.infra_key", h + "b/x"},
		"infra key in a dotted host name":      {map[string]string{h + "a.example.com": "infra_ssh_keys: []\n", "inventory/hosts.yml": strings.ReplaceAll(goodInv, "        b:", "        b:\n        a.example.com:")}, "vars.infra_key", h + "a.example.com"},
		"secret in host json":                  {map[string]string{h + "b.json": `{"k": "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----"}`}, "secret.found", h + "b.json"},
		"secret in extensionless host file":    {map[string]string{h + "b": pemVars}, "secret.found", h + "b"},
		"secret in host dir file":              {map[string]string{h + "b/x.yaml": pemVars}, "secret.found", h + "b/x.yaml"},
		"secret in group json":                 {map[string]string{g + "all.json": `{"k": "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----"}`}, "secret.found", g + "all.json"},
		"secret in group dir file":             {map[string]string{g + "managed/x.yml": pemVars}, "secret.found", g + "managed/x.yml"},
		"secret in extensionless group file":   {map[string]string{g + "managed": pemVars}, "secret.found", g + "managed"},
		"template in host json":                {map[string]string{h + "b.json": `{"x": "{{ lookup('env','HOME') }}"}`}, "vars.template", h + "b.json"},
		"ansible key in host dir file":         {map[string]string{h + "b/x.yml": "ansible_user: root\n"}, "vars.ansible_key", h + "b/x.yml"},
		"invalid json host file":               {map[string]string{h + "b.json": `{"a": `}, "yaml.invalid", h + "b.json"},
		"host vault":                           {map[string]string{h + "b.json": "$ANSIBLE_VAULT;1.1;AES256\n6162636465\n"}, "yaml.not_mapping", h + "b.json"},
		"host symlink yml":                     {map[string]string{h + "c.yml": "->b.yaml"}, "vars.unreadable", h + "c.yml"},
		"host symlink json":                    {map[string]string{h + "c.json": "->b.yaml"}, "vars.unreadable", h + "c.json"},
		"host symlink extensionless":           {map[string]string{h + "c": "->b.yaml"}, "vars.unreadable", h + "c"},
		"host symlink in dir":                  {map[string]string{h + "b/x.yml": "->../b.yaml"}, "vars.unreadable", h + "b/x.yml"},
		"host subdirectory in dir":             {map[string]string{h + "b/sub/x.yml": "a: 1\n"}, "vars.unreadable", h + "b/sub"},
		"host file over 1 MiB (yml)":           {map[string]string{h + "b.yaml": big}, "vars.unreadable", h + "b.yaml"},
		"host file over 1 MiB (json)":          {map[string]string{h + "c.json": big}, "vars.unreadable", h + "c.json"},
		"host dir file over 1 MiB":             {map[string]string{h + "b/x.yml": big}, "vars.unreadable", h + "b/x.yml"},
		"group symlink":                        {map[string]string{g + "all.json": "->all.yml"}, "vars.unreadable", g + "all.json"},
		"group dir file over 1 MiB":            {map[string]string{g + "managed/x.yml": big}, "vars.unreadable", g + "managed/x.yml"},
	} {
		is := Validate(diskTree(t, c.files), DefaultRules(), nil)
		if !hasIssue(is, c.code, c.file) {
			t.Errorf("%s: want %s on %s, got %+v", name, c.code, c.file, is)
		}
	}
}

func TestVarsFilesThatAreNotLoadedAreNotChecked(t *testing.T) {
	t.Parallel()
	h := "inventory/host_vars/"
	is := Validate(diskTree(t, map[string]string{
		h + "README.md":                        "# not variables",
		h + ".hidden.json":                     "infra_ssh_keys: []\n",
		h + "b.yml~":                           "infra_ssh_keys: []\n",
		h + "b/notes.txt":                      "infra_ssh_keys: []\n",
		h + "b/.x.yml":                         "infra_ssh_keys: []\n",
		h + "b/sub.d/x.yml":                    "a: 1\n",
		h + "c.json":                           `{"ip": "1.2.3.4"}`,
		h + "other.txt":                        "->b.yaml",
		"inventory/group_vars/managed/ok.json": `{"ntp": "pool"}`,
	}), DefaultRules(), nil)
	for _, i := range is {
		t.Errorf("unexpected %+v", i)
	}
}

func TestHostVarsEditProblem(t *testing.T) {
	t.Parallel()
	h := "inventory/host_vars/"
	big := "ntp: x\n" + strings.Repeat("# padding\n", (maxFile/10)+10)
	for name, c := range map[string]struct {
		files map[string]string
		bad   bool
	}{
		"nothing":            {map[string]string{}, false},
		"one yml":            {map[string]string{h + "a.yml": "a: 1\n"}, false},
		"one yaml":           {map[string]string{h + "a.yaml": "a: 1\n"}, false},
		"json only":          {map[string]string{h + "a.json": "{}"}, true},
		"bare file only":     {map[string]string{h + "a": "a: 1\n"}, true},
		"directory only":     {map[string]string{h + "a/x.yml": "a: 1\n"}, true},
		"yml and json":       {map[string]string{h + "a.yml": "a: 1\n", h + "a.json": "{}"}, true},
		"yml and yaml":       {map[string]string{h + "a.yml": "a: 1\n", h + "a.yaml": "a: 1\n"}, true},
		"yml and directory":  {map[string]string{h + "a.yml": "a: 1\n", h + "a/x.yml": "a: 1\n"}, true},
		"symlink yml":        {map[string]string{h + "a.yml": "->x.yml"}, true},
		"yml over the limit": {map[string]string{h + "a.yml": big}, true},
	} {
		tr := onDisk(t, c.files)
		if got := hostVarsEditProblem(tr, "a", noHosts) != ""; got != c.bad {
			t.Errorf("%s: got %v want %v", name, got, c.bad)
		}
		if got := hostVarsEditProblem(overlay{tr, map[string][]byte{}}, "a", noHosts) != ""; got != c.bad {
			t.Errorf("%s (overlay): got %v want %v", name, got, c.bad)
		}
	}
}

func TestHostFileRefusesAnUneditableForm(t *testing.T) {
	t.Parallel()
	h := "inventory/host_vars/"
	for name, files := range map[string]map[string]string{
		"json":      {h + "a.json": "{}"},
		"directory": {h + "a/x.yml": "a: 1\n"},
		"two files": {h + "a.yml": "a: 1\n", h + "a.json": "{}"},
	} {
		files["inventory/hosts.yml"] = goodInv
		root := onDisk(t, files).(dirTree).r
		_, err := root.HostFile(t.Context(), "a")
		var ee *EditError
		if !errorsAs(err, &ee) {
			t.Errorf("%s: want an EditError, got %v", name, err)
		}
	}
}

func errorsAs(err error, target **EditError) bool { return errors.As(err, target) }
func noHosts(string) bool                         { return false }
