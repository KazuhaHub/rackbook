package ansiblerepo

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// invWithVars puts the variable lines (indented as members of a mapping) at each place the inventory can carry variables.
func invWithVars(where, vars string) string {
	ind := func(n int) string {
		var b strings.Builder
		for _, l := range strings.Split(strings.TrimSpace(vars), "\n") {
			b.WriteString(strings.Repeat(" ", n) + l + "\n")
		}
		return b.String()
	}
	switch where {
	case "all.vars":
		return strings.Replace(goodInv, "  children:\n", "  vars:\n"+ind(4)+"  children:\n", 1)
	case "children.g.vars":
		return strings.Replace(goodInv, "    derp:\n      hosts:\n        a:\n", "    derp:\n      vars:\n"+ind(8)+"      hosts:\n        a:\n", 1)
	case "nested children":
		return goodInv + "    outer:\n      children:\n        inner:\n          vars:\n" + ind(12)
	case "hosts.h mapping":
		return strings.Replace(goodInv, "    derp:\n      hosts:\n        a:\n", "    derp:\n      hosts:\n        a:\n"+ind(10), 1)
	case "all.hosts mapping":
		return strings.Replace(goodInv, "  children:\n", "  hosts:\n    c:\n"+ind(6)+"  children:\n", 1)
	}
	panic(where)
}

var invVarKinds = []struct{ name, vars, code string }{
	{"infra_console", "infra_console: {}", "vars.infra_key"},
	{"infra_console_hub", "Infra_Console_hub: x", "vars.infra_key"},
	{"infra_agent_", "infra_agent_mode: verify", "vars.infra_key"},
	{"infra_ssh_", "infra_ssh_admin_keys: []", "vars.infra_key"},
	{"infra_ssh_ upper case", "Infra_SSH_admin_hosts: [a]", "vars.infra_key"},
	{"infra_hub_", "infra_hub_url: https://x.example", "vars.infra_key"},
	{"ansible_", "ansible_user: root", "vars.ansible_key"},
	{"templated value", "x: '{{ lookup(\"pipe\", \"id\") }}'", "vars.template"},
	{"nested template", "x:\n  y:\n    - '{% if z %}a{% endif %}'", "vars.template"},
}

var invWheres = []string{"all.vars", "children.g.vars", "nested children", "hosts.h mapping", "all.hosts mapping"}

func TestInventoryVariablesAreCheckedEverywhere(t *testing.T) {
	t.Parallel()
	for _, where := range invWheres {
		for _, k := range invVarKinds {
			t.Run(where+"/"+k.name, func(t *testing.T) {
				t.Parallel()
				if is := Validate(memTreeWith(invWithVars(where, "ok_var: 1")), DefaultRules(), nil); len(is) != 0 {
					t.Fatalf("harmless variables are fine: %+v", is)
				}
				before := goodTree()
				after := memTreeWith(invWithVars(where, k.vars))
				iss := newIssues(Validate(before, DefaultRules(), nil), Validate(after, DefaultRules(), nil))
				b := blocking(iss, false)
				if len(b) == 0 || b[0].Code != k.code || b[0].File != inventoryFile {
					t.Fatalf("new content is an error: %+v", iss)
				}
				// already there: a warning
				iss = newIssues(Validate(after, DefaultRules(), nil), Validate(after, DefaultRules(), nil))
				if len(iss) == 0 || len(blocking(iss, false)) != 0 {
					t.Fatalf("existing content is a warning: %+v", iss)
				}
			})
		}
	}
}

func memTreeWith(inv string) memTree {
	m := goodTree()
	m["inventory/hosts.yml"] = inv
	return m
}

func TestInfraHubKeysExceptTheReleaseAreRefusedInHostVars(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		vars string
		bad  bool
	}{
		{"infra_hub_release: v1\n", false},
		{"infra_hub_url: x\n", true},
		{"INFRA_HUB_Token: x\n", true},
		{"infra_hub_: x\n", true},
		{"infra_hub_release_x: x\n", true},
		{"infra_hubx: x\n", false},
	} {
		m := goodTree()
		m["inventory/host_vars/b.yaml"] = c.vars
		got := codes(Validate(m, DefaultRules(), nil))
		if c.bad != (len(got) == 1 && got[0] == "vars.infra_key") || (!c.bad && len(got) != 0) {
			t.Errorf("%q: %v", c.vars, got)
		}
	}
	// and in a host entry of the inventory
	if got := codes(Validate(memTreeWith(invWithVars("hosts.h mapping", "infra_hub_release: v1")), DefaultRules(), nil)); len(got) != 0 {
		t.Errorf("the release pin is allowed: %v", got)
	}
}

func TestAddingAHostToAGroupWithSwitchVariablesIsRefused(t *testing.T) {
	t.Parallel()
	for name, files := range map[string]map[string]string{
		"file":                      {"inventory/group_vars/derp.yml": "ntp: x\nInfra_Console: {}\n"},
		"yaml extension":            {"inventory/group_vars/derp.yaml": "infra_agent_mode: verify\n"},
		"directory":                 {"inventory/group_vars/derp/main.yml": "x: 1\n", "inventory/group_vars/derp/b.yaml": "infra_console_hub: x\n"},
		"infra_ssh_":                {"inventory/group_vars/derp.yml": "infra_ssh_admin_keys: []\n"},
		"infra_ssh_ nested is text": {"inventory/group_vars/derp.yml": "x:\n  infra_ssh_admin_keys: []\n"},
		"nested is text":            {"inventory/group_vars/derp.yml": "x:\n  infra_console: 1\n"},
		"other group":               {"inventory/group_vars/other.yml": "infra_console: {}\n"},
		"no such prefix":            {"inventory/group_vars/derp.yml": "infra_hub_release: v1\n"},
		"directory empty":           {},
	} {
		bad := name == "file" || name == "yaml extension" || name == "directory" || name == "infra_ssh_"
		before := goodTree()
		after := goodTree()
		for k, v := range files {
			before[k], after[k] = v, v
		}
		// the member is added by the edit: b joins derp
		after["inventory/hosts.yml"] = strings.Replace(goodInv, "    derp:\n      hosts:\n        a:\n", "    derp:\n      hosts:\n        a:\n        b:\n", 1)
		iss := newIssues(Validate(before, DefaultRules(), nil), Validate(after, DefaultRules(), nil))
		b := blocking(iss, false)
		if bad && (len(b) != 1 || b[0].Code != "inventory.switch_group" || b[0].Params["host"] != "b" || b[0].Params["group"] != "derp") {
			t.Errorf("%s: %+v", name, iss)
		}
		if !bad && len(iss) != 0 {
			t.Errorf("%s: %+v", name, iss)
		}
		// a member that was already there is only a warning
		if bad {
			iss = newIssues(Validate(after, DefaultRules(), nil), Validate(after, DefaultRules(), nil))
			// (infra_ssh_* in a group_vars file other than all.yml is one more finding, ssh.location)
			var sw []Issue
			for _, i := range iss {
				if i.Code == "inventory.switch_group" {
					sw = append(sw, i)
				}
			}
			if len(sw) != 2 || len(blocking(iss, false)) != 0 {
				t.Errorf("%s existing: %+v", name, iss)
			}
		}
	}
}

func TestRevertThatBringsAVariableBackIsRefused(t *testing.T) {
	t.Parallel()
	for _, where := range []string{"all.vars", "children.g.vars", "hosts.h mapping"} {
		for _, k := range invVarKinds[:6] {
			w := newWFix(t, true)
			// an outside commit adds the variable (a warning for later edits) and a second one removes it
			w.upstream(t, "outside", map[string]string{"inventory/hosts.yml": invWithVars(where, k.vars)})
			w.upstream(t, "removed", map[string]string{"inventory/hosts.yml": wInv})
			if err := w.repo.Refresh(context.Background()); err != nil {
				t.Fatal(err)
			}
			head := w.log(t, "%H")
			for _, preview := range []bool{true, false} {
				out, err := w.repo.Revert(context.Background(), head, alice, preview)
				var ve *ValidationError
				switch {
				case preview && err == nil && out.Blocked:
				case !preview && errors.As(err, &ve):
				default:
					t.Fatalf("%s/%s preview=%v: %v %+v", where, k.name, preview, err, out)
				}
			}
			if w.log(t, "%H") != head {
				t.Fatalf("%s/%s: nothing may be committed", where, k.name)
			}
		}
	}
}

// Editing the groups of an inventory that already carries a host variable such
// as ansible_host is not blocked by it: only what the edit adds is.
func TestEditingMembershipKeepsOlderInventoryVariablesAsWarnings(t *testing.T) {
	t.Parallel()
	w := newWFix(t, true)
	out, err := w.repo.Apply(context.Background(), Edit{Scope: "inventory/hosts", Action: "groups", Who: alice,
		Files: []FileEdit{{Path: inventoryFile, Base: w.baseOf(inventoryFile), Make: func(old []byte) ([]byte, error) {
			return SetMembership(old, []MembershipChange{{"b", "derp", true}})
		}}}}, false)
	if err != nil {
		t.Fatal(err)
	}
	var warn bool
	for _, i := range out.Issues {
		if i.Code == "vars.ansible_key" {
			warn = i.Severity == SevWarning
		}
	}
	if out.Commit == "" || !warn {
		t.Fatalf("%+v", out)
	}
	// but a new variable in the same file is refused
	e := w.rawEdit(inventoryFile, strings.Replace(wInv, "        b:\n    infra_agent", "        b:\n          infra_console: {}\n    infra_agent", 1))
	var ve *ValidationError
	if _, err := w.repo.Apply(context.Background(), e, false); !errors.As(err, &ve) {
		t.Fatalf("%v", err)
	}
}

func TestMembershipEditIntoASwitchGroupIsRefusedOnWrite(t *testing.T) {
	t.Parallel()
	w := newWFix(t, true)
	w.upstream(t, "switch group", map[string]string{"inventory/group_vars/derp.yml": "infra_console: {}\n"})
	if err := w.repo.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	head := w.log(t, "%H")
	e := Edit{Scope: "inventory/hosts", Action: "groups", Who: alice,
		Files: []FileEdit{{Path: inventoryFile, Base: w.baseOf(inventoryFile), Make: func(old []byte) ([]byte, error) {
			return SetMembership(old, []MembershipChange{{"b", "derp", true}})
		}}}}
	var ve *ValidationError
	if _, err := w.repo.Apply(context.Background(), e, false); !errors.As(err, &ve) || ve.Issues[0].Code != "inventory.switch_group" {
		t.Fatalf("%v", err)
	}
	if w.log(t, "%H") != head {
		t.Fatal("nothing may be committed")
	}
}

// A key committed outside Rackbook is a warning for an edit that does not write
// its file, and an error for an edit that does (the result of an edit must pass
// every check), unless the edit removes it.
func TestInfraKeyCommittedOutsideThroughTheEditPath(t *testing.T) {
	t.Parallel()
	w := newWFix(t, true)
	b := "inventory/host_vars/b.yml"
	w.upstream(t, "outside", map[string]string{b: "ip: 100.64.0.2\ninfra_agent_mode: verify\n"})
	if err := w.repo.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	var ve *ValidationError
	// the edit rewrites the file and keeps the key: refused
	if out, err := w.repo.Apply(ctx, w.rawEdit(b, "ip: 100.64.0.3\ninfra_agent_mode: verify\n"), true); err != nil || !out.Blocked {
		t.Fatalf("%v %+v", err, out)
	}
	if _, err := w.repo.Apply(ctx, w.rawEdit(b, "ip: 100.64.0.3\ninfra_agent_mode: verify\n"), false); !errors.As(err, &ve) {
		t.Fatalf("%v", err)
	}
	// the edit rewrites the file and adds another: refused
	if _, err := w.repo.Apply(ctx, w.rawEdit(b, "ip: 100.64.0.2\ninfra_console: {}\n"), false); !errors.As(err, &ve) {
		t.Fatalf("%v", err)
	}
	// the edit does not write the file: the old key is a warning
	out, err := w.repo.Apply(ctx, w.rawEdit(aPath, wVarsA+"n: 1\n"), false)
	if err != nil || out.Commit == "" {
		t.Fatalf("%v %+v", err, out)
	}
	var warn bool
	for _, i := range out.Issues {
		if i.Code == "vars.infra_key" {
			warn = i.Severity == SevWarning && i.File == b
		}
	}
	if !warn {
		t.Fatalf("%+v", out.Issues)
	}
	// the edit removes it: accepted
	if _, err := w.repo.Apply(ctx, w.rawEdit(b, "ip: 100.64.0.2\n"), false); err != nil {
		t.Fatal(err)
	}
}

// switchIssues validates a tree with the given inventory and extra files and
// returns the inventory.switch_group issues as "host@group" strings.
func switchIssues(t *testing.T, inv string, files map[string]string) []string {
	t.Helper()
	tr := goodTree()
	tr["inventory/hosts.yml"] = inv
	for k, v := range files {
		tr[k] = v
	}
	var out []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, i := range Validate(tr, DefaultRules(), nil) {
			if i.Code == "inventory.switch_group" {
				out = append(out, i.Params["host"]+"@"+i.Params["group"])
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Validate does not return")
	}
	sort.Strings(out)
	return out
}

const nestedInv = `all:
  children:
    managed:
      hosts:
        a:
        b:
    infra_agent:
      hosts:
        a:
        b:
    parent:
      children:
        mid:
          children:
            leaf:
              hosts:
                b:
          hosts:
            a:
`

func TestSwitchGroupFollowsChildren(t *testing.T) {
	t.Parallel()
	bad := map[string]string{"inventory/group_vars/parent.yml": "infra_console: {}\n"}
	// two levels, the children defined inline: every host below parent is refused
	if got := switchIssues(t, nestedInv, bad); !reflect.DeepEqual(got, []string{"a@parent", "b@parent"}) {
		t.Errorf("inline: %v", got)
	}
	// the same with top-level groups listed as children of the parent
	top := `all:
  children:
    managed: {hosts: {a: , b: }}
    infra_agent: {hosts: {a: , b: }}
    parent:
      children:
        mid: {}
    mid:
      children:
        leaf: {}
    leaf:
      hosts:
        b:
`
	if got := switchIssues(t, top, bad); !reflect.DeepEqual(got, []string{"b@parent"}) {
		t.Errorf("top level children: %v", got)
	}
	// the key sits on the middle group: only its descendants, not the parent's own hosts
	mid := map[string]string{"inventory/group_vars/mid.yml": "infra_agent_mode: verify\n"}
	if got := switchIssues(t, nestedInv, mid); !reflect.DeepEqual(got, []string{"a@mid", "b@mid"}) {
		t.Errorf("middle: %v", got)
	}
	// a clean group with clean children, and a key on a group nobody joins
	if got := switchIssues(t, nestedInv, map[string]string{"inventory/group_vars/parent.yml": "ntp: x\n", "inventory/group_vars/leaf.yml": "x: 1\n"}); len(got) != 0 {
		t.Errorf("clean: %v", got)
	}
	if got := switchIssues(t, nestedInv, map[string]string{"inventory/group_vars/leaf.yml": "infra_ssh_admin_keys: []\n"}); !reflect.DeepEqual(got, []string{"b@leaf"}) {
		t.Errorf("leaf: %v", got)
	}
}

func TestSwitchGroupChildrenCycle(t *testing.T) {
	t.Parallel()
	inv := `all:
  children:
    managed: {hosts: {a: , b: }}
    infra_agent: {hosts: {a: , b: }}
    p:
      hosts:
        a:
      children:
        q: {}
    q:
      hosts:
        b:
      children:
        p: {}
        q: {}
`
	got := switchIssues(t, inv, map[string]string{"inventory/group_vars/p.yml": "infra_console: 1\n"})
	if !reflect.DeepEqual(got, []string{"a@p", "b@p"}) {
		t.Errorf("cycle: %v", got)
	}
}

func TestSwitchGroupVarsFileNames(t *testing.T) {
	t.Parallel()
	const key = "infra_console: {}\n"
	for name, c := range map[string]struct {
		file string
		bad  bool
	}{
		"extensionless":         {"inventory/group_vars/derp", true},
		"json":                  {"inventory/group_vars/derp.json", true},
		"dir json":              {"inventory/group_vars/derp/x.json", true},
		"dir extensionless":     {"inventory/group_vars/derp/main", true},
		"dir yml":               {"inventory/group_vars/derp/x.yml", true},
		"dir hidden":            {"inventory/group_vars/derp/.x.yml", false},
		"dir backup tilde":      {"inventory/group_vars/derp/x.yml~", false},
		"dir swap":              {"inventory/group_vars/derp/.x.yml.swp", false},
		"dir other extension":   {"inventory/group_vars/derp/x.yml.bak", false},
		"dir txt":               {"inventory/group_vars/derp/x.txt", false},
		"file with other ext":   {"inventory/group_vars/derp.yml.bak", false},
		"file json upper ext":   {"inventory/group_vars/derp.JSON", false},
		"file other group json": {"inventory/group_vars/derp2.json", false},
	} {
		content := key
		if strings.HasSuffix(c.file, ".json") {
			content = `{"infra_console": {}}`
		}
		got := switchIssues(t, goodInvWithDerpB, map[string]string{c.file: content})
		if c.bad != (len(got) == 2) || (!c.bad && len(got) != 0) {
			t.Errorf("%s: bad=%v got %v", name, c.bad, got)
		}
	}
}

const goodInvWithDerpB = `all:
  children:
    managed:
      hosts:
        a:
        b:
    infra_agent:
      hosts:
        a:
        b:
    derp:
      hosts:
        a:
        b:
`

func inventoryShapeIssues(inv string) []Issue {
	tr := goodTree()
	tr["inventory/hosts.yml"] = inv
	var out []Issue
	for _, i := range Validate(tr, DefaultRules(), nil) {
		if i.Code == "inventory.shape" {
			out = append(out, i)
		}
	}
	return out
}

func TestInventoryChildrenAndHostsMustBeMappings(t *testing.T) {
	t.Parallel()
	head := "all:\n  children:\n    managed: {hosts: {a: , b: }}\n    infra_agent: {hosts: {a: , b: }}\n"
	for name, inv := range map[string]string{
		"children string":        head + "    parent:\n      children: leaf\n",
		"children list":          head + "    parent:\n      children: [leaf]\n",
		"inline children string": head + "    parent:\n      children:\n        mid:\n          children: leaf\n",
		"inline hosts string":    head + "    parent:\n      children:\n        mid:\n          hosts: b\n",
		"inline group scalar":    head + "    parent:\n      children:\n        mid: x\n",
		"inline host entry":      head + "    parent:\n      children:\n        mid:\n          hosts:\n            b: 1\n",
	} {
		if len(inventoryShapeIssues(inv)) == 0 {
			t.Errorf("%s: no inventory.shape issue", name)
		}
	}
	// empty values stay fine
	if iss := inventoryShapeIssues(head + "    parent:\n      children:\n        mid:\n          hosts:\n          children:\n"); len(iss) != 0 {
		t.Errorf("empty values: %+v", iss)
	}
}

func TestInventoryNestingDepthIsBounded(t *testing.T) {
	t.Parallel()
	nest := func(n int) string {
		var b strings.Builder
		b.WriteString("all:\n  children:\n    managed: {hosts: {a: , b: }}\n    infra_agent: {hosts: {a: , b: }}\n    g0:\n")
		for i := 1; i <= n; i++ {
			ind := strings.Repeat(" ", 6+4*(i-1))
			b.WriteString(ind + "children:\n" + ind + "  g" + strconv.Itoa(i) + ":\n")
		}
		return b.String()
	}
	if iss := inventoryShapeIssues(nest(10)); len(iss) != 0 {
		t.Errorf("shallow: %+v", iss)
	}
	if iss := inventoryShapeIssues(nest(80)); len(iss) == 0 {
		t.Error("80 levels: no inventory.shape issue")
	}
}

func TestSwitchGroupVarsThatCannotBeReadCount(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		files map[string]string
		bad   bool
	}{
		"subdirectory":  {map[string]string{"inventory/group_vars/derp/sub/x.yml": "infra_console: 1\n"}, true},
		"vault":         {map[string]string{"inventory/group_vars/derp.yml": "$ANSIBLE_VAULT;1.1;AES256\n6162\n"}, true},
		"vault in dir":  {map[string]string{"inventory/group_vars/derp/v.yml": "$ANSIBLE_VAULT;1.1;AES256\n6162\n"}, true},
		"unparseable":   {map[string]string{"inventory/group_vars/derp.yml": "a: [\n"}, true},
		"list":          {map[string]string{"inventory/group_vars/derp.yml": "- infra_console\n"}, true},
		"merge key":     {map[string]string{"inventory/group_vars/derp.yml": "x: &x {infra_console: 1}\n<<: *x\n"}, true},
		"empty":         {map[string]string{"inventory/group_vars/derp.yml": ""}, false},
		"plain mapping": {map[string]string{"inventory/group_vars/derp.yml": "ntp: x\n"}, false},
	} {
		got := switchIssues(t, goodInvWithDerpB, c.files)
		if c.bad != (len(got) == 2) || (!c.bad && len(got) != 0) {
			t.Errorf("%s: bad=%v got %v", name, c.bad, got)
		}
	}
}

func TestSwitchGroupIssueNamesTheGroupTheHostIsIn(t *testing.T) {
	t.Parallel()
	tr := goodTree()
	tr["inventory/hosts.yml"] = nestedInv
	tr["inventory/group_vars/parent.yml"] = "infra_console: {}\n"
	seen := map[string]Issue{}
	for _, i := range Validate(tr, DefaultRules(), nil) {
		if i.Code == "inventory.switch_group" {
			seen[i.Params["host"]] = i
		}
	}
	if i := seen["b"]; i.Params["group"] != "parent" || i.Params["in"] != "leaf" || !strings.Contains(i.Message, "b is in leaf, a child of parent") {
		t.Errorf("b: %+v", i)
	}
	if i := seen["a"]; i.Params["group"] != "parent" || i.Params["in"] != "mid" {
		t.Errorf("a: %+v", i)
	}
	// directly in the group: the same wording as before
	tr = goodTree()
	tr["inventory/group_vars/derp.yml"] = "infra_console: {}\n"
	for _, i := range Validate(tr, DefaultRules(), nil) {
		if i.Code == "inventory.switch_group" && (i.Params["in"] != "derp" || strings.Contains(i.Message, "child of")) {
			t.Errorf("direct: %+v", i)
		}
	}
}

func TestSwitchGroupUngrouped(t *testing.T) {
	t.Parallel()
	inv := "all:\n  hosts:\n    c:\n    a:\n  children:\n    managed: {hosts: {a: , b: }}\n    infra_agent: {hosts: {a: , b: }}\n"
	got := switchIssues(t, inv, map[string]string{"inventory/group_vars/ungrouped.yml": "infra_agent_mode: verify\n"})
	if !reflect.DeepEqual(got, []string{"c@ungrouped"}) {
		t.Errorf("ungrouped: %v", got)
	}
	if got := switchIssues(t, inv, map[string]string{"inventory/group_vars/ungrouped.yml": "x: 1\n"}); len(got) != 0 {
		t.Errorf("clean: %v", got)
	}
}

// onDisk writes the files (a value starting with "->" is a symlink to that target,
// "dir" is an empty directory) and returns the work tree over them.
func onDisk(t *testing.T, files map[string]string) Tree {
	t.Helper()
	root := t.TempDir()
	for rel, c := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		var err error
		switch {
		case c == "dir":
			err = os.MkdirAll(p, 0o755)
		case strings.HasPrefix(c, "->"):
			err = os.Symlink(c[2:], p)
		default:
			err = os.WriteFile(p, []byte(c), 0o644)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return dirTree{&Repo{o: Options{Dir: root}}}
}

func TestSwitchGroupSymlinksAndDirectoriesOnDisk(t *testing.T) {
	t.Parallel()
	const g = "inventory/group_vars/derp"
	for name, c := range map[string]struct {
		files map[string]string
		bad   bool
	}{
		"symlink .yml":            {map[string]string{g + ".yml": "->/etc/hostname"}, true},
		"symlink .yaml":           {map[string]string{g + ".yaml": "->all.yml"}, true},
		"symlink .json":           {map[string]string{g + ".json": "->all.yml"}, true},
		"symlink bare":            {map[string]string{g: "->all.yml"}, true},
		"directory named .yml":    {map[string]string{g + ".yml": "dir"}, true},
		"plain directory form":    {map[string]string{g + "/x.yml": "ntp: 1\n"}, false},
		"subdirectory":            {map[string]string{g + "/sub": "dir"}, true},
		"hidden subdirectory":     {map[string]string{g + "/.git": "dir"}, false},
		"subdirectory with ext":   {map[string]string{g + "/sub.d": "dir"}, false},
		"backup subdirectory":     {map[string]string{g + "/sub~": "dir"}, false},
		"symlink in dir .yml":     {map[string]string{g + "/x.yml": "->../all.yml"}, true},
		"symlink in dir bare":     {map[string]string{g + "/x": "->../all.yml"}, true},
		"symlink in dir .txt":     {map[string]string{g + "/x.txt": "->../all.yml"}, false},
		"hidden symlink in dir":   {map[string]string{g + "/.x.yml": "->../all.yml"}, false},
		"backup symlink in dir":   {map[string]string{g + "/x.yml~": "->../all.yml"}, false},
		"no group_vars for group": {map[string]string{"inventory/group_vars/all.yml": "ntp: 1\n"}, false},
	} {
		if got := switchKeyIn(onDisk(t, c.files), "derp"); got != c.bad {
			t.Errorf("%s: got %v want %v", name, got, c.bad)
		}
		// the same through an overlay over the work tree
		if got := switchKeyIn(overlay{onDisk(t, c.files), map[string][]byte{}}, "derp"); got != c.bad {
			t.Errorf("%s (overlay): got %v want %v", name, got, c.bad)
		}
	}
	// an overlay file in a subdirectory, and one that removes nothing
	o := overlay{memTree{}, map[string][]byte{g + "/sub/x.yml": []byte("a: 1\n")}}
	if !switchKeyIn(o, "derp") {
		t.Error("overlay subdirectory")
	}
	o = overlay{memTree{}, map[string][]byte{g + "/.hidden/x.yml": []byte("a: 1\n")}}
	if switchKeyIn(o, "derp") {
		t.Error("overlay hidden subdirectory")
	}
}

// listOnly is a Tree that cannot tell what is not a regular file.
type listOnly struct{ m memTree }

func (l listOnly) Read(rel string) ([]byte, bool) { return l.m.Read(rel) }
func (l listOnly) List(dir string) []string       { return l.m.List(dir) }

func TestSwitchKeyRefusesATreeThatCannotProbe(t *testing.T) {
	t.Parallel()
	if !switchKeyIn(listOnly{memTree{}}, "derp") {
		t.Error("a tree without Kind and HasOddEntries must be refused")
	}
}

func TestInventoryShapeReasons(t *testing.T) {
	t.Parallel()
	head := "all:\n  children:\n    managed: {hosts: {a: , b: }}\n    infra_agent: {hosts: {a: , b: }}\n"
	for want, inv := range map[string]string{
		"children_not_mapping": head + "    parent:\n      children: leaf\n",
		"group_not_mapping":    head + "    parent:\n      children:\n        mid: x\n",
		"hosts_not_mapping":    head + "    parent:\n      children:\n        mid:\n          hosts: b\n",
		"host_entry":           head + "    parent:\n      children:\n        mid:\n          hosts:\n            b: 1\n",
	} {
		iss := inventoryShapeIssues(inv)
		if len(iss) == 0 || iss[0].Params["reason"] != want {
			t.Errorf("%s: %+v", want, iss)
		}
	}
}

func TestSwitchGroupVarsThatCannotBeReadHere(t *testing.T) {
	t.Parallel()
	big := "ntp: x\n" + strings.Repeat("# padding\n", (maxFile/10)+10)
	for name, files := range map[string]map[string]string{
		"file over the size limit":     {"inventory/group_vars/derp.yml": big},
		"dir file over the size limit": {"inventory/group_vars/derp/x.yml": big},
		"extensionless over the limit": {"inventory/group_vars/derp": big},
		"file outside the clone":       {"inventory/group_vars/derp/x.yml": "->/etc/hostname"},
	} {
		if !switchKeyIn(onDisk(t, files), "derp") {
			t.Errorf("%s: not refused", name)
		}
	}
	if switchKeyIn(onDisk(t, map[string]string{"inventory/group_vars/derp.yml": "ntp: x\n"}), "derp") {
		t.Error("a small clean file is refused")
	}
	// a removed file is not there
	o := overlay{memTree{"inventory/group_vars/derp.yml": "infra_console: 1\n"}, map[string][]byte{"inventory/group_vars/derp.yml": nil}}
	if switchKeyIn(o, "derp") {
		t.Error("removed file still counts")
	}
}

func TestOverlayOverATreeThatCannotProbeFailsClosed(t *testing.T) {
	t.Parallel()
	o := overlay{listOnly{memTree{}}, map[string][]byte{}}
	if o.Kind("inventory/group_vars/derp.yml") != entryOther || !o.HasOddEntries("inventory/group_vars/derp") || !switchKeyIn(o, "derp") {
		t.Error("overlay over a plain tree must fail closed")
	}
}
