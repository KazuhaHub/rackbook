package ansiblerepo

import (
	"context"
	"errors"
	"strings"
	"testing"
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
			if len(iss) != 2 || len(blocking(iss, false)) != 0 {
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
