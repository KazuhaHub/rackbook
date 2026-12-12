package infraconsole

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// The table of docs/fleet/console.md, written out again: names, whether the action needs a confirmation, whether it can be
// cancelled and its timeout.
func TestCatalogMatchesTheSpecification(t *testing.T) {
	want := []struct {
		name        string
		confirm     bool
		cancellable bool
		timeout     time.Duration
	}{
		{"unit.status", false, true, 30 * time.Second},
		{"journal.tail", false, true, 30 * time.Second},
		{"apt.upgradable", false, true, 2 * time.Minute},
		{"unit.restart", false, true, 120 * time.Second},
		{"apt.update", false, true, 10 * time.Minute},
		{"apt.upgrade", true, false, 20 * time.Minute},
		{"packages.repair", true, false, 20 * time.Minute},
		{"system.reboot", true, false, 30 * time.Second},
	}
	got := Catalog()
	if len(got) != len(want) {
		t.Fatalf("%d actions", len(got))
	}
	for i, w := range want {
		a, ok := Lookup(w.name)
		if !ok || got[i] != a || a.Confirm != w.confirm || a.Cancellable != w.cancellable || a.Timeout() != w.timeout {
			t.Errorf("%s: %+v", w.name, a)
		}
	}
	if _, ok := Lookup("shell.exec"); ok {
		t.Error("an unknown action")
	}
	// the copy cannot change the catalog
	got[0].Name = "x"
	if Catalog()[0].Name != "unit.status" {
		t.Error("Catalog shares its slice")
	}
}

func TestValidateArgs(t *testing.T) {
	long := strings.Repeat("a", 199)
	for _, c := range []struct {
		action, args string
		want         string // the compact form, or "" for a refusal
	}{
		{"unit.status", `{"unit":"nginx.service"}`, `{"unit":"nginx.service"}`},
		{"unit.status", ` { "unit" : "ssh.socket" } `, `{"unit":"ssh.socket"}`},
		{"unit.status", `{"unit":"user@1000.service"}`, `{"unit":"user@1000.service"}`},
		{"unit.status", `{"unit":"a-b_c.d:e.timer"}`, `{"unit":"a-b_c.d:e.timer"}`},
		{"unit.status", `{"unit":"` + long + `.path"}`, `{"unit":"` + long + `.path"}`},
		{"unit.status", ``, ""},
		{"unit.status", `{}`, ""},
		{"unit.status", `{"unit":"-x.service"}`, ""},
		{"unit.status", `{"unit":"a\\b.service"}`, ""},
		{"unit.status", `{"unit":"nginx"}`, ""},
		{"unit.status", `{"unit":"nginx.conf"}`, ""},
		{"unit.status", `{"unit":"x.service","extra":1}`, ""},
		{"unit.status", `{"unit":"x.service"} {}`, ""},
		{"unit.status", `{"unit":5}`, ""},
		{"unit.status", `{"unit":"` + long + `aa.service"}`, ""},
		{"unit.restart", `{"unit":"nginx.service"}`, `{"unit":"nginx.service"}`},
		{"unit.restart", `{"unit":"nginx.socket"}`, ""},
		{"unit.restart", `{"unit":"nginx.timer"}`, ""},
		{"journal.tail", ``, `{}`},
		{"journal.tail", `null`, `{}`},
		{"journal.tail", `{"lines":200}`, `{"lines":200}`},
		{"journal.tail", `{"lines":1000,"unit":"sshd.service","priority":"err"}`, `{"lines":1000,"unit":"sshd.service","priority":"err"}`},
		{"journal.tail", `{"priority":"7"}`, `{"priority":"7"}`},
		{"journal.tail", `{"lines":0}`, ""},
		{"journal.tail", `{"lines":1001}`, ""},
		{"journal.tail", `{"lines":"5"}`, ""},
		{"journal.tail", `{"lines":2.5}`, ""},
		{"journal.tail", `{"priority":"8"}`, ""},
		{"journal.tail", `{"priority":"ERR"}`, ""},
		{"journal.tail", `{"unit":"x"}`, ""},
		{"apt.update", ``, `{}`},
		{"apt.update", `{}`, `{}`},
		{"apt.upgrade", `null`, `{}`},
		{"apt.upgrade", `{"yes":true}`, ""},
		{"packages.repair", `{}`, `{}`},
		{"system.reboot", `{"delay":5}`, ""},
		{"apt.upgradable", `[]`, ""},
		{"nope", `{}`, ""},
	} {
		got, err := ValidateArgs(c.action, json.RawMessage(c.args))
		if c.want == "" {
			if err == nil {
				t.Errorf("%s %s was accepted as %s", c.action, c.args, got)
			}
			continue
		}
		if err != nil || string(got) != c.want {
			t.Errorf("%s %s: %s, %v; want %s", c.action, c.args, got, err, c.want)
		}
	}
}
