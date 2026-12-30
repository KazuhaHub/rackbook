package api_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/signinedit"
)

// auth.mcp as the last block, with a hand-written entry.
const signinMCPYML = signinYML + `  mcp:
    resource: https://ledger.example.com/mcp
    builtin_issuer:
      enabled: true   # our own server
`

func newMCPEnv(t *testing.T, o rolesOpts) *rolesEnv {
	t.Helper()
	fb := &fakeBackend{}
	o.signin = fb
	if o.yml == "" {
		o.yml = signinMCPYML
	}
	e := newRolesEnv(t, o)
	*fb = *newFakeBackend(e.log)
	return e
}

// switchBody turns the switch of the page as read in m.
func switchBody(m map[string]any, on bool) map[string]any {
	return signinBody(m["version"].(string), map[string]any{"mcp": map[string]any{"admins_direct": on}})
}

func TestSignInMCPSwitch(t *testing.T) {
	t.Parallel()
	w := &signinedit.Watcher{}
	e := newMCPEnv(t, rolesOpts{watch: w})
	w.Config, w.Record = e.store.Config, e.log.Record
	w.Poll()
	orig := e.serverFile(t)
	m := e.signinRead(t)
	if nested(settingsOf(m), "mcp", "admins_direct") != false || nested(m, "mcp", "enabled") != true || len(nested(m, "mcp", "otherDirectPush").([]any)) != 0 {
		t.Fatalf("%v %v", m["mcp"], settingsOf(m)["mcp"])
	}
	code, p, _ := e.do(t, "POST", "/api/admin/signin/preview", switchBody(m, true), as(adminU))
	if code != 200 || p["refusal"] != nil || !strings.Contains(p["diff"].(string), `+      - {roles: [admin], collections: ["*"]}`) || !slices.Equal(p["areas"].([]any), []any{"mcp"}) {
		t.Fatalf("%d %v", code, p)
	}
	if code, r, _ := e.do(t, "POST", "/api/admin/signin", switchBody(m, true), as(adminU)); code != 200 || r["changed"] != true || nested(r, "settings", "mcp", "admins_direct") != true {
		t.Fatalf("%d %v", code, r)
	}
	// the version read before the save is stale now
	if code, r, _ := e.do(t, "POST", "/api/admin/signin", switchBody(m, true), as(adminU)); code != 409 || r["error"] != "conflict" {
		t.Fatalf("%d %v", code, r)
	}
	// a client that does not send the field, with other settings or with an empty block, leaves the switch as it is
	for i, extra := range []map[string]any{{}, {"mcp": map[string]any{}}, {"mcp": nil}} {
		m = e.signinRead(t)
		max, settings := 4+i, map[string]any{"throttle": map[string]any{"max": 4 + i}}
		for k, v := range extra {
			settings[k] = v
		}
		code, r, _ := e.do(t, "POST", "/api/admin/signin", signinBody(m["version"].(string), settings), as(adminU))
		if code != 200 || nested(r, "settings", "mcp", "admins_direct") != true || nested(r, "settings", "throttle", "max") != float64(max) {
			t.Fatalf("%d %v", code, r)
		}
	}
	// off again: the file is as it was, but for the throttle
	m = e.signinRead(t)
	if code, r, _ := e.do(t, "POST", "/api/admin/signin", switchBody(m, false), as(adminU)); code != 200 || r["changed"] != true {
		t.Fatalf("%d %v", code, r)
	}
	if got := e.serverFile(t); strings.Replace(got, "max: 6", "max: 10", 1) != orig {
		t.Fatalf("on then off:\n%s", got)
	}
	// a change that arrives by a pull is audited, and listed when it is written by hand
	w.Poll()
	e.laptopEdit(t, func(s string) string {
		return s + "    direct_push:\n      - {roles: [editor], collections: [todo]}\n      - {roles: [admin], collections: [\"*\"]}\n"
	})
	w.Poll()
	var got []string
	e.log.EachEvent("", func(ev audit.Event, _ string) bool {
		if ev.Event == "settings_changed" && ev.Area == "mcp" {
			got = append(got, ev.Cause+" "+strings.Join(ev.Detail, ";"))
		}
		return true
	})
	want := []string{" auth.mcp.admins_direct: false → true", " auth.mcp.admins_direct: true → false", "config auth.mcp.admins_direct: false → true"}
	if !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
	m = e.signinRead(t)
	other := nested(m, "mcp", "otherDirectPush").([]any)
	if len(other) != 1 || nested(other[0].(map[string]any), "roles").([]any)[0] != "editor" || len(nested(other[0].(map[string]any), "users").([]any)) != 0 {
		t.Fatalf("%v", other)
	}
}

// The switch has the guards of the page: people only, a recent sign-in, and MCP must be on.
func TestSignInMCPSwitchGuards(t *testing.T) {
	t.Parallel()
	e := newMCPEnv(t, rolesOpts{})
	m := e.signinRead(t)
	orig := e.serverFile(t)
	// credentials with the admin role (testBearer): only the page's own guard refuses them
	for _, kind := range []string{"token", "oauth", "mcphub"} {
		hdr := map[string]string{"Authorization": "Bearer " + kind}
		if code, r, _ := e.do(t, "GET", "/api/meta", nil, hdr); code != 200 || nested(r, "user", "canAdmin") != true {
			t.Fatalf("%s is not an administrator elsewhere: %d %v", kind, code, r)
		}
		for _, path := range []string{"/api/admin/signin/preview", "/api/admin/signin"} {
			if code, r, _ := e.do(t, "POST", path, switchBody(m, true), hdr); code != 403 || r["error"] != "forbidden" {
				t.Errorf("%s %s: %d %v", kind, path, code, r)
			}
		}
	}
	if code, r, _ := e.do(t, "POST", "/api/admin/signin", switchBody(m, true), hdrPlus(as(adminU), "X-Fresh-Age", "none")); code != 403 || r["error"] != "fresh_signin_required" {
		t.Fatalf("%d %v", code, r)
	}
	if e.serverFile(t) != orig {
		t.Fatal("a refused save was written")
	}

	off, _ := newSignInEnv(t, rolesOpts{})
	om := off.signinRead(t)
	if nested(om, "mcp", "enabled") != false {
		t.Fatalf("%v", om["mcp"])
	}
	if code, r, _ := off.do(t, "POST", "/api/admin/signin", switchBody(om, true), as(adminU)); code != 422 || r["error"] != "mcp_disabled" || r["field"] != "mcp.admins_direct" {
		t.Fatalf("%d %v", code, r)
	}
}
