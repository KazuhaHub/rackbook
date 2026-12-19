package api_test

import (
	"fmt"
	"strings"
	"testing"
)

// One fresh check, fixed in code, for everything that can make someone root or act as root: the same answer for every sign-in method,
// each told how to renew it, and none of it for a credential.

const modulesYML = accountsYML + `
modules:
  notify:
    token: notify-read
`

// the routes of the auth block and of accepting a rewritten history, with a body that would be valid or at least reach the handler
var rootRoutes = []route{
	{"POST", "/api/admin/roles"},
	{"POST", "/api/admin/signin"},
	{"POST", "/api/admin/accounts"},
	{"POST", "/api/admin/accept-remote"},
}

func isFreshError(m map[string]any) bool {
	s, _ := m["error"].(string)
	return strings.HasPrefix(s, "fresh_signin")
}

func TestFreshSignInGatesEveryRootPathForEveryMethod(t *testing.T) {
	t.Parallel()
	e := newAccountsEnv(t, rolesOpts{})
	body := func(r route) any {
		if r.path == "/api/admin/accept-remote" {
			return map[string]any{"commit": "0000000000000000000000000000000000000000"}
		}
		return bodyFor(r)
	}
	head := sh(t, e.server, "rev-parse", "HEAD")
	for _, c := range []struct {
		name         string
		who          map[string]string
		method, path string
	}{
		{"single sign-on", as(adminU), "sso", "/auth/oidc/start?fresh=1"},
		{"a passkey", hdrPlus(as(adminU), "X-Method", "passkey"), "passkey", "/auth/passkey/fresh"},
		{"a local account", local("alice"), "local", "/auth/local/reauth"},
	} {
		for _, r := range rootRoutes {
			// no fresh sign-in at all, and one that is a second too old
			for _, age := range []string{"none", "43201"} {
				code, m, _ := e.do(t, r.method, r.path, body(r), hdrPlus(c.who, "X-Fresh-Age", age))
				if code != 403 || m["error"] != "fresh_signin_required" || m["method"] != c.method || !strings.HasPrefix(fmt.Sprint(m["signin"]), c.path) || m["maxAgeSeconds"] != float64(43200) {
					t.Errorf("%s, %s %s, fresh age %s: %d %v", c.name, r.method, r.path, age, code, m)
				}
			}
			// a fresh sign-in gets past the gate (what the handler answers after it is its own business)
			for _, age := range []string{"0", "600"} {
				if code, m, _ := e.do(t, r.method, r.path, body(r), hdrPlus(c.who, "X-Fresh-Age", age)); isFreshError(m) {
					t.Errorf("%s, %s %s, fresh age %s: still asked: %d %v", c.name, r.method, r.path, age, code, m)
				}
			}
		}
	}
	// a local account with no second factor can never be fresh, and is told there is nothing to renew
	for _, r := range rootRoutes {
		code, m, _ := e.do(t, r.method, r.path, body(r), hdrPlus(local("alice"), "X-No-Second-Factor", "1"))
		if code != 403 || m["error"] != "fresh_signin_unavailable" || m["reason"] != "no_second_factor" || m["signin"] != nil {
			t.Errorf("%s %s: %d %v", r.method, r.path, code, m)
		}
	}
	// a token, an OAuth grant and MCPHub, whatever role they carry, are refused as not a person's session
	for _, bearer := range []string{"token", "oauth", "mcphub"} {
		for _, r := range rootRoutes {
			if code, m, _ := e.do(t, r.method, r.path, body(r), map[string]string{"Authorization": "Bearer " + bearer}); code != 403 || m["error"] == "fresh_signin_required" {
				t.Errorf("%s: %s %s: %d %v", bearer, r.method, r.path, code, m)
			}
		}
	}
	if sh(t, e.server, "rev-parse", "HEAD") != head {
		t.Fatal("something was committed")
	}
}

// Accepting a rewritten history goes through when the person is fresh (it has nothing to accept here, which is its own answer).
func TestAcceptRemoteNeedsAFreshSignIn(t *testing.T) {
	t.Parallel()
	e := newAccountsEnv(t, rolesOpts{})
	req := map[string]any{"commit": "0000000000000000000000000000000000000000"}
	if code, m, _ := e.do(t, "POST", "/api/admin/accept-remote", req, hdrPlus(as(adminU), "X-Fresh-Age", "none")); code != 403 || m["error"] != "fresh_signin_required" {
		t.Fatalf("not fresh: %d %v", code, m)
	}
	if code, m, _ := e.do(t, "POST", "/api/admin/accept-remote", req, as(adminU)); code != 409 || m["error"] != "no_alert" {
		t.Fatalf("fresh: %d %v", code, m)
	}
	// an editor is refused by role before it is asked to sign in again
	if code, m, _ := e.do(t, "POST", "/api/admin/accept-remote", req, hdrPlus(as("tom@team.example.com"), "X-Fresh-Age", "none")); code != 403 || m["error"] != "forbidden" {
		t.Fatalf("editor: %d %v", code, m)
	}
}

// The settings of a module are edited by a person only, never by a token or a grant, and the edit reaches nothing but that module's
// own settings: the rest of rackbook.yml, the auth block above all, is as it was.
func TestModuleSettingsEditorIsHumanOnlyAndConfined(t *testing.T) {
	t.Parallel()
	e := newAccountsEnv(t, rolesOpts{yml: modulesYML})
	code, m, _ := e.do(t, "GET", "/api/modules/notify/settings", nil, as(adminU))
	if code != 200 {
		t.Fatalf("read: %d %v", code, m)
	}
	version, _ := m["version"].(string)
	put := map[string]any{"version": version, "settings": map[string]any{"timezone": "Asia/Shanghai"}}
	head := sh(t, e.server, "rev-parse", "HEAD")
	for _, bearer := range []string{"token", "oauth", "mcphub"} {
		if code, m, _ := e.do(t, "PUT", "/api/modules/notify/settings", put, map[string]string{"Authorization": "Bearer " + bearer}); code != 403 || m["error"] != "forbidden" {
			t.Errorf("%s: %d %v", bearer, code, m)
		}
		if code, m, _ := e.do(t, "POST", "/api/modules/notify/preview", put, map[string]string{"Authorization": "Bearer " + bearer}); code != 403 || m["error"] != "forbidden" {
			t.Errorf("%s preview: %d %v", bearer, code, m)
		}
	}
	if sh(t, e.server, "rev-parse", "HEAD") != head {
		t.Fatal("a credential changed the settings")
	}
	before := e.serverFile(t)
	if code, m, _ := e.do(t, "PUT", "/api/modules/notify/settings", put, as(adminU)); code != 200 || m["changed"] != true {
		t.Fatalf("a person: %d %v", code, m)
	}
	after := e.serverFile(t)
	if !strings.Contains(after, "timezone: Asia/Shanghai") {
		t.Fatalf("the setting was not written:\n%s", after)
	}
	// nothing but the module's settings moved: with them taken out, the two files are the same
	strip := func(s string) string {
		var out []string
		for _, l := range strings.Split(s, "\n") {
			if !strings.Contains(l, "timezone:") && strings.TrimSpace(l) != "settings:" {
				out = append(out, l)
			}
		}
		return strings.Join(out, "\n")
	}
	if strip(before) != strip(after) {
		t.Fatalf("something besides the module's settings changed:\n--- before\n%s\n--- after\n%s", before, after)
	}
	if !strings.Contains(after, accountsYML[strings.Index(accountsYML, "auth:"):strings.Index(accountsYML, "auditors:")]) {
		t.Fatalf("the auth block changed:\n%s", after)
	}
}
