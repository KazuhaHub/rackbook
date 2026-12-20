package api_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/api"
	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/testutil"
)

// /infra in the data repository (--infra-dir): the infra administrators are the admin role of
// auth.roles and the infra auditors are auth.auditors, read from the live rackbook.yml.

const oneListBlock = `
auth:
  roles:
    admin: [me@kazuha.org, d@kazuha.org, "local:ops", "local:nofa", "oidc:sub-9", "app-role:Infra.Admin"]
    editor: [editor@kazuha.org, "*@example.com"]
    viewer: ["*"]
  auditors: [aud@kazuha.org]
`

func newOneListEnv(t *testing.T, block string) *wEnv {
	t.Helper()
	dir := testutil.CopyExample(t)
	p := filepath.Join(dir, "rackbook.yml")
	b, _ := os.ReadFile(p)
	if err := os.WriteFile(p, append(b, block...), 0o644); err != nil {
		t.Fatal(err)
	}
	return newWEnvX(t, wExtra{dir: dir, local: activeLocal{"ops": true, "nofa": true}}, func(o *api.Options, io *api.InfraOptions) {
		io.Admins = nil
		io.Access = &auth.InfraAccess{OneList: true}
		io.Access.Bind(o.Auth)
	})
}

func (e *wEnv) setRoles(t *testing.T, block string) {
	t.Helper()
	p := filepath.Join(e.dir, "rackbook.yml")
	b, _ := os.ReadFile(p)
	i := strings.Index(string(b), "\nauth:\n")
	if i < 0 {
		t.Fatal("the test ledger has no auth block")
	}
	if err := os.WriteFile(p, append(b[:i], block...), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestInfraOneListAdminsAreTheAdminRole(t *testing.T) {
	t.Parallel()
	e := newOneListEnv(t, oneListBlock)
	vars := "/api/infra/hosts/alpha/vars"
	base := e.base(t, vars)
	preview := func(hdr map[string]string) (int, map[string]any) {
		code, body, _ := e.do(t, "POST", vars, map[string]any{"base": base, "content": wAlpha + "x: 1\n", "preview": true}, hdr)
		return code, body
	}
	admins := map[string]map[string]string{
		"single sign-on":             {"X-User": "me@kazuha.org"},
		"single sign-on, upper case": {"X-User": "D@Kazuha.org"},
		"passkey":                    {"X-User": "me@kazuha.org", "X-Method": auth.MethodPasskey},
		"local account":              {"X-User": "local:ops", "X-Method": auth.MethodLocal},
		"subject identity":           {"X-User": "oidc:sub-9"},
		"app role":                   {"X-User": "someone@else.org", "X-App-Roles": "Infra.Admin"},
	}
	for name, hdr := range admins {
		if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, hdr); code != 200 {
			t.Errorf("%s: read %d", name, code)
		}
		if code, body := preview(hdr); code != 200 {
			t.Errorf("%s: write %d %v", name, code, body)
		}
		if _, st, _ := e.do(t, "GET", "/api/infra/write", nil, hdr); st["enabled"] != true || st["fresh"] != true {
			t.Errorf("%s: state %v", name, st)
		}
	}
	denied := map[string]map[string]string{
		"editor":                        {"X-User": "editor@kazuha.org"},
		"editor by a wildcard":          {"X-User": "x@example.com"},
		"viewer":                        {"X-User": "viewer@kazuha.org"},
		"another person's local name":   {"X-User": "local:other", "X-Method": auth.MethodLocal},
		"a look-alike of a local admin": {"X-User": "local:ops"},
		"admin entry for an app role, but no claim": {"X-User": "someone@else.org", "X-App-Roles": "infra.admin"},
		"admin, API token":                          {"Authorization": "Bearer token"},
		"admin, OAuth token":                        {"Authorization": "Bearer oauth"},
		"admin, MCP token":                          {"Authorization": "Bearer mcphub"},
	}
	for name, hdr := range denied {
		if code, body, _ := e.do(t, "GET", "/api/infra/hosts", nil, hdr); code != http.StatusForbidden {
			t.Errorf("%s: read %d %v", name, code, body)
		}
		if code, body := preview(hdr); code != http.StatusForbidden {
			t.Errorf("%s: write %d %v", name, code, body)
		}
	}
	// an admin's token is refused for the writes the same way, and nothing was committed
	if e.remote(t, "%s") != "seed" {
		t.Fatal("a refused request committed something")
	}
	// the account page tells how: the entry kinds
	if _, st, _ := e.do(t, "GET", "/api/meta", nil, map[string]string{"X-User": "someone@else.org", "X-App-Roles": "Infra.Admin"}); st["user"].(map[string]any)["canInfraWrite"] != true {
		t.Errorf("meta: %v", st["user"])
	}
	// the role editor says infra is the admin list now
	if _, body, _ := e.do(t, "GET", "/api/admin/roles", nil, me); body["infraOneList"] != true {
		t.Errorf("roles: %v", body)
	}
}

func TestInfraOneListAuditorsAreAuthAuditors(t *testing.T) {
	t.Parallel()
	e := newOneListEnv(t, oneListBlock)
	vars := "/api/infra/hosts/alpha/vars"
	aud := map[string]string{"X-User": "aud@kazuha.org"}
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, aud); code != 200 {
		t.Fatalf("an auditor reads infra: %d", code)
	}
	// but changes nothing and sees no host_vars editor
	if code, _, _ := e.do(t, "POST", vars, map[string]any{"base": "x", "content": "x: 1\n", "preview": true}, aud); code != http.StatusForbidden {
		t.Errorf("an auditor writes: %d", code)
	}
	if code, _, _ := e.do(t, "GET", vars, nil, aud); code != http.StatusForbidden {
		t.Errorf("an auditor reads the editor's file: %d", code)
	}
	if _, st, _ := e.do(t, "GET", "/api/infra/write", nil, aud); st["auditor"] != true || st["enabled"] != false {
		t.Errorf("state: %v", st)
	}
	// an auditor's token is not an auditor
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, map[string]string{"X-User": "aud@kazuha.org", "X-Method": auth.MethodCloudflareAccess}); code != http.StatusForbidden {
		t.Errorf("another method: %d", code)
	}
}

func TestInfraOneListLocalAdminWithoutASecondFactor(t *testing.T) {
	t.Parallel()
	e := newOneListEnv(t, oneListBlock)
	vars := "/api/infra/hosts/alpha/vars"
	base := e.base(t, vars)
	noFactor := map[string]string{"X-User": "local:nofa", "X-Method": auth.MethodLocal, "X-No-Second-Factor": "1"}
	// it may read, like any admin whose sign-in is not fresh
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, noFactor); code != 200 {
		t.Fatalf("read: %d", code)
	}
	// but it cannot write (a preview is a write path) and the page gets the reason
	for _, preview := range []bool{true, false} {
		code, body, _ := e.do(t, "POST", vars, map[string]any{"base": base, "content": wAlpha + "x: 1\n", "preview": preview}, noFactor)
		if code != http.StatusForbidden || body["error"] != "fresh_signin_unavailable" || body["reason"] != "no_second_factor" || body["signin"] != nil {
			t.Errorf("preview=%v: %d %v", preview, code, body)
		}
	}
	code, body, _ := e.do(t, "POST", "/api/infra/groups", map[string]any{"groups": map[string]any{}}, noFactor)
	if code != http.StatusForbidden || body["reason"] != "no_second_factor" {
		t.Errorf("groups: %d %v", code, body)
	}
	if _, st, _ := e.do(t, "GET", "/api/infra/write", nil, noFactor); st["fresh"] != false || st["reason"] != "no_second_factor" || st["method"] != nil || st["signin"] != nil {
		t.Errorf("state: %v", st)
	}
	// with a second factor the same account is fresh and may write
	withFactor := map[string]string{"X-User": "local:nofa", "X-Method": auth.MethodLocal}
	if code, body, _ := e.do(t, "POST", vars, map[string]any{"base": base, "content": wAlpha + "x: 1\n", "preview": true}, withFactor); code != 200 {
		t.Errorf("with a second factor: %d %v", code, body)
	}
	if e.remote(t, "%s") != "seed" {
		t.Fatal("a refused request committed something")
	}
}

func TestInfraOneListFollowsTheLiveConfiguration(t *testing.T) {
	t.Parallel()
	e := newOneListEnv(t, oneListBlock)
	d := map[string]string{"X-User": "d@kazuha.org"}
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, d); code != 200 {
		t.Fatalf("before: %d", code)
	}
	// removed from admin in rackbook.yml: the next request is refused, with no restart
	e.setRoles(t, strings.Replace(oneListBlock, "d@kazuha.org, ", "", 1))
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, d); code != http.StatusForbidden {
		t.Fatalf("after removal from admin: %d", code)
	}
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, me); code != 200 {
		t.Fatalf("someone who stays: %d", code)
	}
	// made an auditor: reads again, cannot write
	e.setRoles(t, strings.Replace(strings.Replace(oneListBlock, "d@kazuha.org, ", "", 1), "auditors: [", "auditors: [d@kazuha.org, ", 1))
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, d); code != 200 {
		t.Fatalf("as an auditor: %d", code)
	}
	if _, st, _ := e.do(t, "GET", "/api/infra/write", nil, d); st["auditor"] != true {
		t.Fatalf("as an auditor: %v", st)
	}
	// an administrator added while the server runs is one at once
	e.setRoles(t, strings.Replace(oneListBlock, "d@kazuha.org, ", "d@kazuha.org, new@kazuha.org, ", 1))
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, map[string]string{"X-User": "new@kazuha.org"}); code != 200 {
		t.Fatalf("added: %d", code)
	}
}

func TestInfraOneListWithoutAnAdminListHasNoAdmins(t *testing.T) {
	t.Parallel()
	e := newOneListEnv(t, "\nauth:\n  roles:\n    editor: [\"*@kazuha.org\"]\n")
	for _, who := range []string{"me@kazuha.org", "d@kazuha.org"} {
		if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, map[string]string{"X-User": who}); code != http.StatusForbidden {
			t.Errorf("%s: %d", who, code)
		}
	}
}

func TestInfraOneListIsNotBoundNobodyGetsIn(t *testing.T) {
	t.Parallel()
	dir := testutil.CopyExample(t)
	p := filepath.Join(dir, "rackbook.yml")
	b, _ := os.ReadFile(p)
	if err := os.WriteFile(p, append(b, oneListBlock...), 0o644); err != nil {
		t.Fatal(err)
	}
	e := newWEnvX(t, wExtra{dir: dir}, func(o *api.Options, io *api.InfraOptions) {
		io.Admins = nil
		io.Access = &auth.InfraAccess{OneList: true} // never bound to the roles
	})
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, me); code != http.StatusForbidden {
		t.Fatalf("%d", code)
	}
}
