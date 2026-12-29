package api_test

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/api"
	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/gitstore"
	"github.com/kazuhahub/rackbook/internal/sshpropose"
	"github.com/kazuhahub/rackbook/internal/testutil"
)

// /infra in the data repository (--infra-dir): the infra administrators are the admin role of
// auth.roles and the infra auditors are auth.auditors, read from the live rackbook.yml.

const entraGroup = "0b4c1f6e-6f0e-4a3b-9d6a-1c2d3e4f5a6b"

const oneListBlock = `
auth:
  mode: oidc
  oidc: {issuer: "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0", client_id: abc, allowed_tenants: ["11111111-2222-3333-4444-555555555555"]}
  roles:
    admin: [me@kazuha.org, d@kazuha.org, "local:ops", "local:nofa", "oidc:sub-9", "group:` + entraGroup + `"]
    editor: [editor@kazuha.org, "*@example.com"]
    viewer: ["*"]
  auditors: [aud@kazuha.org, "local:audnofa"]
`

type oneListEnv struct {
	*wEnv
	yml    []byte // rackbook.yml without the auth block
	laptop string // a clone that pushes to the server's origin ("" without Git)
	store  *gitstore.Store
}

type oneListOpts struct {
	git  bool
	pins *auth.OIDCPins
	// proposals are the keys proposed over MCP (nil = none)
	proposals *sshpropose.Store
	// extra changes the environment before it is built (seed files, a SOPS reader, options of the store)
	extra func(x *wExtra)
}

func newOneListEnv(t *testing.T, block string, oo oneListOpts) *oneListEnv {
	t.Helper()
	dir := testutil.CopyExample(t)
	p := filepath.Join(dir, "rackbook.yml")
	base, _ := os.ReadFile(p)
	e := &oneListEnv{yml: base}
	if err := os.WriteFile(p, append(append([]byte{}, base...), block...), 0o644); err != nil {
		t.Fatal(err)
	}
	if oo.git {
		root := t.TempDir()
		bare, server := filepath.Join(root, "origin.git"), filepath.Join(root, "server")
		e.laptop = filepath.Join(root, "laptop")
		sh(t, root, "init", "--bare", "-b", "main", bare)
		sh(t, dir, "init", "-b", "main")
		sh(t, dir, "add", ".")
		sh(t, dir, "commit", "-m", "seed")
		sh(t, dir, "remote", "add", "origin", bare)
		sh(t, dir, "push", "origin", "main")
		sh(t, root, "clone", bare, server)
		sh(t, root, "clone", bare, e.laptop)
		dir = server
	}
	x := wExtra{dir: dir, local: activeLocal{"ops": true, "nofa": true, "audnofa": true}}
	x.store = func(so *gitstore.Options) { so.InfraDir = "infra" } // /infra is in the data repository: the store reads the lists of a broken file
	if oo.extra != nil {
		oo.extra(&x)
	}
	e.wEnv = newWEnvX(t, x, func(o *api.Options, io *api.InfraOptions) {
		io.Admins = nil
		io.Access = &auth.InfraAccess{OneList: true, Pins: oo.pins}
		io.Proposals = oo.proposals
		io.Access.Bind(o.Auth)
		e.store = o.Store
	})
	return e
}

// setRoles replaces the auth block of rackbook.yml. Without Git the server re-reads the file on every request; with Git it
// is a commit that the server takes in with its next pull.
func (e *oneListEnv) setRoles(t *testing.T, block string) {
	t.Helper()
	text := append(append([]byte{}, e.yml...), block...)
	if e.laptop == "" {
		if err := os.WriteFile(filepath.Join(e.dir, "rackbook.yml"), text, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	sh(t, e.laptop, "pull", "-q")
	if err := os.WriteFile(filepath.Join(e.laptop, "rackbook.yml"), text, 0o644); err != nil {
		t.Fatal(err)
	}
	sh(t, e.laptop, "commit", "-q", "-am", "roles")
	sh(t, e.laptop, "push", "-q", "origin", "main")
	_ = e.store.Pull(context.Background()) // a refused configuration is an error here, and the problem is on the store
}

func TestInfraOneListAdminsAreTheAdminRole(t *testing.T) {
	t.Parallel()
	e := newOneListEnv(t, oneListBlock, oneListOpts{})
	vars := "/api/infra/hosts/alpha/vars"
	base := e.wEnv.base(t, vars)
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
		"group by GUID":              {"X-User": "someone@else.org", "X-Groups": entraGroup},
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
		"another group":                 {"X-User": "someone@else.org", "X-Groups": "ops"},
		"admin, API token":              {"Authorization": "Bearer token"},
		"admin, OAuth token":            {"Authorization": "Bearer oauth"},
		"admin, MCP token":              {"Authorization": "Bearer mcphub"},
	}
	for name, hdr := range denied {
		if code, body, _ := e.do(t, "GET", "/api/infra/hosts", nil, hdr); code != http.StatusForbidden {
			t.Errorf("%s: read %d %v", name, code, body)
		}
		if code, body := preview(hdr); code != http.StatusForbidden {
			t.Errorf("%s: write %d %v", name, code, body)
		}
	}
	// nothing was committed
	if e.remote(t, "%s") != "seed" {
		t.Fatal("a refused request committed something")
	}
	// the account page tells the kind of entry
	if _, st, _ := e.do(t, "GET", "/api/meta", nil, map[string]string{"X-User": "someone@else.org", "X-Groups": entraGroup}); st["user"].(map[string]any)["canInfraWrite"] != true {
		t.Errorf("meta: %v", st["user"])
	}
	// the role editor says infra is the admin list now
	if _, body, _ := e.do(t, "GET", "/api/admin/roles", nil, me); body["infraOneList"] != true {
		t.Errorf("roles: %v", body)
	}
}

func TestInfraOneListAuditorsAreAuthAuditors(t *testing.T) {
	t.Parallel()
	e := newOneListEnv(t, oneListBlock, oneListOpts{})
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
	// an auditor's other kinds of credential are not an auditor
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, map[string]string{"X-User": "aud@kazuha.org", "X-Method": auth.MethodCloudflareAccess}); code != http.StatusForbidden {
		t.Errorf("another method: %d", code)
	}
}

// A local account named in the admin list (or auth.auditors) that has no second factor is not an infra administrator (or
// auditor) at all: it cannot read, write or reveal, and the API and the page say why.
func TestInfraOneListLocalWithoutASecondFactorIsNobody(t *testing.T) {
	t.Parallel()
	e := newOneListEnv(t, oneListBlock, oneListOpts{})
	vars := "/api/infra/hosts/alpha/vars"
	base := e.wEnv.base(t, vars)
	for _, who := range []string{"local:nofa", "local:audnofa"} {
		noFactor := map[string]string{"X-User": who, "X-Method": auth.MethodLocal, "X-No-Second-Factor": "1"}
		for _, req := range [][3]string{{"GET", "/api/infra/hosts", ""}, {"GET", "/api/infra/write", ""}, {"POST", vars, "preview"}, {"POST", vars, ""}, {"POST", "/api/infra/groups", ""}, {"POST", "/api/infra/hosts/alpha/secrets/reveal", ""}} {
			var body any
			if req[0] == "POST" {
				body = map[string]any{"base": base, "content": wAlpha + "x: 1\n", "preview": req[2] == "preview", "groups": map[string]any{}}
			}
			code, out, _ := e.do(t, req[0], req[1], body, noFactor)
			if code != http.StatusForbidden || out["error"] != "fresh_signin_unavailable" || out["reason"] != "no_second_factor" || out["signin"] != nil {
				t.Errorf("%s %s %s: %d %v", who, req[0], req[1], code, out)
			}
		}
		// the page learns why from /api/meta
		if _, m, _ := e.do(t, "GET", "/api/meta", nil, noFactor); m["user"].(map[string]any)["infraNoSecondFactor"] != true || m["user"].(map[string]any)["canInfra"] == true {
			t.Errorf("%s: meta %v", who, m["user"])
		}
	}
	// with a second factor the same accounts are what the lists say
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, map[string]string{"X-User": "local:nofa", "X-Method": auth.MethodLocal}); code != 200 {
		t.Errorf("an administrator with a second factor: %d", code)
	}
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, map[string]string{"X-User": "local:audnofa", "X-Method": auth.MethodLocal}); code != 200 {
		t.Errorf("an auditor with a second factor: %d", code)
	}
	// someone who is not listed gets the plain refusal, with no reason
	code, out, _ := e.do(t, "GET", "/api/infra/hosts", nil, map[string]string{"X-User": "local:other", "X-Method": auth.MethodLocal, "X-No-Second-Factor": "1"})
	if code != http.StatusForbidden || out["reason"] != nil {
		t.Errorf("not listed: %d %v", code, out)
	}
	if e.remote(t, "%s") != "seed" {
		t.Fatal("a refused request committed something")
	}
}

// Taking someone out of the admin list takes effect when the server has the new rackbook.yml: with Git, at its next pull.
func TestInfraOneListFollowsTheConfigurationAfterAPull(t *testing.T) {
	t.Parallel()
	e := newOneListEnv(t, oneListBlock, oneListOpts{git: true})
	d := map[string]string{"X-User": "d@kazuha.org"}
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, d); code != 200 {
		t.Fatalf("before: %d", code)
	}
	e.setRoles(t, strings.Replace(oneListBlock, "d@kazuha.org, ", "", 1))
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, d); code != http.StatusForbidden {
		t.Fatalf("after the pull that removed them from admin: %d", code)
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
	// an administrator added is one after the next pull
	e.setRoles(t, strings.Replace(oneListBlock, "d@kazuha.org, ", "d@kazuha.org, new@kazuha.org, ", 1))
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, map[string]string{"X-User": "new@kazuha.org"}); code != 200 {
		t.Fatalf("added: %d", code)
	}
}

// Without Git the server re-reads rackbook.yml on every request, so the change is seen at once.
func TestInfraOneListWithoutGitFollowsTheFile(t *testing.T) {
	t.Parallel()
	e := newOneListEnv(t, oneListBlock, oneListOpts{})
	d := map[string]string{"X-User": "d@kazuha.org"}
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, d); code != 200 {
		t.Fatalf("before: %d", code)
	}
	e.setRoles(t, strings.Replace(oneListBlock, "d@kazuha.org, ", "", 1))
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, d); code != http.StatusForbidden {
		t.Fatalf("after: %d", code)
	}
}

// A rackbook.yml that does not load leaves nobody an infra administrator, however long the last good one named them: the
// server keeps that configuration for reading, but a broken file cannot be how access is kept. Fixing the file brings it back.
func TestInfraOneListBrokenConfigurationLeavesNoAdmin(t *testing.T) {
	t.Parallel()
	e := newOneListEnv(t, oneListBlock, oneListOpts{git: true})
	for _, who := range []string{"me@kazuha.org", "d@kazuha.org"} {
		if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, map[string]string{"X-User": who}); code != 200 {
			t.Fatalf("%s before: %d", who, code)
		}
	}
	e.setRoles(t, "\nauth:\n  roles:\n    admin: [me@kazuha.org\n") // not YAML
	if e.store.ConfigProblem() == "" {
		t.Fatal("the broken file loaded")
	}
	for _, who := range []string{"me@kazuha.org", "d@kazuha.org"} {
		if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, map[string]string{"X-User": who}); code != http.StatusForbidden {
			t.Errorf("%s with a broken file: %d", who, code)
		}
	}
	if code, _, _ := e.do(t, "POST", "/api/infra/hosts/alpha/vars", map[string]any{"base": "x", "content": "x: 1\n", "preview": true}, me); code != http.StatusForbidden {
		t.Errorf("a write with a broken file: %d", code)
	}
	e.setRoles(t, oneListBlock)
	if e.store.ConfigProblem() != "" {
		t.Fatalf("still broken: %s", e.store.ConfigProblem())
	}
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, me); code != 200 {
		t.Errorf("after the fix: %d", code)
	}
}

func TestInfraOneListWithoutAnAdminListHasNoAdmins(t *testing.T) {
	t.Parallel()
	e := newOneListEnv(t, "\nauth:\n  roles:\n    editor: [\"*@kazuha.org\"]\n", oneListOpts{})
	for _, who := range []string{"me@kazuha.org", "d@kazuha.org"} {
		if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, map[string]string{"X-User": who}); code != http.StatusForbidden {
			t.Errorf("%s: %d", who, code)
		}
	}
}

// A single sign-on session counts only if it was issued under what the deployment pins: the issuer, the client, the
// identity claim and a tenant that is still allowed. Passkey and local sessions carry none of it.
func TestInfraOneListChecksTheSessionAgainstThePins(t *testing.T) {
	t.Parallel()
	pins := &auth.OIDCPins{Issuer: testIssuer, ClientID: testClient, IdentityClaim: "preferred_username", AllowedTenants: []string{"Tenant-1", "tenant-2"}}
	e := newOneListEnv(t, oneListBlock, oneListOpts{pins: pins})
	ok := map[string]map[string]string{
		"the pinned provider":     {"X-User": "me@kazuha.org"},
		"another allowed tenant":  {"X-User": "me@kazuha.org", "X-Tenant": "tenant-2"},
		"a passkey session":       {"X-User": "me@kazuha.org", "X-Method": auth.MethodPasskey},
		"a local account session": {"X-User": "local:ops", "X-Method": auth.MethodLocal},
	}
	for name, hdr := range ok {
		if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, hdr); code != 200 {
			t.Errorf("%s: %d", name, code)
		}
	}
	denied := map[string]map[string]string{
		"a tenant no longer allowed": {"X-User": "me@kazuha.org", "X-Tenant": "tenant-3"},
		"another issuer":             {"X-User": "me@kazuha.org", "X-Issuer": "https://evil.test"},
		"another client":             {"X-User": "me@kazuha.org", "X-Client": "other-app"},
		"another identity claim":     {"X-User": "me@kazuha.org", "X-Claim": "email"},
	}
	for name, hdr := range denied {
		if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, hdr); code != http.StatusForbidden {
			t.Errorf("%s: %d", name, code)
		}
	}
	// with no pins at all (single sign-on set up later), no single sign-on session counts
	e2 := newOneListEnv(t, oneListBlock, oneListOpts{pins: &auth.OIDCPins{}})
	if code, _, _ := e2.do(t, "GET", "/api/infra/hosts", nil, me); code != http.StatusForbidden {
		t.Errorf("unpinned single sign-on: %d", code)
	}
	if code, _, _ := e2.do(t, "GET", "/api/infra/hosts", nil, map[string]string{"X-User": "local:ops", "X-Method": auth.MethodLocal}); code != 200 {
		t.Errorf("a local account without pins: %d", code)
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
