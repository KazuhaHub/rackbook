package mcpauth_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/roles"
	"github.com/kazuhahub/rackbook/internal/tokens"
)

const hostYAML = `modules:
  certs:
    type: certs
    token: certs-sync
    collection: todo
    fields: [expires, status]
    direct_push: true
  entra:
    token: entra-token
    collection: todo
    fields: [status]
`

// hostSecret makes a host credential of the module certs, as the deployment does.
func hostSecret(t *testing.T) (string, tokens.HostSecrets) {
	t.Helper()
	secret, err := tokens.Generate()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "certs-module.token")
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	s, err := tokens.LoadHostSecrets([]string{"certs=" + path})
	if err != nil {
		t.Fatal(err)
	}
	return secret, s
}

// editConfig commits a change of rackbook.yml on the remote and pulls it.
func (h *harness) editConfig(old, new string) {
	h.t.Helper()
	dir := filepath.Join(h.t.TempDir(), "edit")
	git(h.t, filepath.Dir(dir), "clone", h.bare, dir)
	p := filepath.Join(dir, "rackbook.yml")
	b, err := os.ReadFile(p)
	if err != nil || !strings.Contains(string(b), old) {
		h.t.Fatalf("%v: no %q", err, old)
	}
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), old, new, 1)), 0o644); err != nil {
		h.t.Fatal(err)
	}
	git(h.t, dir, "commit", "-am", "edit")
	git(h.t, dir, "push", "origin", "main")
	if err := h.store.Pull(h.t.Context()); err != nil {
		h.t.Log(err) // a config that does not load is still pulled
	}
}

// seedCert creates, as the administrator, a record the certs module maintains
// and returns its hash.
func (h *harness) seedCert(item, source string) string {
	h.t.Helper()
	code, r, _ := h.do("POST", "/api/c/todo", "", todoBody(item, "待办", source))
	if code != 201 {
		h.t.Fatalf("seed: %d %v", code, r)
	}
	return r["hash"].(string)
}

func TestHostCredential(t *testing.T) {
	t.Parallel()
	secret, secrets := hostSecret(t)
	h := newHarness(t, hopts{git: true, modules: hostYAML, hostSecrets: secrets})
	hash := h.seedCert("cert", "certs")
	manual := h.seedCert("by hand", "")
	todo := func(item string) string { return "/api/c/todo/" + url.PathEscape(item) }
	update := func(item, hash, status, source string, extra ...string) (int, map[string]any) {
		d := todoBody(item, status, source)["data"].(map[string]any)
		for i := 0; i+1 < len(extra); i += 2 {
			d[extra[i]] = extra[i+1]
		}
		code, r, _ := h.do("PUT", todo(item), secret, map[string]any{"hash": hash, "data": d})
		return code, r
	}

	// what rackbook-certs calls
	for _, p := range []string{"/api/modules/certs/settings", "/api/c/todo", todo("cert")} {
		if code, r, _ := h.do("GET", p, secret, nil); code != 200 {
			t.Fatalf("%s: %d %v", p, code, r)
		}
	}
	if code, r, _ := h.do("POST", "/api/modules/certs/runs", secret, certsRun(time.Now().UTC().Add(-time.Minute), "ok")); code != 201 {
		t.Fatalf("run: %d %v", code, r)
	}
	code, r := update("cert", hash, "完成", "certs")
	if code != 200 || r["pullRequest"] != nil || h.gh.count() != 0 {
		t.Fatalf("direct push: %d %v", code, r)
	}
	hash = r["hash"].(string)
	msg := git(t, h.bare, "log", "-1", "--format=%an <%ae>%n%B", "main")
	for _, want := range []string{"module:certs <module:certs>", "Edited-by: module:certs", "Edited-via: rackbook (token:certs-sync)", "Source: certs"} {
		if !strings.Contains(msg, want) {
			t.Errorf("commit has no %q:\n%s", want, msg)
		}
	}

	before := git(t, h.bare, "rev-parse", "main")
	// create and delete
	if code, r, _ := h.do("POST", "/api/c/todo", secret, todoBody("new", "待办", "certs")); code != 403 {
		t.Errorf("create: %d %v", code, r)
	}
	if code, r, _ := h.do("DELETE", todo("cert")+"?hash="+hash, secret, nil); code != 403 {
		t.Errorf("delete: %d %v", code, r)
	}
	// a field outside fields, and records that do not carry its source
	if code, r := update("cert", hash, "完成", "certs", "scope", "changed"); code != 403 {
		t.Errorf("field: %d %v", code, r)
	}
	if code, r := update("by hand", manual, "完成", ""); code != 403 {
		t.Errorf("record without source: %d %v", code, r)
	}
	if code, r := update("by hand", manual, "完成", "certs"); code != 403 {
		t.Errorf("taking over a record: %d %v", code, r)
	}
	// everything else
	for _, c := range [][2]string{
		{"GET", "/api/c/sites"}, {"POST", "/api/c/sites"}, {"GET", "/api/c/todos"}, {"GET", "/api/meta"}, {"GET", "/api/check"}, {"GET", "/api/history"},
		{"GET", "/api/expiring"}, {"GET", "/export.json"}, {"GET", "/export.xlsx"}, {"GET", "/llms.txt"}, {"GET", "/llms-full.txt"}, {"POST", "/mcp"},
		{"GET", "/api/modules"}, {"GET", "/api/modules/status"}, {"GET", "/api/modules/entra/settings"}, {"POST", "/api/modules/entra/runs"},
		{"GET", "/api/admin/tokens"}, {"PUT", "/api/modules/certs/settings"}, {"POST", "/api/modules/certs/preview"},
		{"POST", "/api/modules/certs/run-request"}, {"GET", "/api/modules/certs/checks"},
	} {
		var body any
		if c[0] != "GET" {
			body = map[string]any{}
		}
		if code, r, _ := h.do(c[0], c[1], secret, body); code != 403 {
			t.Errorf("%s %s: %d %v", c[0], c[1], code, r)
		}
	}
	if h.gh.count() != 0 || git(t, h.bare, "rev-parse", "main") != before {
		t.Fatal("a refused write reached the repository")
	}

	// the console: the view says host, and no token of that name is made
	_, list, _ := h.do("GET", "/api/modules", "", nil)
	if m := list["modules"].([]any)[0].(map[string]any); m["name"] != "certs" || m["tokenStatus"] != "host" || m["token"] != "certs-sync" {
		t.Fatalf("%v", m)
	}
	if code, r, _ := h.do("POST", "/api/admin/tokens", "", map[string]any{"name": " certs-sync ", "scope": "write"}); code != 422 || r["error"] != "refused" {
		t.Fatalf("create token: %d %v", code, r)
	}
	// one that is already in tokens.yml keeps working
	c, err := h.reg.Create(t.Context(), tokens.CreateParams{Name: "certs-sync", Scope: tokens.ScopeWrite}, &auth.Identity{ID: "boss@example.com", Method: auth.MethodNone})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{c.Secret, secret} {
		if code, r, _ := h.do("GET", "/api/modules/certs/settings", s, nil); code != 200 {
			t.Fatalf("both credentials: %d %v", code, r)
		}
	}

	// without direct_push the write is a pull request
	h.editConfig("direct_push: true", "direct_push: false")
	if code, r := update("cert", hash, "待办", "certs"); code != 200 || r["pullRequest"] != true || h.gh.count() != 1 {
		t.Fatalf("pull request: %d %v", code, r)
	}

	// the module changes: the credential is refused at once
	h.editConfig("type: certs", "type: entra")
	if code, r, _ := h.do("GET", "/api/modules/certs/settings", secret, nil); code != 401 || r["error"] != "invalid_token" {
		t.Fatalf("another type: %d %v", code, r)
	}
	h.editConfig("  certs:\n    type: entra", "  renamed:\n    type: certs")
	if code, r, _ := h.do("GET", "/api/c/todo", secret, nil); code != 401 {
		t.Fatalf("module removed: %d %v", code, r)
	}
}

func TestHostCredentialIdentity(t *testing.T) {
	t.Parallel()
	secret, secrets := hostSecret(t)
	h := newHarness(t, hopts{git: true, modules: hostYAML, hostSecrets: secrets,
		rolesYAML: "    admin: [\"*\"]\n"})
	hash := h.seedCert("cert", "certs")
	identity := func() *auth.Identity {
		req := httptest.NewRequest(http.MethodGet, "/api/c/todo", nil)
		req.Header.Set("Authorization", "Bearer "+secret)
		id, err := h.resource.AuthenticateBearer(req)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	id := identity()
	if id.ID != "module:certs" || id.Method != auth.MethodToken || id.Token != "certs-sync" || id.Module != "certs" ||
		id.EffectiveRole() != roles.Editor || id.IsAuditor() || !id.DirectPush ||
		id.Permits(auth.ActCreate, "todo") || id.Permits(auth.ActDelete, "todo") || id.Permits(auth.ActUpdate, "sites") || !id.Permits(auth.ActUpdate, "todo") {
		t.Fatalf("%+v", id)
	}

	// a configuration that does not load leaves it read-only
	h.editConfig("token: entra-token", "token: \"\"")
	if h.store.ConfigProblem() == "" {
		t.Fatal("the config loaded")
	}
	if got := identity().EffectiveRole(); got != roles.Viewer {
		t.Fatalf("role %v", got)
	}
	d := todoBody("cert", "完成", "certs")["data"]
	if code, r, _ := h.do("PUT", "/api/c/todo/cert", secret, map[string]any{"hash": hash, "data": d}); code == 200 {
		t.Fatalf("%d %v", code, r)
	}
}

func TestHostCredentialIsRateLimitedFirst(t *testing.T) {
	t.Parallel()
	secret, secrets := hostSecret(t)
	h := newHarness(t, hopts{git: true, modules: hostYAML, hostSecrets: secrets})
	wrong := tokens.Prefix + strings.Repeat("a", 43)
	code := 0
	for range 20 {
		if code, _, _ = h.do("GET", "/api/c/todo", wrong, nil); code == 429 {
			break
		}
	}
	if code != 429 {
		t.Fatalf("not limited: %d", code)
	}
	if code, r, _ := h.do("GET", "/api/c/todo", secret, nil); code != 429 {
		t.Fatalf("the host credential passed the limiter: %d %v", code, r)
	}
}
