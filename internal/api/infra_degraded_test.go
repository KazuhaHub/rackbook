package api_test

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/gitstore"
	"github.com/kazuhahub/rackbook/internal/sops"
	"github.com/kazuhahub/rackbook/internal/sops/sopstest"
)

// exactBlock holds exact entries only and no group, so a store that serves --infra-dir accepts it.
const exactBlock = `
auth:
  roles:
    admin: [me@kazuha.org, d@kazuha.org, "local:ops"]
    viewer: ["*"]
  auditors: [aud@kazuha.org]
`

// While rackbook.yml does not load, a person is an infra administrator (or auditor) only if the last good
// list AND the list of the file as it is now both name them. The current list is read on its own, so a file
// that fails to load for another reason still revokes.
func TestInfraOneListDegradedIsTheIntersection(t *testing.T) {
	t.Parallel()
	const bad = "\nbranding: 5\n" // YAML, but not a configuration
	cases := []struct {
		name  string
		block string
		who   map[string]string
		read  int
	}{
		{"in both lists", oneListBlock + bad, map[string]string{"X-User": "d@kazuha.org"}, 200},
		{"removed from the file", strings.Replace(oneListBlock, "d@kazuha.org, ", "", 1) + bad, map[string]string{"X-User": "d@kazuha.org"}, http.StatusForbidden},
		{"only in the file", strings.Replace(oneListBlock, "d@kazuha.org, ", "d@kazuha.org, new@kazuha.org, ", 1) + bad, map[string]string{"X-User": "new@kazuha.org"}, http.StatusForbidden},
		{"inexact entry in the file", strings.Replace(oneListBlock, "me@kazuha.org, ", "\"*@kazuha.org\", ", 1) + bad, map[string]string{"X-User": "me@kazuha.org"}, http.StatusForbidden},
		{"auditor in both lists", oneListBlock + bad, map[string]string{"X-User": "aud@kazuha.org"}, 200},
		{"auditor removed from the file", strings.Replace(oneListBlock, "aud@kazuha.org, ", "", 1) + bad, map[string]string{"X-User": "aud@kazuha.org"}, http.StatusForbidden},
		{"admin list not a list", strings.Replace(oneListBlock, "admin: [", "admin: {x: [", 1) + bad, map[string]string{"X-User": "me@kazuha.org"}, http.StatusForbidden},
		{"admin list missing", "\nauth:\n  auditors: [aud@kazuha.org]\n" + bad, map[string]string{"X-User": "me@kazuha.org"}, http.StatusForbidden},
		{"YAML broken around the list", oneListBlock + "\nx: [\n", map[string]string{"X-User": "me@kazuha.org"}, http.StatusForbidden},
		{"auditors list unreadable", strings.Replace(oneListBlock, "auditors: [", "auditors: {x: [", 1) + bad, map[string]string{"X-User": "aud@kazuha.org"}, http.StatusForbidden},
	}
	for _, c := range cases {
		e := newOneListEnv(t, oneListBlock, oneListOpts{git: true})
		e.setRoles(t, c.block)
		if e.store.ConfigProblem() == "" {
			t.Fatalf("%s: the file loaded", c.name)
		}
		if code, body, _ := e.do(t, "GET", "/api/infra/hosts", nil, c.who); code != c.read {
			t.Errorf("%s: read %d %v, want %d", c.name, code, body, c.read)
		}
	}

	// the person in both lists reads; writes are off
	e := newOneListEnv(t, oneListBlock, oneListOpts{git: true})
	vars := "/api/infra/hosts/alpha/vars"
	base := e.wEnv.base(t, vars)
	e.setRoles(t, oneListBlock+bad)
	d := map[string]string{"X-User": "d@kazuha.org"}
	if code, _, _ := e.do(t, "POST", vars, map[string]any{"base": base, "content": wAlpha + "x: 1\n", "preview": true}, d); code != http.StatusConflict {
		t.Errorf("a write while degraded: %d", code)
	}
	if _, st, _ := e.do(t, "GET", "/api/infra/write", nil, d); st["enabled"] == true {
		t.Errorf("writes enabled while degraded: %v", st)
	}
	if _, st, _ := e.do(t, "GET", "/api/meta", nil, d); st["user"].(map[string]any)["canInfraWrite"] == true || st["user"].(map[string]any)["canInfra"] != true {
		t.Errorf("meta while degraded: %v", st["user"])
	}
	// a token never counts
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, map[string]string{"Authorization": "Bearer token"}); code != http.StatusForbidden {
		t.Errorf("token while degraded: %d", code)
	}
	// revoking works while degraded: the next reload of the (still broken) file takes them out
	e.setRoles(t, strings.Replace(oneListBlock, "d@kazuha.org, ", "", 1)+bad)
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, d); code != http.StatusForbidden {
		t.Errorf("after the revoke: %d", code)
	}
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, me); code != 200 {
		t.Errorf("the person who stays: %d", code)
	}
	// fixing the file brings the write back
	e.setRoles(t, oneListBlock)
	if code, _, _ := e.do(t, "POST", vars, map[string]any{"base": base, "content": wAlpha + "x: 1\n", "preview": true}, d); code != 200 {
		t.Errorf("a write after the fix: %d", code)
	}
}

// Without Git the server re-reads the file on every request, so revoking while it is broken is immediate too.
func TestInfraOneListDegradedWithoutGit(t *testing.T) {
	t.Parallel()
	e := newOneListEnv(t, oneListBlock, oneListOpts{})
	d := map[string]string{"X-User": "d@kazuha.org"}
	e.setRoles(t, oneListBlock+"\nbranding: 5\n")
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, d); code != 200 {
		t.Fatalf("degraded, in both: %d", code)
	}
	e.setRoles(t, strings.Replace(oneListBlock, "d@kazuha.org, ", "", 1)+"\nbranding: 5\n")
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, d); code != http.StatusForbidden {
		t.Fatalf("degraded, removed: %d", code)
	}
}

// Secret reveal needs no write, so a fresh administrator in both lists still has it while the file does not
// load; someone taken out of the file, or never in the last good list, has not.
func TestInfraOneListDegradedSecretReveal(t *testing.T) {
	t.Parallel()
	const bad = "\nbranding: 5\n"
	var sx *sopstest.Env
	var spyR *spy
	e := newOneListEnv(t, oneListBlock, oneListOpts{git: true, extra: func(x *wExtra) {
		sx = sopstest.New(t)
		conf := sx.Config(map[string][]string{"secrets/alpha.sops.yaml": {"admin", "server", "host"}})
		x.seed = map[string]string{".sops.yaml": conf, "secrets/alpha.sops.yaml": sx.Encrypt(t, conf, "secrets/alpha.sops.yaml", `{"cloudflare_dns_token":"`+sAlphaToken+`"}`)}
		r, err := sops.New(context.Background(), sops.Options{KeyFile: sx.KeyFile("server"), Sops: sx.Wrapper(t, t.TempDir()+"/calls.log"), AgeKeygen: sx.AgeKeygen, Tmp: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		spyR = &spy{Sopser: r}
		x.sops = spyR
	}})
	reveal := func(hdr map[string]string) int {
		code, _, _ := e.do(t, "POST", "/api/infra/hosts/alpha/secrets/reveal", map[string]any{"key": "cloudflare_dns_token"}, hdr)
		return code
	}
	d := map[string]string{"X-User": "d@kazuha.org"}
	if code := reveal(d); code != 200 {
		t.Fatalf("healthy: %d", code)
	}
	e.setRoles(t, oneListBlock+bad)
	if e.store.ConfigProblem() == "" {
		t.Fatal("the file loaded")
	}
	if code := reveal(d); code != 200 {
		t.Errorf("degraded, in both lists, fresh: %d", code)
	}
	if code := reveal(map[string]string{"X-User": "aud@kazuha.org"}); code != http.StatusForbidden {
		t.Errorf("an auditor never reveals: %d", code)
	}
	// writing a secret stays off
	if code, _, _ := e.do(t, "POST", "/api/infra/hosts/alpha/secrets/reencrypt", map[string]any{}, d); code != http.StatusConflict {
		t.Errorf("reencrypt while degraded: %d", code)
	}
	e.setRoles(t, strings.Replace(oneListBlock, "d@kazuha.org, ", "", 1)+bad)
	if code := reveal(d); code != http.StatusForbidden {
		t.Errorf("degraded, removed from the file: %d", code)
	}
	e.setRoles(t, strings.Replace(oneListBlock, "d@kazuha.org, ", "d@kazuha.org, new@kazuha.org, ", 1)+bad)
	if code := reveal(map[string]string{"X-User": "new@kazuha.org"}); code != http.StatusForbidden {
		t.Errorf("degraded, only in the file: %d", code)
	}
}

// A file that parses but is refused by a check of the deployment (the pins) or by the reserved-path check
// (a path into the infra directory) is degraded all the same: the intersection applies.
func TestInfraOneListDegradedByAFileThatParses(t *testing.T) {
	t.Parallel()
	pinned := func(x *wExtra) {
		x.store = func(so *gitstore.Options) {
			so.InfraDir = "infra"
			so.ConfigCheck = func(c *config.Config) error {
				if c.Auth.Roles != nil && slices.Contains(c.Auth.Roles.Viewer, "unpinned@kazuha.org") {
					return fmt.Errorf("auth.oidc is not the pinned provider")
				}
				return nil
			}
		}
	}
	reserved := func(x *wExtra) {
		x.store = func(so *gitstore.Options) { so.InfraDir = "infra" }
	}
	for name, c := range map[string]struct {
		extra func(*wExtra)
		bad   string
	}{
		"pin check":     {pinned, strings.Replace(exactBlock, "viewer: [\"*\"]", "viewer: [\"*\", unpinned@kazuha.org]", 1)},
		"reserved path": {reserved, exactBlock + "types:\n  data_dir: infra/data\n"},
	} {
		e := newOneListEnv(t, exactBlock, oneListOpts{git: true, extra: c.extra})
		d := map[string]string{"X-User": "d@kazuha.org"}
		if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, d); code != 200 {
			t.Fatalf("%s: healthy %d", name, code)
		}
		e.setRoles(t, c.bad)
		if e.store.ConfigProblem() == "" {
			t.Fatalf("%s: the file loaded", name)
		}
		if lists := e.store.ConfigProblem(); lists == "" {
			t.Fatal("no problem")
		}
		if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, d); code != 200 {
			t.Errorf("%s: in both lists: %d", name, code)
		}
		if code, _, _ := e.do(t, "POST", "/api/infra/hosts/alpha/vars", map[string]any{"base": "x", "content": "x: 1\n", "preview": true}, d); code != http.StatusConflict {
			t.Errorf("%s: a write: %d", name, code)
		}
		e.setRoles(t, strings.Replace(c.bad, "d@kazuha.org, ", "", 1))
		if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, d); code != http.StatusForbidden {
			t.Errorf("%s: removed from the file: %d", name, code)
		}
		if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, me); code != 200 {
			t.Errorf("%s: still in both: %d", name, code)
		}
	}
}

// A group by its GUID (Microsoft Entra) and a local account follow the same intersection.
func TestInfraOneListDegradedGroupAndLocal(t *testing.T) {
	t.Parallel()
	const bad = "\nbranding: 5\n"
	e := newOneListEnv(t, oneListBlock, oneListOpts{git: true})
	grp := map[string]string{"X-User": "someone@else.org", "X-Groups": entraGroup}
	local := map[string]string{"X-User": "local:ops", "X-Method": auth.MethodLocal}
	for name, h := range map[string]map[string]string{"group": grp, "local account": local} {
		if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, h); code != 200 {
			t.Fatalf("%s healthy: %d", name, code)
		}
	}
	e.setRoles(t, oneListBlock+bad)
	if e.store.ConfigProblem() == "" {
		t.Fatal("the file loaded")
	}
	for name, h := range map[string]map[string]string{"group": grp, "local account": local} {
		if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, h); code != 200 {
			t.Errorf("%s in both lists: %d", name, code)
		}
		if code, _, _ := e.do(t, "POST", "/api/infra/hosts/alpha/vars", map[string]any{"base": "x", "content": "x: 1\n", "preview": true}, h); code != http.StatusConflict {
			t.Errorf("%s: a write: %d", name, code)
		}
	}
	e.setRoles(t, strings.Replace(oneListBlock, `, "group:`+entraGroup+`"`, "", 1)+bad)
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, grp); code != http.StatusForbidden {
		t.Errorf("group removed from the file: %d", code)
	}
	e.setRoles(t, strings.Replace(oneListBlock, `, "local:ops"`, "", 1)+bad)
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, local); code != http.StatusForbidden {
		t.Errorf("local account removed from the file: %d", code)
	}
	// a group named by its display name in the file is not exact, so it matches nobody
	e.setRoles(t, strings.Replace(oneListBlock, entraGroup, "ops", 1)+bad)
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, grp); code != http.StatusForbidden {
		t.Errorf("a group by name in the file: %d", code)
	}
}

// When the last good issuer is not Microsoft Entra, a group entry in the broken file is not exact and matches
// nobody (with --infra-dir the last good file cannot hold one either); the people named one by one still count.
func TestInfraOneListDegradedGroupWithoutEntraMatchesNobody(t *testing.T) {
	t.Parallel()
	e := newOneListEnv(t, exactBlock, oneListOpts{git: true})
	grp := map[string]string{"X-User": "someone@else.org", "X-Groups": entraGroup}
	e.setRoles(t, strings.Replace(exactBlock, "admin: [", "admin: [\"group:"+entraGroup+"\", ", 1)+"\nbranding: 5\n")
	if e.store.ConfigProblem() == "" {
		t.Fatal("the file loaded")
	}
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, grp); code != http.StatusForbidden {
		t.Errorf("a group entry in the broken file, issuer not Entra: %d", code)
	}
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts", nil, map[string]string{"X-User": "d@kazuha.org"}); code != 200 {
		t.Errorf("a person named in both: %d", code)
	}
}
