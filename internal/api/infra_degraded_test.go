package api_test

import (
	"net/http"
	"strings"
	"testing"
)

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
