package mcpauth_test

import (
	"testing"
	"time"
)

const certsYAML = `modules:
  certs:
    type: certs
    token: certs-token
    collection: todo
    fields: [expires]
  entra:
    token: entra-token
    collection: todo
    fields: [status]
  notify:
    token: notify-token
`

func certsRun(started time.Time, status string, checks ...map[string]any) map[string]any {
	body := map[string]any{
		"started": started.Format(time.RFC3339), "finished": started.Add(time.Second).Format(time.RFC3339), "status": status,
		"counts": map[string]any{"checked": len(checks), "problems": 1},
	}
	if checks != nil {
		body["certs"] = map[string]any{"version": "v1", "finished": started.Format(time.RFC3339), "certs": []any{}, "checks": checks}
	}
	return body
}

func TestCertificateChecksOverTheAPI(t *testing.T) {
	t.Parallel()
	h := newHarness(t, hopts{git: true, modules: certsYAML})
	certs, _ := h.createToken(map[string]any{"name": "certs-token", "scope": "write"})
	entra, _ := h.createToken(map[string]any{"name": "entra-token", "scope": "write"})
	notify, _ := h.createToken(map[string]any{"name": "notify-token", "scope": "read"})

	code, r, _ := h.do("GET", "/api/modules/certs/settings", certs, nil)
	if code != 200 || r["fields"].([]any)[0] != "expires" {
		t.Fatalf("%d %v", code, r)
	}
	// nothing reported: null
	if code, r, raw := h.do("GET", "/api/modules/certs/checks", "", nil); code != 200 || len(r) != 0 {
		t.Fatalf("%d %v %v", code, r, raw)
	}
	old := time.Now().UTC().Add(-72 * time.Hour)
	body := certsRun(old, "ok",
		map[string]any{"record": "tls-a", "state": "read_failed", "problem": true, "sources": []any{}},
		map[string]any{"record": "tls-b", "state": "manual", "sources": []any{}})
	if code, _, _ := h.do("POST", "/api/modules/entra/runs", entra, body); code != 400 {
		t.Fatalf("certs from an entra module: %d", code)
	}
	bad := certsRun(old, "ok", map[string]any{"record": "tls-a\nx", "state": "ok", "sources": []any{}})
	if code, _, _ := h.do("POST", "/api/modules/certs/runs", certs, bad); code != 400 {
		t.Fatalf("a record id with a newline: %d", code)
	}
	if code, r, _ := h.do("POST", "/api/modules/certs/runs", certs, body); code != 201 {
		t.Fatalf("%d %v", code, r)
	}
	for _, tok := range []string{certs, entra, notify} {
		if code, _, _ := h.do("GET", "/api/modules/certs/checks", tok, nil); code != 403 {
			t.Fatalf("checks with a token: %d", code)
		}
	}
	code, d, _ := h.do("GET", "/api/modules/certs/checks", "", nil)
	if code != 200 || len(d["checks"].([]any)) != 2 || d["checks"].([]any)[0].(map[string]any)["since"] == "" {
		t.Fatalf("%d %v", code, d)
	}
	// a later failed run hides neither the counts nor the problems, and the module counts as stopped
	if code, _, _ := h.do("POST", "/api/modules/certs/runs", certs, certsRun(time.Now().UTC().Add(-time.Minute), "failed")); code != 201 {
		t.Fatal(code)
	}
	_, list, _ := h.do("GET", "/api/modules", "", nil)
	m := list["modules"].([]any)[0].(map[string]any)
	if m["name"] != "certs" || m["problems"] != float64(1) || m["toHandOver"] != float64(1) || m["stale"] != true || m["status"] != "failed" {
		t.Fatalf("%v", m)
	}
	code, st, _ := h.do("GET", "/api/modules/status", notify, nil)
	mods := st["modules"].([]any)
	s := mods[0].(map[string]any)
	p := s["problems"].([]any)
	if code != 200 || s["stale"] != true || s["lastOk"] != old.Format(time.RFC3339) || len(p) != 1 || p[0].(map[string]any)["record"] != "tls-a" || p[0].(map[string]any)["state"] != "read_failed" ||
		p[0].(map[string]any)["seen"] != p[0].(map[string]any)["since"] {
		t.Fatalf("%d %v", code, s)
	}
	if never := mods[1].(map[string]any); never["stale"] != false || len(never["problems"].([]any)) != 0 {
		t.Fatalf("a module that never ran is not stale: %v", never)
	}
	// a success ends the stale state
	if code, _, _ := h.do("POST", "/api/modules/certs/runs", certs, certsRun(time.Now().UTC().Add(-time.Second), "ok")); code != 201 {
		t.Fatal(code)
	}
	_, list, _ = h.do("GET", "/api/modules", "", nil)
	if m := list["modules"].([]any)[0].(map[string]any); m["stale"] != false || m["problems"] != float64(1) {
		t.Fatalf("%v", m)
	}
}
