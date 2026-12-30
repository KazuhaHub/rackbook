package mcpauth_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/auth/oauth/oauthtest"
)

// The console switch's rule: admins' creates and updates go straight to main.
const adminsDirect = "    direct_push:\n      - {roles: [admin], collections: [\"*\"]}\n"

const batchRoles = `    admin: [boss@example.com, "mcphub:root"]
    editor: ["mcphub:ed"]
`

func create(coll string, data map[string]any) map[string]any {
	return map[string]any{"action": "create", "collection": coll, "data": data}
}

// related is a device with an address and a service, the device last.
func related() []any {
	return []any{
		create("addresses", map[string]any{"device": "new-box", "network": "Tailscale", "address": "100.88.99.1"}),
		create("services", map[string]any{"device": "new-box", "service": "SSH", "port": "TCP 22"}),
		create("devices", map[string]any{"name": "new-box", "category": "server"}),
	}
}

func apply(changes ...any) map[string]any { return map[string]any{"changes": changes} }

func TestRecordsApplyCommitsForAnAdminAndOpensOnePullRequestForAnEditor(t *testing.T) {
	t.Parallel()
	h := newHarness(t, hopts{git: true, rolesYAML: batchRoles, mcpYAML: adminsDirect})

	ed := h.mcpSession(h.jwt(oauthtest.Options{Subject: "ed", Scope: "rackbook:write"}))
	out, isErr := call(t, ed, "records_apply", apply(related()...))
	if isErr || obj(out["change"])["kind"] != "pull_request" || len(arr(out["records"])) != 3 || h.gh.count() != 1 || git(t, h.bare, "rev-list", "--count", "main") != "1" {
		t.Fatalf("%v", out)
	}

	root := h.mcpSession(h.jwt(oauthtest.Options{Subject: "root", Scope: "rackbook:write"}))
	dry := apply(related()...)
	dry["dry_run"] = true
	out, isErr = call(t, root, "records_apply", dry)
	d := obj(out["dry_run"])
	if isErr || d["valid"] != true || d["would_be"] != "direct_push" || len(arr(d["files"])) != 3 || len(arr(out["records"])) != 3 || git(t, h.bare, "rev-list", "--count", "main") != "1" {
		t.Fatalf("%v", out)
	}
	args := apply(related()...)
	args["idempotency_key"] = "k1"
	out, isErr = call(t, root, "records_apply", args)
	if isErr || obj(out["change"])["kind"] != "commit" || h.gh.count() != 1 || git(t, h.bare, "rev-list", "--count", "main") != "2" {
		t.Fatalf("%v", out)
	}
	rec := obj(arr(out["records"])[2])
	if rec["item"] != float64(2) || rec["action"] != "create" || rec["id"] != "new-box" || rec["changed"] != true || rec["hash"] == "" || rec["data"] != nil || out["record"] != nil {
		t.Fatalf("%v", out)
	}
	// A retry with the same key writes nothing again.
	again, isErr := call(t, root, "records_apply", args)
	if isErr || again["replayed"] != true || obj(again["change"])["id"] != obj(out["change"])["id"] || git(t, h.bare, "rev-list", "--count", "main") != "2" {
		t.Fatalf("%v", again)
	}

	info, _ := call(t, root, "ledger_info", nil)
	found := false
	for _, f := range arr(info["families"]) {
		if obj(f)["name"] == "records" {
			b, _ := json.Marshal(obj(f)["tools"])
			found = obj(f)["version"] == float64(2) && strings.Contains(string(b), "records_apply")
		}
	}
	if !found {
		t.Fatalf("%v", info["families"])
	}
}

func TestRecordsApplyRefusals(t *testing.T) {
	t.Parallel()
	h := newHarness(t, hopts{git: true, rolesYAML: batchRoles, mcpYAML: adminsDirect})
	root := h.mcpSession(h.jwt(oauthtest.Options{Subject: "root", Scope: "rackbook:write"}))
	untouched := func() {
		t.Helper()
		if h.gh.count() != 0 || git(t, h.bare, "rev-list", "--count", "main") != "1" {
			t.Fatal("a refused batch wrote something")
		}
	}

	many := []any{}
	for range 51 {
		many = append(many, create("todo", todo("x")))
	}
	if out, isErr := call(t, root, "records_apply", apply(many...)); !isErr || out["error"] != "invalid" {
		t.Fatalf("%v", out)
	}
	out, isErr := call(t, root, "records_apply", apply(create("todo", todo("a")), map[string]any{"action": "delete", "collection": "todo", "id": "a", "data": map[string]any{}}))
	p := arr(obj(out["details"])["problems"])
	if !isErr || out["error"] != "invalid" || len(p) != 1 || obj(p[0])["item"] != float64(1) || !strings.Contains(obj(p[0])["message"].(string), "records_delete") {
		t.Fatalf("%v", out)
	}

	// Several problems: each names its item; a stale hash carries the current id and hash.
	const rec = "所有服务器 SSH 改到 10511"
	stale := map[string]any{"action": "update", "collection": "todo", "id": rec, "expected_hash": "deadbeef", "data": todo(rec)}
	out, isErr = call(t, root, "records_apply", apply(create("todo", todo("ok")), stale, create("nope", todo("y"))))
	p = arr(obj(out["details"])["problems"])
	if !isErr || out["error"] != "invalid" || len(p) != 2 || obj(p[0])["error"] != "conflict" || obj(obj(p[0])["details"])["current"] == nil || obj(p[1])["error"] != "not_found" {
		t.Fatalf("%v", out)
	}
	// All agree: that code.
	out, isErr = call(t, root, "records_apply", apply(create("todo", todo("ok")), stale))
	if !isErr || out["error"] != "conflict" {
		t.Fatalf("%v", out)
	}

	// A secret: no diff in the dry run, and the confirmation of one item does not cover another.
	suspect := map[string]any{"item": "root密码：Hunter2Hunter2", "status": "待办"}
	other := map[string]any{"item": "db密码：Hunter2Hunter2", "status": "待办"}
	confirmed := create("todo", suspect)
	confirmed["confirm_not_secret"] = true
	args := apply(confirmed, create("todo", other))
	args["dry_run"] = true
	out, isErr = call(t, root, "records_apply", args)
	d := obj(out["dry_run"])
	p = arr(d["problems"])
	if isErr || d["valid"] != false || len(arr(d["files"])) != 0 || len(p) != 1 || obj(p[0])["item"] != float64(1) || obj(p[0])["error"] != "secret_suspected" {
		t.Fatalf("%v", out)
	}
	untouched()

	// A validation failure: the problem of the item, and the diff.
	args = apply(create("services", map[string]any{"device": "no-such", "service": "x", "port": "TCP 1"}))
	args["dry_run"] = true
	out, _ = call(t, root, "records_apply", args)
	d = obj(out["dry_run"])
	if d["valid"] != false || len(arr(d["files"])) != 1 || obj(arr(d["problems"])[0])["item"] != float64(0) {
		t.Fatalf("%v", out)
	}
	untouched()

	// The confirmed item alone is named in the commit.
	out, isErr = call(t, root, "records_apply", apply(confirmed, create("todo", todo("plain"))))
	if isErr || obj(out["change"])["kind"] != "commit" {
		t.Fatalf("%v", out)
	}
	msg := git(t, h.bare, "log", "-1", "--format=%B", "main")
	_, after, _ := strings.Cut(msg, "Record: ")
	ref, _, _ := strings.Cut(after, "\n")
	if strings.Count(msg, "Secret-scan:") != 1 || !strings.Contains(msg+"\n", "(secret-assignment) record "+ref+"\n") || !strings.Contains(msg, "Record: todo/plain") {
		t.Fatal(msg)
	}
}

func TestRecordsApplyChecksEveryItemAgainstTheToken(t *testing.T) {
	t.Parallel()
	h := newHarness(t, hopts{git: true})
	// May only create, and only todo records.
	secret, _ := h.createToken(map[string]any{"name": "ci", "scope": "write", "collections": []string{"todo"}, "actions": []string{"create"}})
	head := git(t, h.bare, "rev-parse", "main")
	cs := h.mcpSession(secret)
	if !toolNames(t, cs)["records_apply"] {
		t.Fatal("a token that may create is offered records_apply")
	}
	const rec = "所有服务器 SSH 改到 10511"
	for _, refused := range []map[string]any{
		{"action": "update", "collection": "todo", "id": rec, "expected_hash": "x", "data": todo(rec)},
		create("sites", map[string]any{"name": "z"}),
	} {
		for _, dry := range []bool{false, true} {
			args := apply(create("todo", todo("allowed")), refused)
			args["dry_run"] = dry
			out, isErr := call(t, cs, "records_apply", args)
			p := arr(obj(out["details"])["problems"])
			if dry {
				p = arr(obj(out["dry_run"])["problems"])
			}
			// nothing about the record: no conflict, no current data
			if isErr == dry || len(p) != 1 || obj(p[0])["item"] != float64(1) || obj(p[0])["error"] != "forbidden" || obj(p[0])["details"] != nil {
				t.Fatalf("dry=%v: %v", dry, out)
			}
		}
	}
	if h.gh.count() != 0 || git(t, h.bare, "rev-parse", "main") != head {
		t.Fatal("one refused item must refuse everything")
	}
	// Without a push token a confirmation is not taken.
	confirmed := create("todo", map[string]any{"item": "root密码：Hunter2Hunter2", "status": "待办"})
	confirmed["confirm_not_secret"] = true
	if out, isErr := call(t, cs, "records_apply", apply(confirmed)); !isErr || out["error"] != "secret_suspected" || h.gh.count() != 0 {
		t.Fatalf("%v", out)
	}
}

func TestRecordsApplyUpdateNeedsExpectedHash(t *testing.T) {
	t.Parallel()
	h := newHarness(t, hopts{git: true, rolesYAML: batchRoles, mcpYAML: adminsDirect})
	root := h.mcpSession(h.jwt(oauthtest.Options{Subject: "root", Scope: "rackbook:write"}))
	const rec = "所有服务器 SSH 改到 10511"
	out, isErr := call(t, root, "records_apply", apply(map[string]any{"action": "update", "collection": "todo", "id": rec, "data": todo(rec)}))
	if !isErr || out["error"] != "invalid" || git(t, h.bare, "rev-list", "--count", "main") != "1" {
		t.Fatalf("%v", out)
	}
}

func TestRecordsApplyThatMayOnlyPartlyPushIsOnePullRequest(t *testing.T) {
	t.Parallel()
	h := newHarness(t, hopts{git: true, mcpYAML: "    direct_push:\n      - {users: [\"mcphub:ed\"], collections: [todo]}\n"})
	ed := h.mcpSession(h.jwt(oauthtest.Options{Subject: "ed", Scope: "rackbook:write"}))
	head := git(t, h.bare, "rev-parse", "main")
	listed := create("todo", todo("partly"))
	other := create("devices", map[string]any{"name": "new-box", "category": "server"})
	for i, args := range []map[string]any{apply(listed, other), apply(other, listed)} {
		out, isErr := call(t, ed, "records_apply", args)
		if isErr || obj(out["change"])["kind"] != "pull_request" || h.gh.count() != i+1 || git(t, h.bare, "rev-parse", "main") != head {
			t.Fatalf("%v", out)
		}
	}
}

func TestRecordsApplyConflictsCarryOnlyIDAndHash(t *testing.T) {
	t.Parallel()
	h := newHarness(t, hopts{git: true, rolesYAML: batchRoles, mcpYAML: adminsDirect})
	root := h.mcpSession(h.jwt(oauthtest.Options{Subject: "root", Scope: "rackbook:write"}))
	const rec = "所有服务器 SSH 改到 10511"
	hash := todoRecord(t, root, rec)
	args := apply(map[string]any{"action": "update", "collection": "todo", "id": rec, "expected_hash": "deadbeef", "data": todo(rec)})
	for _, dry := range []bool{false, true} {
		args["dry_run"] = dry
		out, _ := call(t, root, "records_apply", args)
		p := arr(obj(out["details"])["problems"])
		if dry {
			p = arr(obj(out["dry_run"])["problems"])
		}
		cur := obj(obj(obj(p[0])["details"])["current"])
		if len(cur) != 2 || cur["id"] != rec || cur["hash"] != hash {
			t.Fatalf("dry=%v: %v", dry, out)
		}
	}
}

func TestRecordsApplyKeepsTheModuleRules(t *testing.T) {
	t.Parallel()
	h := newHarness(t, hopts{git: true, modules: modulesYAML})
	bot, _ := h.createToken(map[string]any{"name": "bot-token", "scope": "write"})
	cs := h.mcpSession(bot)
	own := func(item string) map[string]any {
		return create("todo", map[string]any{"item": item, "scope": "x", "status": "待办", "source": "bot"})
	}
	manual := map[string]any{"action": "update", "collection": "todo", "id": manualItem, "expected_hash": todoRecord(t, cs, manualItem),
		"data": map[string]any{"item": manualItem, "status": "完成", "source": "bot"}}
	head := git(t, h.bare, "rev-parse", "main")
	for name, refused := range map[string]map[string]any{"a manual record": manual, "a create without source": create("todo", todo("no source"))} {
		out, isErr := call(t, cs, "records_apply", apply(own("fine"), refused))
		if !isErr || out["error"] != "forbidden" || git(t, h.bare, "rev-parse", "main") != head {
			t.Fatalf("%s: %v", name, out)
		}
	}
	out, isErr := call(t, cs, "records_apply", apply(own("one"), own("two")))
	if isErr || obj(out["change"])["kind"] != "commit" {
		t.Fatalf("%v", out)
	}
	if msg := git(t, h.bare, "log", "-1", "--format=%B", "main"); strings.Count(msg, "\nSource: bot") != 1 {
		t.Fatal(msg)
	}
}
