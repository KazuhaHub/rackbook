package mcpauth_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/auth/oauth/oauthtest"
)

// infra/ is infra content: the history tools show a commit that touches it only for what it did to records, and not at
// all when it touched nothing else.
func TestHistoryToolsDoNotShowInfraCommits(t *testing.T) {
	t.Parallel()
	h := newHarness(t, hopts{git: true})
	cs := h.mcpSession(h.jwt(oauthtest.Options{Subject: "vic"})) // a viewer
	other := filepath.Join(t.TempDir(), "other")
	git(t, filepath.Dir(other), "clone", h.bare, other)
	todoFile := filepath.Join(other, "docs", "ledger", "todo.yml")
	push := func(msg string, files map[string]string) string {
		t.Helper()
		for rel, body := range files {
			p := filepath.Join(other, rel)
			_ = os.MkdirAll(filepath.Dir(p), 0o755)
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		git(t, other, "add", "-A")
		git(t, other, "commit", "-m", msg)
		git(t, other, "push", "--quiet", "origin", "HEAD:refs/heads/main")
		return git(t, other, "rev-parse", "HEAD")
	}
	cur, err := os.ReadFile(todoFile)
	if err != nil {
		t.Fatal(err)
	}
	infraOnly := push("infra only", map[string]string{"infra/site.yml": "a: 1\n"})
	mixed := push("records and infra", map[string]string{"infra/site.yml": "a: 2\n", "docs/ledger/todo.yml": string(cur) + "- {item: from-laptop, scope: x, status: 待办}\n"})
	if err := h.store.Pull(t.Context()); err != nil {
		t.Fatal(err)
	}
	list, isErr := call(t, cs, "history_list", map[string]any{"collection": "todo"})
	var subjects []string
	for _, c := range arr(list["items"]) {
		subjects = append(subjects, obj(c)["subject"].(string))
	}
	if isErr || strings.Contains(strings.Join(subjects, "|"), "infra only") || !strings.Contains(strings.Join(subjects, "|"), "records and infra") {
		t.Fatalf("%v", subjects)
	}
	if out, isErr := call(t, cs, "history_diff", map[string]any{"commit": infraOnly}); !isErr || out["error"] != "not_found" {
		t.Fatalf("an infra-only commit has a diff: %v", out)
	}
	out, isErr := call(t, cs, "history_diff", map[string]any{"commit": mixed})
	if isErr || out["total"] != float64(1) || obj(arr(out["changes"])[0])["id"] != "from-laptop" {
		t.Fatalf("%v", out)
	}
	if b, _ := json.Marshal(out); strings.Contains(string(b), "a: 2") || strings.Contains(string(b), "site.yml") {
		t.Fatalf("the infra part of a mixed commit is shown: %s", b)
	}
}
