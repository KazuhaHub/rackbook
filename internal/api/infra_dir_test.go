package api_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/auth"
)

// --infra-dir: the infra tree is a directory of the ledger. Its commits and diffs are infra content, for the infra
// administrators and auditors only, in the activity, the history and its export; the "behind" display compares trees.

func (e *actEnv) infraDirCommits(t *testing.T) {
	t.Helper()
	e.laptopCommit(t, "2026-03-01T10:00:00Z", "infra change", map[string]string{"infra/inventory/hosts.yml": infraInventory + "# x\n"})
	e.laptopCommit(t, "2026-03-02T10:00:00Z", "records only", map[string]string{"notes.txt": "n\n"})
	e.laptopCommit(t, "2026-03-03T10:00:00Z", "records and infra", map[string]string{"notes.txt": "m\n", "infra/inventory/host_vars/alpha.yml": infraAlphaVars + "# y\n"})
}

func (e *actEnv) subjectsOf(t *testing.T, who, query string) []string {
	t.Helper()
	code, out := e.get(t, who, "/api/activity?limit=200"+query)
	if code != 200 {
		t.Fatalf("%s: %d %v", who, code, out)
	}
	var got []string
	for _, it := range items(t, out) {
		if it["kind"] == "commit" {
			got = append(got, it["subject"].(string))
		}
	}
	return got
}

func has(l []string, s string) bool {
	for _, v := range l {
		if v == s {
			return true
		}
	}
	return false
}

func TestInfraDirCommitsAreInfraContent(t *testing.T) {
	t.Parallel()
	e := newActEnv(t, actOpts{infraDir: true})
	e.infraDirCommits(t)

	// the ledger area: nobody sees the infra-only commit, everybody sees the record commits, whoever they are
	for _, who := range []string{viewerU, editorU, adminU, auditU, eveU, infraU, infraAuditU} {
		got := e.subjectsOf(t, who, "&area=ledger")
		if has(got, "infra change") || !has(got, "records only") || !has(got, "records and infra") {
			t.Errorf("%s: the ledger area lists %v", who, got)
		}
	}
	// the infra area: the infra administrators and auditors, and what touched infra/ only
	for _, who := range []string{infraU, infraAuditU} {
		got := e.subjectsOf(t, who, "&area=infra")
		if !has(got, "infra change") || !has(got, "records and infra") || has(got, "records only") {
			t.Errorf("%s: the infra area lists %v", who, got)
		}
		// no area given: both, each commit once, in the area it belongs to
		_, out := e.get(t, who, "/api/activity?limit=200")
		seen := map[string]string{}
		for _, it := range items(t, out) {
			if it["kind"] == "commit" {
				seen[it["subject"].(string)+"@"+it["area"].(string)] = "x"
			}
		}
		if seen["infra change@infra"] == "" || seen["infra change@ledger"] != "" || seen["records only@ledger"] == "" || seen["records only@infra"] != "" {
			t.Errorf("%s: %v", who, seen)
		}
	}
	for _, who := range []string{viewerU, editorU, adminU, auditU, eveU} {
		if code, out := e.get(t, who, "/api/activity?area=infra"); code != 403 {
			t.Errorf("%s: %d %v", who, code, out)
		}
	}
	// the export is the same list: an administrator or auditor gets the ledger part, never infra
	for _, who := range []string{adminU, auditU, eveU} {
		req, _ := http.NewRequest("GET", e.ts.URL+"/api/activity?format=jsonl&limit=200", nil)
		req.Header.Set("X-User", who)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		buf := make([]byte, 4096)
		for {
			n, err := resp.Body.Read(buf)
			b.Write(buf[:n])
			if err != nil {
				break
			}
		}
		resp.Body.Close()
		if resp.StatusCode != 200 || strings.Contains(b.String(), "infra change") || !strings.Contains(b.String(), "records only") {
			t.Errorf("%s: export %d: %s", who, resp.StatusCode, b.String())
		}
	}
	// history of the ledger (the commits list the record pages and the history endpoint read)
	for _, who := range []string{viewerU, editorU, adminU, infraU} {
		code, out, _ := e.do(t, "GET", "/api/history?limit=50", nil, map[string]string{"X-User": who})
		if code != 200 {
			t.Fatalf("%s: %d %v", who, code, out)
		}
		b, _ := json.Marshal(out)
		if strings.Contains(string(b), "infra change") || !strings.Contains(string(b), "records only") {
			t.Errorf("%s: history %s", who, b)
		}
	}
}

func TestInfraDirCommitDiffs(t *testing.T) {
	t.Parallel()
	e := newActEnv(t, actOpts{infraDir: true})
	e.infraDirCommits(t)
	hashOf := func(subject string) string {
		_, out := e.get(t, infraU, "/api/activity?limit=200")
		it := find(items(t, out), "subject", subject)
		if it == nil {
			t.Fatalf("no %q", subject)
		}
		return it["hash"].(string)
	}
	infraOnly := sh(t, e.laptop, "log", "--format=%H", "--grep=^infra change$")
	mixed := hashOf("records and infra")
	files := func(who, area, hash string) (int, []string) {
		code, out := e.get(t, who, "/api/activity/commit/"+area+"/"+hash)
		var paths []string
		if code == 200 {
			for _, f := range arr(t, out["files"]) {
				fm := f.(map[string]any)
				paths = append(paths, fm["path"].(string))
				if p, _ := fm["patch"].(string); strings.Contains(p, "# y") && area == "ledger" {
					t.Errorf("%s: the infra part of a mixed commit is in the ledger diff", who)
				}
			}
		}
		return code, paths
	}
	// a commit that touches only infra/ does not exist as a ledger commit, for anybody
	for _, who := range []string{viewerU, adminU, infraU, infraAuditU} {
		if code, _ := files(who, "ledger", infraOnly); code != 404 {
			t.Errorf("%s: ledger diff of an infra commit: %d", who, code)
		}
	}
	// a mixed commit: its record part to everybody, its infra part to the infra people in the infra area
	for _, who := range []string{viewerU, adminU, infraU, infraAuditU} {
		if code, p := files(who, "ledger", mixed); code != 200 || strings.Join(p, ",") != "notes.txt" {
			t.Errorf("%s: ledger diff of a mixed commit: %d %v", who, code, p)
		}
	}
	for _, who := range []string{infraU, infraAuditU} {
		if code, p := files(who, "infra", mixed); code != 200 || strings.Join(p, ",") != "inventory/host_vars/alpha.yml" {
			t.Errorf("%s: infra diff of a mixed commit: %d %v", who, code, p)
		}
		if code, p := files(who, "infra", infraOnly); code != 200 || strings.Join(p, ",") != "inventory/hosts.yml" {
			t.Errorf("%s: infra diff: %d %v", who, code, p)
		}
	}
	for _, who := range []string{viewerU, editorU, adminU, auditU} {
		if code, _ := files(who, "infra", infraOnly); code != 403 {
			t.Errorf("%s: infra diff: %d", who, code)
		}
	}
}

// With --infra-dir the infra pages read and write the ledger's clone: an edit is a commit under infra/ only, shown in the
// infra area and nowhere in the ledger.
func TestInfraDirEditorsCommitUnderInfraOnly(t *testing.T) {
	t.Parallel()
	e := newActEnv(t, actOpts{infraDir: true})
	hdr := map[string]string{"X-User": infraU}
	code, vars, _ := e.do(t, "GET", "/api/infra/hosts/beta/vars", nil, hdr)
	if code != 200 {
		t.Fatalf("%d %v", code, vars)
	}
	code, out, _ := e.do(t, "POST", "/api/infra/hosts/beta/vars", map[string]any{"base": vars["base"], "content": "tailscale_ip: 100.64.0.2\n"}, hdr)
	if code != 200 || out["commit"] == "" || out["commit"] == nil {
		t.Fatalf("%d %v", code, out)
	}
	tip := sh(t, e.bare, "rev-parse", "main")
	if out["commit"] != tip {
		t.Fatalf("%v is not the tip %s", out["commit"], tip)
	}
	if files := sh(t, e.bare, "show", "--name-only", "--format=", "main"); files != "infra/inventory/host_vars/beta.yml" {
		t.Fatalf("the commit touches %q", files)
	}
	if got := e.subjectsOf(t, infraU, "&area=infra"); len(got) == 0 || !strings.HasPrefix(got[0], "infra(host_vars/beta)") {
		t.Fatalf("%v", got)
	}
	for _, who := range []string{viewerU, adminU, infraU, infraAuditU} {
		for _, s := range e.subjectsOf(t, who, "&area=ledger") {
			if strings.HasPrefix(s, "infra(") {
				t.Errorf("%s: the ledger lists %q", who, s)
			}
		}
	}
	// an infra auditor edits nothing
	if code, _, _ := e.do(t, "POST", "/api/infra/hosts/beta/vars", map[string]any{"base": vars["base"], "content": "x: 1\n"}, map[string]string{"X-User": infraAuditU}); code != 403 {
		t.Fatalf("auditor: %d", code)
	}
	// and a record edit still lands in the ledger, not under infra/
	e.write(t, editorU, "after the infra edit")
	if files := sh(t, e.bare, "show", "--name-only", "--format=", "main"); strings.Contains(files, "infra/") {
		t.Fatalf("a record edit touches %q", files)
	}
}

// The store checks again, under its lock and after syncing, that the writer may still change infra; a person
// who lost that in the meantime gets 403 (not a 500) and nothing is committed.
func TestInfraDirWriteRefusedWhenTheGateSaysNo(t *testing.T) {
	t.Parallel()
	e := newActEnv(t, actOpts{infraDir: true})
	hdr := map[string]string{"X-User": infraU}
	_, vars, _ := e.do(t, "GET", "/api/infra/hosts/beta/vars", nil, hdr)
	e.store.SetInfraWriteGate(func(*auth.Identity) bool { return false })
	tip := sh(t, e.bare, "rev-parse", "main")
	code, out, _ := e.do(t, "POST", "/api/infra/hosts/beta/vars", map[string]any{"base": vars["base"], "content": "tailscale_ip: 100.64.0.2\n"}, hdr)
	if code != http.StatusForbidden || out["error"] != "forbidden" {
		t.Fatalf("%d %v", code, out)
	}
	if sh(t, e.bare, "rev-parse", "main") != tip {
		t.Fatal("a refused write committed")
	}
}

func TestInfraDirBehindComparesTheInfraTree(t *testing.T) {
	t.Parallel()
	status := filepath.Join(t.TempDir(), "status.json")
	e := newActEnv(t, actOpts{infraDir: true, statusFile: status})
	applied := sh(t, e.laptop, "rev-parse", "HEAD")
	writeStatus := func(commit string) {
		t.Helper()
		doc := map[string]any{"apiVersion": "v1", "time": time.Now().UTC().Format(time.RFC3339), "main": commit,
			"hosts": []any{map[string]any{"name": "alpha", "report": map[string]any{"appliedCommit": commit, "result": "ok", "time": time.Now().UTC().Format(time.RFC3339), "message": "applied"}}}}
		b, _ := json.Marshal(doc)
		if err := os.WriteFile(status, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	behind := func() bool {
		t.Helper()
		code, out, _ := e.do(t, "GET", "/api/infra/hosts", nil, map[string]string{"X-User": infraU})
		if code != 200 {
			t.Fatalf("%d %v", code, out)
		}
		return arr(t, out["hosts"])[0].(map[string]any)["behind"] == true
	}
	writeStatus(applied)
	if behind() {
		t.Fatal("behind at the tip")
	}
	// record edits, by the server and by hand: the tip moves, the infra tree does not
	e.write(t, editorU, "a record edit")
	e.laptopCommit(t, "2026-03-02T10:00:00Z", "records only", map[string]string{"notes.txt": "n\n"})
	if sh(t, e.bare, "rev-parse", "main") == applied {
		t.Fatal("the tip did not move")
	}
	if behind() {
		t.Fatal("a record edit makes the host look behind")
	}
	// an infra commit does
	e.laptopCommit(t, "2026-03-03T10:00:00Z", "infra change", map[string]string{"infra/inventory/hosts.yml": infraInventory + "# x\n"})
	if !behind() {
		t.Fatal("an infra change does not make the host behind")
	}
	// a host that applied it is not behind, even though records changed after
	writeStatus(sh(t, e.bare, "rev-parse", "main"))
	e.laptopCommit(t, "2026-03-04T10:00:00Z", "records again", map[string]string{"notes.txt": "o\n"})
	if behind() {
		t.Fatal("a record edit after the applied commit makes the host behind")
	}
	// a commit the clone does not have is behind, and says it is unknown
	writeStatus("0123456789abcdef0123456789abcdef01234567")
	code, hosts, _ := e.do(t, "GET", "/api/infra/hosts", nil, map[string]string{"X-User": infraU})
	if h := arr(t, hosts["hosts"])[0].(map[string]any); code != 200 || h["behind"] != true || h["commitUnknown"] != true {
		t.Fatalf("%d %v", code, h)
	}
	writeStatus(sh(t, e.bare, "rev-parse", "main"))
	// the single-host page agrees
	code, out, _ := e.do(t, "GET", "/api/infra/hosts/alpha", nil, map[string]string{"X-User": infraU})
	if code != http.StatusOK || out["behind"] != false {
		t.Fatalf("%d %v", code, out["behind"])
	}
}
