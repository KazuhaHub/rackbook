package api_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/kazuhahub/rackbook/internal/api"
	"github.com/kazuhahub/rackbook/internal/auth"
)

func pubLine(t *testing.T, rsaKey bool, comment string) string {
	t.Helper()
	var pub ssh.PublicKey
	if rsaKey {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		pub, _ = ssh.NewPublicKey(&k.PublicKey)
	} else {
		p, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, _ = ssh.NewPublicKey(p)
	}
	l := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if comment != "" {
		l += " " + comment
	}
	return l
}

const sshPath = "/api/infra/ssh-keys"

func entry(name, key string) map[string]any { return map[string]any{"name": name, "key": key} }

func TestInfraSSHKeysEditor(t *testing.T) {
	t.Parallel()
	e := newWEnv(t, nil)
	k1, k2 := pubLine(t, false, "alice@laptop"), pubLine(t, false, "")
	code, st, _ := e.do(t, "GET", sshPath, nil, me)
	if code != 200 || st["configured"] != false || len(arr(t, st["keys"])) != 0 || len(arr(t, st["hosts"])) != 0 || len(arr(t, st["managed"])) != 2 || st["base"] != "" {
		t.Fatalf("%d %v", code, st)
	}
	// the key a person pastes: type and fingerprint come back before anything is saved
	code, info, _ := e.do(t, "POST", sshPath+"/inspect", map[string]any{"key": "  " + k1 + "\n"}, me)
	pub, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(k1))
	if code != 200 || info["type"] != "ssh-ed25519" || info["fingerprint"] != ssh.FingerprintSHA256(pub) || info["comment"] != "alice@laptop" || info["key"] != k1 {
		t.Fatalf("%d %v", code, info)
	}
	if code, body, _ := e.do(t, "POST", sshPath+"/inspect", map[string]any{"key": pubLine(t, true, "")}, me); code != http.StatusUnprocessableEntity || arr(t, body["issues"])[0].(map[string]any)["code"] != "ssh.key_rsa" {
		t.Fatalf("rsa: %d %v", code, body)
	}

	base := st["base"].(string)
	edit := map[string]any{"base": base, "keys": []any{entry("alice-laptop", k1)}, "hosts": []any{"alpha"}, "preview": true}
	code, pv, _ := e.do(t, "POST", sshPath, edit, me)
	if code != 200 || pv["blocked"] != false || pv["commit"] != nil {
		t.Fatalf("preview %d %v", code, pv)
	}
	d := arr(t, pv["diffs"])[0].(map[string]any)
	if d["path"] != "inventory/group_vars/all.yml" || d["status"] != "added" || !strings.Contains(d["diff"].(string), "+infra_ssh_admin_hosts:") {
		t.Fatalf("%v", d)
	}
	if e.remote(t, "%s") != "seed" {
		t.Fatal("a preview committed")
	}
	edit["preview"] = false
	code, res, _ := e.do(t, "POST", sshPath, edit, me)
	if code != 200 || res["commit"] == nil || res["commit"] == "" {
		t.Fatalf("%d %v", code, res)
	}
	// the commit names what changed and is the person's
	if e.remote(t, "%s") != "infra(group_vars/all): ssh admin keys +alice-laptop; hosts +alpha" || e.remote(t, "%an <%ae>") != "me@kazuha.org <me@kazuha.org>" {
		t.Fatalf("%s | %s", e.remote(t, "%s"), e.remote(t, "%an <%ae>"))
	}
	if got := sh(t, e.bare, "show", "HEAD:inventory/group_vars/all.yml"); !strings.Contains(got, strings.Join(strings.Fields(k1)[:2], " ")) || strings.Contains(got, "alice@laptop") || !strings.Contains(got, "infra_ssh_admin_hosts:\n  - \"alpha\"") {
		t.Fatalf("%s", got)
	}
	// the list reads back with fingerprints; an auditor-level read gets the same
	code, st, _ = e.do(t, "GET", sshPath, nil, me)
	ks := arr(t, st["keys"])
	if code != 200 || st["configured"] != true || len(ks) != 1 || ks[0].(map[string]any)["fingerprint"] != ssh.FingerprintSHA256(pub) || ks[0].(map[string]any)["type"] != "ssh-ed25519" || arr(t, st["hosts"])[0] != "alpha" {
		t.Fatalf("%d %v", code, st)
	}

	// refusals: nothing is committed, each says why
	head := e.remote(t, "%H")
	base = st["base"].(string)
	opt := func(name, key string, options []any, from string) map[string]any {
		m := entry(name, key)
		if options != nil {
			m["options"] = options
		}
		if from != "" {
			m["from"] = from
		}
		return m
	}
	for name, c := range map[string]struct {
		keys, hosts []any
		code        string
	}{
		"empty list (lockout)": {[]any{}, []any{"alpha"}, "ssh.empty"},
		"missing list":         {nil, []any{"alpha"}, "ssh.empty"},
		"RSA":                  {[]any{entry("a", k1), entry("rsa", pubLine(t, true, ""))}, []any{"alpha"}, "ssh.key_format"},
		"host not managed":     {[]any{entry("a", k1)}, []any{"alpha", "derp-only"}, "ssh.host_unmanaged"},
		"host twice":           {[]any{entry("a", k1)}, []any{"alpha", "alpha"}, "ssh.hosts_dup"},
		"duplicate key":        {[]any{entry("a", k1), entry("b", k1)}, []any{"alpha"}, "ssh.key_dup"},
		"options on ed25519":   {[]any{opt("a", k1, []any{"verify-required"}, "")}, []any{"alpha"}, "ssh.options_not_sk"},
		"bad from":             {[]any{opt("a", k1, nil, "example.com")}, []any{"alpha"}, "ssh.from_format"},
		"bad name":             {[]any{entry("Alice Laptop", k1)}, []any{"alpha"}, "ssh.name"},
	} {
		code, body, _ := e.do(t, "POST", sshPath, map[string]any{"base": base, "keys": c.keys, "hosts": c.hosts}, me)
		found := false
		if code == http.StatusUnprocessableEntity && body["error"] == "invalid" {
			for _, i := range arr(t, body["issues"]) {
				m := i.(map[string]any)
				found = found || (m["code"] == c.code && m["severity"] == "error")
			}
		}
		if !found {
			t.Errorf("%s: %d %v", name, code, body)
		}
	}
	if e.remote(t, "%H") != head {
		t.Fatal("a refused edit committed")
	}
	// a field the role does not know is not passed on
	if code, body, _ := e.do(t, "POST", sshPath, map[string]any{"base": base, "keys": []any{map[string]any{"name": "a", "key": k1, "comment": "x"}}, "hosts": []any{}}, me); code != http.StatusBadRequest || body["error"] != "bad_request" {
		t.Errorf("unknown field: %d %v", code, body)
	}
	// the audit entry of a refusal names what was tried, not more
	var found bool
	e.audit.mu.Lock()
	for _, a := range e.audit.e {
		if a.Outcome == "validation_failed" && strings.HasPrefix(a.Action, "infra(group_vars/all): ssh admin keys") {
			found = true
			if len(a.Detail) == 0 || strings.Contains(strings.Join(a.Detail, " "), k1) || strings.Contains(a.Action, k1) {
				t.Errorf("audit entry: %+v", a)
			}
		}
	}
	e.audit.mu.Unlock()
	if !found {
		t.Errorf("no audit entry: %v", e.audit.outcomes())
	}

	// adding and removing: the second edit shows both in the commit
	code, res, _ = e.do(t, "POST", sshPath, map[string]any{"base": base, "keys": []any{entry("new-key", k2)}, "hosts": []any{"alpha", "beta"}}, me)
	if code != 200 || e.remote(t, "%s") != "infra(group_vars/all): ssh admin keys +new-key -alice-laptop; hosts +beta" {
		t.Fatalf("%d %v %s", code, res, e.remote(t, "%s"))
	}
	// the old base is a conflict, with a diff
	code, c, _ := e.do(t, "POST", sshPath, map[string]any{"base": base, "keys": []any{entry("x", k1)}, "hosts": []any{"alpha"}}, me)
	if code != http.StatusConflict || c["error"] != "conflict" || arr(t, c["files"])[0] != "inventory/group_vars/all.yml" {
		t.Fatalf("%d %v", code, c)
	}
	// no change
	base = e.base(t, sshPath)
	if code, nc, _ := e.do(t, "POST", sshPath, map[string]any{"base": base, "keys": []any{entry("new-key", k2)}, "hosts": []any{"alpha", "beta"}}, me); code != http.StatusUnprocessableEntity || nc["error"] != "no_change" {
		t.Fatalf("%d %v", code, nc)
	}
}

// Only the rest of all.yml is the person's: what is in it besides the two variables is left alone.
func TestInfraSSHKeysEditKeepsTheRestOfAllYml(t *testing.T) {
	t.Parallel()
	k1, k2 := pubLine(t, false, ""), pubLine(t, false, "")
	all := "# fleet variables\nntp: pool   # time\n\n# who may log in\ninfra_ssh_admin_keys:\n  - name: old\n    key: \"" + k1 + "\"\n\n# where\ninfra_ssh_admin_hosts: []\n\nlast: 1\n"
	e := newWEnvX(t, wExtra{seed: map[string]string{"inventory/group_vars/all.yml": all}}, nil)
	code, st, _ := e.do(t, "GET", sshPath, nil, me)
	if code != 200 || st["configured"] != true || len(arr(t, st["keys"])) != 1 || len(arr(t, st["problems"])) != 1 || arr(t, st["problems"])[0].(map[string]any)["code"] != "ssh.no_hosts" {
		t.Fatalf("%d %v", code, st)
	}
	code, res, _ := e.do(t, "POST", sshPath, map[string]any{"base": st["base"], "keys": []any{entry("old", k1), entry("second", k2)}, "hosts": []any{"beta"}}, me)
	if code != 200 {
		t.Fatalf("%d %v", code, res)
	}
	want := "# fleet variables\nntp: pool   # time\n\n# who may log in\ninfra_ssh_admin_keys:\n  - name: old\n    key: \"" + k1 + "\"\n  - name: \"second\"\n    key: \"" + k2 + "\"\n\n# where\ninfra_ssh_admin_hosts:\n  - \"beta\"\n\nlast: 1\n"
	if got := sh(t, e.bare, "show", "HEAD:inventory/group_vars/all.yml"); got+"\n" != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestInfraSSHKeysGate(t *testing.T) {
	t.Parallel()
	e := newWEnv(t, nil)
	k := pubLine(t, false, "")
	body := map[string]any{"base": "", "keys": []any{entry("a", k)}, "hosts": []any{"alpha"}, "preview": true}
	if code, b, _ := e.do(t, "POST", sshPath, body, me); code != 200 {
		t.Fatalf("the listed, freshly signed-in person: %d %v", code, b)
	}
	denied := map[string]map[string]string{
		"not an infra admin": {"X-User": "editor@kazuha.org"},
		"API token":          {"Authorization": "Bearer token"},
		"OAuth token":        {"Authorization": "Bearer oauth"},
		"MCP token":          {"Authorization": "Bearer mcphub"},
		"passkey":            {"X-User": "me@kazuha.org", "X-Method": auth.MethodPasskey},
		"another issuer":     {"X-User": "me@kazuha.org", "X-Issuer": "https://evil.test"},
		"another client":     {"X-User": "me@kazuha.org", "X-Client": "other-app"},
	}
	for name, hdr := range denied {
		if code, b, _ := e.do(t, "POST", sshPath, body, hdr); code != http.StatusForbidden || b["error"] != "forbidden" {
			t.Errorf("%s: %d %v", name, code, b)
		}
		if code, _, _ := e.do(t, "GET", sshPath, nil, hdr); code != http.StatusForbidden {
			t.Errorf("%s reads: %d", name, code)
		}
		if code, _, _ := e.do(t, "POST", sshPath+"/inspect", map[string]any{"key": k}, hdr); code != http.StatusForbidden {
			t.Errorf("%s inspects: %d", name, code)
		}
	}
	if code, _, _ := e.do(t, "POST", sshPath, body, nil); code != http.StatusUnauthorized {
		t.Errorf("no session: %d", code)
	}
	// a sign-in older than the window is not enough, for the preview as for the commit; reading and inspecting still work
	old := map[string]string{"X-User": "me@kazuha.org", "X-Signed-In-Age": "46800"}
	for _, preview := range []bool{true, false} {
		body["preview"] = preview
		code, b, _ := e.do(t, "POST", sshPath, body, old)
		if code != http.StatusForbidden || b["error"] != "fresh_signin_required" || b["maxAgeSeconds"].(float64) != 43200 {
			t.Errorf("preview=%v: %d %v", preview, code, b)
		}
	}
	if code, _, _ := e.do(t, "GET", sshPath, nil, old); code != 200 {
		t.Errorf("read: %d", code)
	}
	if code, _, _ := e.do(t, "POST", sshPath+"/inspect", map[string]any{"key": k}, old); code != 200 {
		t.Errorf("inspect: %d", code)
	}
	if e.remote(t, "%s") != "seed" {
		t.Fatal("a refused request committed something")
	}
	if got := e.audit.outcomes(); len(got) == 0 {
		t.Error("the refusals are not in the audit log")
	}
}

func TestInfraSSHKeysEditorsOffAndReadOnly(t *testing.T) {
	t.Parallel()
	for name, mut := range map[string]func(o *api.Options, io *api.InfraOptions){
		"editors off":      func(o *api.Options, io *api.InfraOptions) { io.Write = false },
		"read-only server": func(o *api.Options, io *api.InfraOptions) { o.ReadOnly = true },
	} {
		e := newWEnv(t, mut)
		code, body, _ := e.do(t, "POST", sshPath, map[string]any{"base": "", "keys": []any{entry("a", pubLine(t, false, ""))}, "hosts": []any{}}, me)
		if code != http.StatusForbidden || body["error"] != "read_only" {
			t.Errorf("%s: %d %v", name, code, body)
		}
	}
}

// The variables are still refused in every other place, with a pointer to the page.
func TestInfraSSHKeysStayRefusedElsewhere(t *testing.T) {
	t.Parallel()
	e := newWEnv(t, nil)
	path := "/api/infra/hosts/alpha/vars"
	base := e.base(t, path)
	code, body, _ := e.do(t, "POST", path, map[string]any{"base": base, "content": wAlpha + "infra_ssh_admin_hosts: [alpha]\n"}, me)
	if code != http.StatusUnprocessableEntity || body["error"] != "invalid" {
		t.Fatalf("%d %v", code, body)
	}
	i := arr(t, body["issues"])[0].(map[string]any)
	if i["code"] != "vars.infra_key" || !strings.Contains(i["message"].(string), "/infra/ssh-keys") || i["params"].(map[string]any)["name"] != "infra_ssh_admin_hosts" {
		t.Fatalf("%v", i)
	}
	// the agent, console and hub variables keep their message
	code, body, _ = e.do(t, "POST", path, map[string]any{"base": base, "content": wAlpha + "infra_agent_mode: x\n"}, me)
	if i = arr(t, body["issues"])[0].(map[string]any); code != http.StatusUnprocessableEntity || i["code"] != "vars.infra_key" || strings.Contains(i["message"].(string), "/infra/ssh-keys") || !strings.Contains(i["message"].(string), "PR in group_vars") {
		t.Fatalf("%d %v", code, body)
	}
	// nothing here wrote anything
	if e.remote(t, "%s") != "seed" {
		t.Fatal("committed")
	}
}
