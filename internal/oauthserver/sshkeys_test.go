package oauthserver_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/kazuhahub/rackbook/internal/roles"
)

// loginScope is login with the scope the client asks for, and returns what the consent page was told.
func (e *env) loginScope(user, scope string) (consent map[string]any, t tokenPair) {
	e.t.Helper()
	clientID := e.register("Key Client")
	v, ch := pkce()
	p := e.params(clientID, testRedirect, ch)
	p.scope = scope
	loc := e.startAuth(user, p).Header.Get("Location")
	req := strings.TrimPrefix(loc, "/oauth/consent?req=")
	consent = e.get(user, "/api/oauth/consent?req="+req).json()
	code := e.approve(user, p)
	r := e.exchange(clientID, code, v)
	if r.StatusCode != 200 {
		e.t.Fatalf("token: %d %s", r.StatusCode, r.body)
	}
	t = tokenPair{access: r.str("access_token"), refresh: r.str("refresh_token")}
	t.grant, _, _ = strings.Cut(t.refresh, ".")
	return consent, t
}

func TestSSHKeysProposeWithABuiltinGrant(t *testing.T) {
	t.Parallel()
	// a read scope of its own, so that a grant without the write scope can exist
	e := newEnv(t, opts{sshKeys: true, mcpYAML: "    scopes: {read: \"rackbook:read\", write: \"rackbook:write\"}\n"})
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, _ := ssh.NewPublicKey(pub)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	args := map[string]any{"key": line + " boss@laptop", "name": "boss-laptop"}

	for name, c := range map[string]struct {
		user, scope, code string
	}{
		"editor":          {"ed@example.com", "rackbook:read rackbook:write", "forbidden"},
		"viewer":          {"vic@example.com", "rackbook:read rackbook:write", "forbidden"},
		"read-only grant": {boss, "rackbook:read", "insufficient_scope"},
	} {
		consent, tok := e.loginScope(c.user, c.scope)
		if consent["canProposeSSHKeys"] != false {
			t.Errorf("%s: consent %v", name, consent)
		}
		cs := e.session(tok.access)
		if e.toolSet(cs)["sshkeys_propose"] {
			t.Errorf("%s sees the tool", name)
		}
		if out, isErr := e.callTool(cs, "sshkeys_propose", args); !isErr || out["error"] != c.code {
			t.Errorf("%s: %v, want %s", name, out, c.code)
		}
	}
	if len(e.sshKeys.List(boss))+len(e.sshKeys.List("ed@example.com")) != 0 {
		t.Fatal("a refused call left a proposal")
	}

	consent, tok := e.loginScope(boss, "rackbook:read rackbook:write")
	if consent["canProposeSSHKeys"] != true {
		t.Fatalf("consent: %v", consent)
	}
	cs := e.session(tok.access)
	if !e.toolSet(cs)["sshkeys_propose"] {
		t.Fatal("the administrator does not see the tool")
	}
	info, _ := e.callTool(cs, "ledger_info", nil)
	if !strings.Contains(toJSON(info["families"]), `"sshkeys"`) {
		t.Fatalf("families: %v", info["families"])
	}
	out, isErr := e.callTool(cs, "sshkeys_propose", args)
	if isErr || out["name"] != "boss-laptop" || out["type"] != "ssh-ed25519" || out["url"] != e.base+"/infra/ssh-keys" || out["sign_in_as"] != boss ||
		!strings.HasPrefix(out["next"].(string), "Nothing has been changed.") {
		t.Fatalf("%v", out)
	}
	if exp, err := time.Parse(time.RFC3339, out["expires_at"].(string)); err != nil || exp.Sub(e.clock.now()) < 59*time.Minute {
		t.Fatalf("expires: %v", out)
	}
	if strings.Contains(toJSON(out), ssh.FingerprintSHA256(k)) {
		t.Fatal("the answer carries the fingerprint")
	}
	list := e.sshKeys.List(boss)
	if len(list) != 1 || list[0].Key != line || list[0].Client != "Key Client" {
		t.Fatalf("%+v", list)
	}

	bad, isErr := e.callTool(cs, "sshkeys_propose", map[string]any{"key": "ssh-rsa zzmarkerzz", "name": "x"})
	if !isErr || bad["error"] != "invalid" || bad["details"].(map[string]any)["code"] != "ssh.key_rsa" || strings.Contains(toJSON(bad), "zzmarkerzz") {
		t.Fatalf("%v", bad)
	}

	// an administrator who is one no longer cannot propose, and ending the grant empties the list
	e.setRoles(&roles.Spec{Admin: []string{"ed@example.com"}, Editor: []string{boss}})
	if out, isErr := e.callTool(cs, "sshkeys_propose", args); !isErr || out["error"] != "forbidden" {
		t.Fatalf("demoted: %v", out)
	}
	if err := e.srv.RevokeGrant(tok.grant, "test"); err != nil {
		t.Fatal(err)
	}
	if len(e.sshKeys.List(boss)) != 0 {
		t.Fatal("a revoked grant keeps its proposals")
	}
}

func TestConsentSaysNothingOfSSHKeysWhenTheyAreOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t, opts{})
	consent, _ := e.loginScope(boss, "rackbook:write")
	if v, ok := consent["canProposeSSHKeys"]; !ok || v != false {
		t.Fatalf("%v", consent)
	}
}

func toJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
