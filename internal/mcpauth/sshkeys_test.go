package mcpauth_test

import (
	"context"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/auth/oauth/oauthtest"
)

// sshkeys_propose is for a client with a grant of Rackbook's own authorization server, and for nothing else: not an
// outside issuer, even one named like the built-in one, not MCPHub and not an API token. All of them are administrators
// here, except the token, whose role is capped at editor.
func TestSSHKeysProposeOnlyForBuiltinGrants(t *testing.T) {
	t.Parallel()
	other := oauthtest.New(t)
	h := newHarness(t, hopts{git: true, sshKeys: true,
		rolesYAML:   "    admin: [boss@example.com, \"mcphub:alice\", \"oauth:rackbook:boss@example.com\"]\n",
		extraIssuer: "issuer: " + other.URL + ", alias: rackbook"})
	secret, _ := h.createToken(map[string]any{"name": "ssh", "scope": "write"})
	for name, bearer := range map[string]string{
		"outside issuer named rackbook": other.Mint(oauthtest.Options{Audience: resourceURL, Now: h.now, Subject: "boss@example.com", Scope: "rackbook:read rackbook:write"}),
		"MCPHub":                        h.jwt(oauthtest.Options{Subject: "alice", Scope: "rackbook:read rackbook:write"}),
		"API token":                     secret,
	} {
		cs := h.mcpSession(bearer)
		res, err := cs.ListTools(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, tool := range res.Tools {
			if tool.Name == "sshkeys_propose" {
				t.Errorf("%s sees the tool", name)
			}
		}
		out, isErr := call(t, cs, "sshkeys_propose", map[string]any{"key": "ssh-ed25519 AAAA", "name": "a"})
		if msg, _ := out["message"].(string); !isErr || out["error"] != "forbidden" || !strings.Contains(msg, "authorization page") {
			t.Errorf("%s: %v", name, out)
		}
		info, _ := call(t, cs, "ledger_info", nil)
		if caller, _ := info["caller"].(map[string]any); caller["role"] != "admin" && name != "API token" {
			t.Errorf("%s is not an administrator, so this proves nothing: %v", name, info)
		}
	}
}
