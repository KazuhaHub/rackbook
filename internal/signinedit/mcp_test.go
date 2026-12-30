package signinedit

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/yamledit"
)

// The shape of a deployed file: auth.mcp is the last block, has comments, and has no direct_push.
const mcpBlock = `
auth:
  mode: oidc
  oidc:
    issuer: https://login.example.com/
    client_id: client-1
  roles:
    admin: [boss@example.com]
  # MCP clients sign in with the built-in server.
  mcp:
    name: Example
    resource: https://ledger.example.com/mcp
    builtin_issuer:
      enabled: true
      # only these clients
      allowed_clients:
        - https://client.example.com/web-metadata      # web
        - https://client.example.com/cli-metadata      # CLI
`

const ourItem = `      - {roles: [admin], collections: ["*"]}` + "\n"

// flip plans the switch against cfg and returns the plan and the file as it was.
func flip(t *testing.T, cfg *config.Config, on bool) (*Plan, string) {
	t.Helper()
	before, err := os.ReadFile(cfg.Path)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Build(cfg, req(cfg, func(s *Settings) { s.MCP.AdminsDirect = on }, facts()))
	if err != nil {
		t.Fatal(err)
	}
	return p, string(before)
}

// save writes the plan's file and loads it again.
func save(t *testing.T, cfg *config.Config, p *Plan) *config.Config {
	t.Helper()
	if p.Refusal != nil || p.Out == nil {
		t.Fatalf("%+v %v", p.Refusal, p.Changed)
	}
	if err := os.WriteFile(cfg.Path, p.Out, 0o644); err != nil {
		t.Fatal(err)
	}
	next, err := config.Load(cfg.Path)
	if err != nil {
		t.Fatal(err)
	}
	return next
}

func TestAdminsDirectOnThenOffGivesBackTheFile(t *testing.T) {
	hand := "    direct_push:\n      # by hand\n      - {users: [\"mcphub:alice\"], collections: [todo]}   # alice\n"
	blockHand := "    direct_push:\n    - roles: [editor]\n      collections: [todo]\n"
	for name, block := range map[string]string{
		"no key":                  mcpBlock,
		"comments after":          mcpBlock + "    # direct_push:\n    #   - example\n\n# the end\n",
		"another key follows":     mcpBlock + "  auditors: [a@example.com]\n",
		"a hand-written entry":    mcpBlock + hand,
		"block entry at key col":  mcpBlock + blockHand,
		"entries before more mcp": strings.Replace(mcpBlock, "    builtin_issuer:\n", hand+"    builtin_issuer:\n", 1),
		"crlf":                    strings.ReplaceAll(mcpBlock, "\n", "\r\n"),
	} {
		t.Run(name, func(t *testing.T) {
			cfg := load(t, block)
			p, orig := flip(t, cfg, true)
			if len(p.Changes) != 1 || p.Changes[0].Path != "mcp.admins_direct" || strings.Join(p.Areas, ",") != "mcp" {
				t.Fatalf("%+v %v", p.Changes, p.Areas)
			}
			if !strings.Contains(strings.ReplaceAll(string(p.Out), "\r\n", "\n"), `{roles: [admin], collections: ["*"]}`) {
				t.Fatalf("%s", p.Out)
			}
			others := len(cfg.Auth.MCP.DirectPush)
			cfg = save(t, cfg, p)
			if !FromConfig(cfg).MCP.AdminsDirect || len(cfg.Auth.MCP.DirectPush) != others+1 || len(OtherDirectPush(cfg)) != others {
				t.Fatalf("%+v", cfg.Auth.MCP.DirectPush)
			}
			p, _ = flip(t, cfg, false)
			if string(p.Out) != orig {
				t.Fatalf("on then off:\n%q\nwant\n%q", p.Out, orig)
			}
		})
	}
}

func TestAdminsDirectLines(t *testing.T) {
	p, orig := flip(t, load(t, mcpBlock), true)
	if want := orig + "    direct_push:\n" + ourItem; string(p.Out) != want {
		t.Fatalf("%q\nwant %q", p.Out, want)
	}
	for name, tc := range map[string]struct{ from, to string }{
		"empty key":  {"    direct_push:\n", "    direct_push:\n" + ourItem},
		"empty list": {"    direct_push: []\n", "    direct_push:\n" + ourItem},
		"null":       {"    direct_push: ~\n  auditors: [a@example.com]\n", "    direct_push:\n" + ourItem + "  auditors: [a@example.com]\n"},
	} {
		t.Run(name, func(t *testing.T) {
			p, _ := flip(t, load(t, mcpBlock+tc.from), true)
			if p.Refusal != nil || !strings.HasSuffix(string(p.Out), "# CLI\n"+tc.to) {
				t.Fatalf("%+v\n%s", p.Refusal, p.Out)
			}
		})
	}
}

// Off removes the switch's entry only; comments written in the list stay, and so do the entries written by hand.
func TestAdminsDirectOff(t *testing.T) {
	cases := map[string]struct{ from, to string }{
		"only ours": {"    direct_push:\n" + ourItem, ""},
		"only ours with comments": {"    direct_push: # who\n      # admins\n" + ourItem + "  auditors: [a@example.com]\n",
			"    # who\n      # admins\n  auditors: [a@example.com]\n"},
		"first of two": {"    direct_push:\n      - collections: ['*']\n        roles: [admin]\n      - {roles: [editor], collections: [todo]} # e\n",
			"    direct_push:\n      - {roles: [editor], collections: [todo]} # e\n"},
		"twice": {"    direct_push:\n" + ourItem + "      - {roles: [editor], collections: [todo]}\n" + ourItem,
			"    direct_push:\n      - {roles: [editor], collections: [todo]}\n"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			p, _ := flip(t, load(t, mcpBlock+tc.from), false)
			if p.Refusal != nil || !strings.HasSuffix(string(p.Out), "# CLI\n"+tc.to) {
				t.Fatalf("%+v\n%q", p.Refusal, p.Out)
			}
		})
	}
}

// An entry that only resembles the switch's is a hand-written one.
func TestAdminsDirectOtherEntries(t *testing.T) {
	cfg := load(t, mcpBlock+`    direct_push:
      - {roles: [admin, editor], collections: ["*"]}
      - {roles: [admin], collections: [todo]}
      - {roles: [admin], users: ["mcphub:bob"], collections: ["*"]}
`)
	if FromConfig(cfg).MCP.AdminsDirect || len(OtherDirectPush(cfg)) != 3 {
		t.Fatalf("%+v", OtherDirectPush(cfg))
	}
	p, _ := flip(t, cfg, false)
	if p.Changed || p.Out != nil {
		t.Fatalf("%+v", p.Changes)
	}
}

func TestAdminsDirectRefusals(t *testing.T) {
	for name, block := range map[string]string{
		"flow list":           mcpBlock + "    direct_push: [{roles: [editor], collections: [todo]}]\n",
		"flow mcp":            "\nauth:\n  mcp: {resource: \"https://l.example.com/mcp\", builtin_issuer: {enabled: true}}\n",
		"comment on []":       mcpBlock + "    direct_push: [] # nobody\n",
		"comment on the key":  mcpBlock + "    direct_push: # nobody\n",
		"comment, more keys":  mcpBlock + "    direct_push: # nobody\n  auditors: [a@example.com]\n",
		"comment on null":     mcpBlock + "    direct_push: ~ # nobody\n",
		"flow list, only one": mcpBlock + "    direct_push: [{roles: [admin], collections: [\"*\"]}]\n",
	} {
		t.Run(name, func(t *testing.T) {
			cfg := load(t, block)
			on := !FromConfig(cfg).MCP.AdminsDirect
			_, err := Build(cfg, req(cfg, func(s *Settings) { s.MCP.AdminsDirect = on }, facts()))
			if !errors.Is(err, yamledit.ErrUnsupported) {
				t.Fatalf("%v", err)
			}
		})
	}
	// without MCP the switch cannot be changed, and other settings still can
	for name, block := range map[string]string{"no auth.mcp": baseBlock, "no issuer": "\nauth:\n  mcp:\n    name: x\n"} {
		t.Run(name, func(t *testing.T) {
			cfg := load(t, block)
			p, _ := flip(t, cfg, true)
			if p.Refusal == nil || p.Refusal.Code != CodeMCPDisabled || p.Refusal.Field != "mcp.admins_direct" || p.Out != nil {
				t.Fatalf("%+v", p.Refusal)
			}
		})
	}
}

// Somebody adding the entry by hand makes a draft stale.
func TestAdminsDirectIsPartOfTheVersion(t *testing.T) {
	a := FromConfig(load(t, mcpBlock))
	b := FromConfig(load(t, mcpBlock+"    direct_push:\n"+ourItem))
	if Version(a) == Version(b) {
		t.Fatal("same version")
	}
}
