package mcpserver

import (
	"context"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kazuhahub/rackbook/internal/gitstore"
	"github.com/kazuhahub/rackbook/internal/ledger"
	"github.com/kazuhahub/rackbook/internal/sshpropose"
	"github.com/kazuhahub/rackbook/internal/testutil"
)

func TestSSHKeysProposeNeedsAStoreAWritableServerAndAnIdentity(t *testing.T) {
	t.Parallel()
	l := ledger.Load(testutil.LoadConfig(t, testutil.CopyExample(t)), nil)
	src := func() *ledger.Ledger { return l }
	store := &sshpropose.Store{}
	session := func(o Options) *mcp.ClientSession {
		t.Helper()
		o.Source, o.Version = src, "test"
		ct, st := mcp.NewInMemoryTransports()
		if _, err := NewWithOptions(o).Connect(context.Background(), st, nil); err != nil {
			t.Fatal(err)
		}
		cs, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, nil).Connect(context.Background(), ct, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cs.Close() })
		return cs
	}
	has := func(cs *mcp.ClientSession) bool {
		t.Helper()
		res, err := cs.ListTools(context.Background(), nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, tool := range res.Tools {
			if tool.Name == toolSSHKeysPropose {
				return true
			}
		}
		return false
	}
	for name, o := range map[string]Options{
		"read-only":  {Backend: &gitstore.Store{}, ReadOnly: true, SSHProposals: store},
		"no backend": {SSHProposals: store},
		"no store":   {Backend: &gitstore.Store{}},
	} {
		if has(session(o)) {
			t.Errorf("%s: the tool is registered", name)
		}
	}
	cs := session(Options{Backend: &gitstore.Store{}, SSHProposals: store})
	if !has(cs) {
		t.Fatal("not registered")
	}
	// a session without an identity (stdio never registers the tool; this is the handler's own check)
	out, isErr := structured(t, cs, toolSSHKeysPropose, map[string]any{"key": "ssh-ed25519 AAAA", "name": "a"})
	if !isErr || out["error"] != "forbidden" {
		t.Fatalf("%v", out)
	}
}
