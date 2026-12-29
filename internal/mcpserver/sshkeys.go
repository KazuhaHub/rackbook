package mcpserver

import (
	"context"
	"errors"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/roles"
	"github.com/kazuhahub/rackbook/internal/sshpropose"
)

// sshkeys_propose only puts a public key in the server's memory (internal/sshpropose). It reads and writes no
// repository: the person adds the key on the console's SSH keys page, through the editor's own save.

const toolSSHKeysPropose = "sshkeys_propose"

type sshProposeIn struct {
	Key  string `json:"key" jsonschema:"one public key line: ed25519, ecdsa-p256 or their security-key (sk-) forms; no RSA, no options"`
	Name string `json:"name" jsonschema:"who and which computer, such as alice-laptop: a-z, 0-9 and dashes, starting with a letter or digit, at most 64"`
}

// The fingerprint is not part of the answer on purpose: the person has to bring it from the computer that owns the key.
type sshProposeOut struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	URL       string `json:"url"`
	ExpiresAt string `json:"expires_at"`
	SignInAs  string `json:"sign_in_as"`
	Next      string `json:"next"`
}

const sshProposeNext = "Nothing has been changed. Ask the person to open Rackbook the way they usually do, signed in as sign_in_as, and go to SSH keys (url is that page). " +
	"There they run ssh-keygen on the computer the key belongs to, paste the result, tick the hosts and save. " +
	"If no key is waiting there, they are signed in as someone else or are not allowed to manage the fleet, the proposal expired, the server restarted, or this client's access was ended."

func (t *tools) addSSHKeyTools(s *mcp.Server) {
	addTool[sshProposeIn, sshProposeOut](t, s, &mcp.Tool{Name: toolSSHKeysPropose,
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: new(false), IdempotentHint: true, OpenWorldHint: new(false)},
		Description: "Propose an SSH public key for the fleet's root key list. This changes nothing: the proposal waits in the server's memory for one hour. " +
			"The person who connected you must open the SSH keys page of the console, check the key's fingerprint on the computer it belongs to, choose the hosts and save. " +
			"Do not open the page, paste the fingerprint or confirm on their behalf. Send only a public key (the line of a .pub file), never a private key. " +
			"Whether the key or the name is already in the list is not checked here; the page says so."},
		t.sshKeysPropose)
}

func (t *tools) sshKeysPropose(_ context.Context, req *mcp.CallToolRequest, in sshProposeIn) (*mcp.CallToolResult, any, error) {
	if id := identityOf(req); id == nil || id.Grant == "" {
		return apiError("forbidden", sshpropose.ErrNoGrant.Error(), nil), nil, nil
	}
	id, g := t.gate(req, auth.ActCreate, roles.Manage, "")
	if g != nil {
		return apiError(g.code, g.msg, nil), nil, nil
	}
	p, err := t.sshProposals.Add(id, in.Key, in.Name)
	var bad *sshpropose.InputError
	switch {
	case errors.As(err, &bad):
		return apiError("invalid", bad.Msg, map[string]any{"code": bad.Code}), nil, nil
	case errors.Is(err, sshpropose.ErrFull):
		return apiError("rate_limited", err.Error(), nil), nil, nil
	case err != nil:
		return apiError("forbidden", err.Error(), nil), nil, nil
	}
	return nil, sshProposeOut{Name: p.Name, Type: p.Type, URL: t.consoleURL + "/infra/ssh-keys", ExpiresAt: p.Expires.UTC().Format(time.RFC3339),
		SignInAs: id.ID, Next: sshProposeNext}, nil
}
