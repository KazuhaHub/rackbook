package main

import (
	"log/slog"
	"slices"

	"github.com/kazuhahub/rackbook/internal/api"
	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/sshpropose"
)

// offersSSHProposals says whether this server offers sshkeys_propose: it has the infra editors (with --infra-dir or
// with --infra-repo), takes writes and is its own authorization server, so that the proposer's role can be checked and
// a proposal ends with the grant it came from.
func offersSSHProposals(infra *api.InfraOptions, readOnly, builtin bool) bool {
	return infra != nil && infra.Write && !readOnly && builtin
}

// newSSHProposals is the store of the proposed keys: a proposal lives as long as its grant, and each new one is
// recorded in the audit log (without --state-dir there is none) and in the server log.
func newSSHProposals(grantsOf func(identity string) []string, auditLog *audit.Log, logger *slog.Logger) *sshpropose.Store {
	return &sshpropose.Store{
		Live: func(owner, grant string) bool { return slices.Contains(grantsOf(owner), grant) },
		OnNew: func(who *auth.Identity, p sshpropose.Proposal) {
			e := audit.Event{Event: "ssh_key_proposed", Area: "infra"}
			e.By(who)
			e.Detail = append(e.Detail, "name:"+p.Name, "fingerprint:"+p.Fingerprint, "client:"+p.Client)
			auditLog.Record(e)
			logger.Info("ssh key proposed over MCP", "user", who.ID, "name", p.Name, "fingerprint", p.Fingerprint, "client", p.Client)
		},
	}
}
