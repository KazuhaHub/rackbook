package api

import (
	"encoding/json"
	"net/http"

	"github.com/kazuhahub/rackbook/internal/ansiblerepo"
	"github.com/kazuhahub/rackbook/internal/roles"
)

// The administrator SSH keys of the fleet (infra_ssh_admin_keys and infra_ssh_admin_hosts in
// inventory/group_vars/all.yml, written to root's authorized_keys by the infra repository's role). This is the only
// editor that touches that file; the checks are those of the role (ansiblerepo/sshadmin.go).

const maxSSHKeys = 500

func (s *server) infraSSHKeyRoutes(mux *routeMux) {
	mux.HandleFunc("GET /api/infra/ssh-keys", s.infraSSHKeys)
	mux.HandleFunc("POST /api/infra/ssh-keys/inspect", s.infraSSHKeyInspect)
	mux.HandleFunc("POST /api/infra/ssh-keys", s.infraSetSSHKeys)
	mux.HandleFunc("GET /api/infra/ssh-keys/proposals", s.infraSSHProposals)
	mux.HandleFunc("DELETE /api/infra/ssh-keys/proposals/{id}", s.infraSSHProposalDismiss)
}

type sshProposalOut struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Key              string `json:"key"`
	Type             string `json:"type"`
	Client           string `json:"client"`
	ExpiresInSeconds int    `json:"expiresInSeconds"`
}

// infraSSHProposals lists the keys proposed over MCP with the caller's own account. The fingerprint is left out: the
// person brings it from the computer that owns the key. It grants nothing, so it needs no fresh sign-in.
func (s *server) infraSSHProposals(w http.ResponseWriter, r *http.Request) {
	if !s.infraAdmin(w, r) {
		return
	}
	out := []sshProposalOut{}
	for _, p := range s.o.Infra.Proposals.List(roles.FoldASCII(s.who(r).ID)) {
		out = append(out, sshProposalOut{ID: p.ID, Name: p.Name, Key: p.Key, Type: p.Type, Client: p.Client, ExpiresInSeconds: max(0, int(p.Expires.Sub(s.now()).Seconds()))})
	}
	writeJSON(w, http.StatusOK, map[string]any{"proposals": out})
}

// infraSSHProposalDismiss drops one of the caller's own proposals.
func (s *server) infraSSHProposalDismiss(w http.ResponseWriter, r *http.Request) {
	if !s.infraAdmin(w, r) {
		return
	}
	if !s.o.Infra.Proposals.Remove(roles.FoldASCII(s.who(r).ID), r.PathValue("id")) {
		writeError(w, http.StatusNotFound, "not_found", "no such proposal")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// infraSSHKeys is the list as it is now. Public keys are not secret, so infra auditors may read it too.
func (s *server) infraSSHKeys(w http.ResponseWriter, r *http.Request) {
	if !s.infraReader(w, r) {
		return
	}
	st, err := s.o.Infra.Repo.SSHAdmin(r.Context())
	if err != nil {
		s.writeInfraError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

type sshKeyInspectBody struct {
	Key string `json:"key"`
}

// infraSSHKeyInspect says what a pasted public key line is (its type and SHA256 fingerprint) or why it is not accepted.
// It changes nothing, so it needs the administrator but not a fresh sign-in.
func (s *server) infraSSHKeyInspect(w http.ResponseWriter, r *http.Request) {
	if !s.infraAdmin(w, r) {
		return
	}
	var b sshKeyInspectBody
	if !readInfraBody(w, r, &b) {
		return
	}
	if len(b.Key) > 16<<10 {
		writeError(w, http.StatusUnprocessableEntity, "invalid", "not a public key line")
		return
	}
	info, issue := ansiblerepo.InspectSSHKey(b.Key)
	if issue != nil {
		writeError(w, http.StatusUnprocessableEntity, "invalid", issue.Message, "issues", []ansiblerepo.Issue{*issue})
		return
	}
	writeJSON(w, http.StatusOK, info)
}

type sshKeysBody struct {
	Base              string                    `json:"base"`
	Keys              []ansiblerepo.SSHAdminKey `json:"keys"`
	Hosts             []string                  `json:"hosts"`
	Preview           bool                      `json:"preview"`
	ConfirmSecretScan bool                      `json:"confirmSecretScan"`
}

// infraSetSSHKeys replaces the whole list and the host list: preview shows the diff and the checks, the commit
// does the same checks again on the branch tip. The same gate as every infra write: administrator, fresh sign-in.
func (s *server) infraSetSSHKeys(w http.ResponseWriter, r *http.Request) {
	who, ok := s.infraWriter(w, r)
	if !ok {
		return
	}
	var b sshKeysBody
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxInfraBody))
	dec.DisallowUnknownFields() // the role refuses an unknown field too
	if err := dec.Decode(&b); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body: "+err.Error())
		return
	}
	if dec.More() {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body: more than one value")
		return
	}
	if len(b.Keys) > maxSSHKeys || len(b.Hosts) > maxSSHKeys {
		writeError(w, http.StatusUnprocessableEntity, "edit_failed", "too many keys or hosts")
		return
	}
	if b.Keys == nil {
		b.Keys = []ansiblerepo.SSHAdminKey{}
	}
	if b.Hosts == nil {
		b.Hosts = []string{}
	}
	e := s.o.Infra.Repo.SSHAdminEdit(who, b.Base, b.Keys, b.Hosts, b.ConfirmSecretScan)
	s.finishEdit(w, r, e, b.Preview)
}
