package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/kazuhahub/rackbook/internal/ansiblerepo"
	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/hubstatus"
	"github.com/kazuhahub/rackbook/internal/sshpropose"
)

// The infra pages (README, "Infrastructure"): a read-only view of an Ansible +
// SOPS repository and of the infra hub's status. They are not part of the
// ledger and never appear on /mcp. Only a person named in --infra-admins or
// --infra-auditors who signed in through the OIDC login may read them; roles,
// API tokens and OAuth tokens do not count. With --infra-dir the people are the
// admin role of auth.roles and auth.auditors of rackbook.yml instead (the
// one-list form, auth.InfraAccess): a person's own session (single sign-on,
// passkey or local account), never a token or a grant. An infra auditor reads everything
// an infra administrator reads except the secrets, and changes nothing.
//
// Every route here is one of four classes (TestInfraRouteClasses walks them):
//
//	read    infraReader: infra administrators and infra auditors
//	secret  infraAdmin: the secrets (list of keys, reveal, edit, re-encrypt) and
//	        the raw host_vars file of the editor (defence in depth: it sends no
//	        content when the hide scan finds anything, but it is edit support)
//	write   infraAdmin: edits, groups, reverts, with a fresh sign-in (auth.FreshSignInWindow)
//	console infraAdmin: the remote console of a machine, with the same fresh sign-in
//	        (only when --infra-console is on)
//
// The boundary for plaintext in host_vars is the hide scan: a secret the scan
// does not recognise reaches an infra auditor through GET /api/infra/hosts/{name}
// (HostDetail.Vars) and through infra commit diffs, exactly as it reaches infra
// administrators.

// InfraOptions turns the infra pages on.
type InfraOptions struct {
	Repo *ansiblerepo.Repo
	// Access, when set, says who may use /infra and replaces Admins and Auditors: the one-list
	// form of --infra-dir, where the administrators are the admin role of auth.roles and the
	// auditors are auth.auditors, read from the live configuration.
	Access *auth.InfraAccess
	Admins *auth.InfraAdmins
	// Auditors (--infra-auditors, may be nil) read what Admins read except the
	// secrets. They are pinned to the same identity provider as Admins and are
	// OIDC sessions only.
	Auditors *auth.InfraAdmins
	// StatusFile is the hub's status.json (`infra-hub status -o json`), kept
	// fresh by a timer outside Rackbook. Empty = no hub status.
	StatusFile string
	// Write turns the editors on (the Repo must have a write credential). They
	// are open to the same people as the pages, and only to a session younger
	// than Admins.WriteAge().
	Write bool
	// Audit receives the actions that did not end in a commit (nil = none).
	Audit ansiblerepo.Auditor
	// RevealStatePath keeps the counts of revealed secrets across restarts
	// (a file in --state-dir; empty = memory only).
	RevealStatePath string
	// Console turns the remote console of the machines on (nil = off: its routes do not exist).
	Console *ConsoleOptions
	// Proposals holds the SSH public keys proposed over MCP that wait for a person (nil = none ever).
	Proposals *sshpropose.Store
}

// access is who may use /infra: Access, or the pair of lists Admins and Auditors.
func (o *InfraOptions) access() *auth.InfraAccess {
	if o.Access != nil {
		return o.Access
	}
	return &auth.InfraAccess{Admins: o.Admins, Auditors: o.Auditors}
}

func (s *server) infraRoutes(mux *routeMux) {
	if s.o.Infra == nil {
		return
	}
	mux.HandleFunc("GET /api/infra/hosts", s.infraHosts)
	mux.HandleFunc("GET /api/infra/hosts/{name}", s.infraHost)
	mux.HandleFunc("GET /api/infra/certs", s.infraCerts)
	mux.HandleFunc("GET /api/infra/iplists", s.infraIPLists)
	mux.HandleFunc("GET /api/infra/commits", s.infraCommits)
	s.infraWriteRoutes(mux)
	s.infraSecretsRoutes(mux)
	if s.o.Infra.Console != nil {
		s.infraConsoleRoutes(mux)
	}
}

// canInfraAdmin reports whether the caller is an infra administrator.
func (s *server) canInfraAdmin(r *http.Request) bool {
	return s.infraVia(s.who(r)) != ""
}

// infraVia is how who is an infra administrator now (identity, group or app_role),
// or "" when they are not. The claim entry lapses --infra-claims-absolute after the sign-in:
// it is decided here on every request from the signed session, so a replayed cookie
// gets no more than the original did.
func (s *server) infraVia(who *auth.Identity) string {
	if s.o.Infra == nil {
		return ""
	}
	admin, _ := s.o.Infra.access().Via(who, s.now())
	return admin
}

// recordedVia is the way the gate admitted who when it stamped them, else (a refusal) what
// they are now.
func (s *server) recordedVia(who *auth.Identity) string {
	if who != nil && who.InfraVia != "" {
		return who.InfraVia
	}
	return s.infraVia(who)
}

// stampInfra is a copy of who that carries the way the gate admitted them (via, as decided
// once by infraAdminVia), for the audit trail of what they do next. It is not evaluated
// again, so the record says what the gate decided: a write admitted just before the claim
// lapses runs to completion, and is recorded as admitted.
func stampInfra(who *auth.Identity, via string) *auth.Identity {
	if who == nil {
		return nil
	}
	c := *who
	c.InfraVia = via
	return &c
}

// canInfra reports whether the caller may read the infra pages: an infra
// administrator or an infra auditor.
func (s *server) canInfra(r *http.Request) bool {
	if s.o.Infra == nil {
		return false
	}
	admin, auditor := s.o.Infra.access().Via(s.who(r), s.now())
	return admin != "" || auditor != ""
}

// infraForbidden answers a caller who is not admitted to /infra. A local account that the lists name but that has no
// second factor is told why (fresh_signin_unavailable, reason no_second_factor); everyone else gets forbidden.
func (s *server) infraForbidden(w http.ResponseWriter, r *http.Request, msg string) {
	if who := s.who(r); s.o.Infra != nil && s.o.Infra.access().NoSecondFactor(who) {
		writeJSON(w, http.StatusForbidden, auth.FreshBody(who))
		return
	}
	writeError(w, http.StatusForbidden, "forbidden", msg)
}

// infraAdmin gates the secrets and every write: infra administrators only.
func (s *server) infraAdmin(w http.ResponseWriter, r *http.Request) bool {
	_, ok := s.infraAdminVia(w, r)
	return ok
}

// infraAdminVia is infraAdmin that also says how the caller was admitted (identity,
// group or app_role), decided once, at the time of the check.
func (s *server) infraAdminVia(w http.ResponseWriter, r *http.Request) (string, bool) {
	via := s.infraVia(s.who(r))
	if via == "" {
		s.infraForbidden(w, r, "this is for the infra administrators who signed in with the console login")
		return "", false
	}
	return via, true
}

// infraReader gates the read routes: infra administrators and infra auditors.
func (s *server) infraReader(w http.ResponseWriter, r *http.Request) bool {
	if !s.canInfra(r) {
		s.infraForbidden(w, r, "the infra pages are for the infra administrators and auditors who signed in with the console login")
		return false
	}
	return true
}

type hubOut struct {
	State      string `json:"state"`
	Error      string `json:"error,omitempty"`
	Time       string `json:"time,omitempty"`
	AgeSeconds int64  `json:"ageSeconds"`
	// Unconfigured: no --hub-status-file, so "missing" is how this deployment is meant to be.
	Unconfigured bool `json:"unconfigured,omitempty"`
}

func (s *server) hubSnapshot() (hubstatus.Snapshot, hubOut) {
	if s.o.Infra.StatusFile == "" {
		return hubstatus.Snapshot{State: hubstatus.StateMissing}, hubOut{State: hubstatus.StateMissing, Unconfigured: true}
	}
	snap := hubstatus.Load(s.o.Infra.StatusFile, s.now())
	out := hubOut{State: snap.State, Error: snap.Error, AgeSeconds: snap.AgeSeconds}
	if !snap.Time.IsZero() {
		out.Time = snap.Time.UTC().Format(time.RFC3339)
	}
	return snap, out
}

// behind: the host's applied commit is not the commit the clone follows (without --infra-dir; see behindFunc).
// A short hash counts only from seven characters, so "a" is not "any commit".
func behind(applied, head string) bool {
	if head == "" {
		return false
	}
	if len(applied) < 7 {
		return true
	}
	return !strings.HasPrefix(head, applied) && !strings.HasPrefix(applied, head)
}

// behindMain: the head is only trusted while the last refresh worked; after a failed one the clone may be older than
// what the hosts applied.
func behindMain(applied string, repo ansiblerepo.State) bool {
	return repo.Error == "" && behind(applied, repo.Head)
}

// behindFunc says whether a host is behind, and whether that is only because its applied commit is not in the clone
// (unknown: the hub may have applied a commit of the former infra repository), for the hosts of one request. With
// --infra-dir the commits a host applied are commits of the data repository, which moves on with every record edit:
// they are compared by the tree of the infra directory, not by commit ID, and each distinct commit is looked up once.
func (s *server) behindFunc(ctx context.Context, state ansiblerepo.State) func(applied string) (behind, unknown bool) {
	repo := s.o.Infra.Repo
	if !repo.Shared() {
		return func(applied string) (bool, bool) { return behindMain(applied, state), false }
	}
	type verdict struct{ behind, unknown bool }
	memo := map[string]verdict{}
	return func(applied string) (bool, bool) {
		if state.Error != "" || state.Head == "" {
			return false, false
		}
		v, ok := memo[applied]
		if !ok {
			v.behind, v.unknown = repo.BehindTree(ctx, applied)
			memo[applied] = v
		}
		return v.behind, v.unknown
	}
}

type infraHostOut struct {
	ansiblerepo.Host
	Features []string          `json:"features"`
	Report   *hubstatus.Report `json:"report,omitempty"`
	Behind   bool              `json:"behind"`
	// CommitUnknown: Behind is true only because the applied commit is not in the clone (--infra-dir).
	CommitUnknown bool `json:"commitUnknown,omitempty"`
	// Managed: the host is in the managed group (--infra-managed-group), so it should report.
	Managed bool `json:"managed"`
}

func (s *server) infraHosts(w http.ResponseWriter, r *http.Request) {
	if !s.infraReader(w, r) {
		return
	}
	hosts, err := s.o.Infra.Repo.HostDetails()
	if err != nil {
		s.internal(w, err)
		return
	}
	state := s.o.Infra.Repo.State()
	behindHost := s.behindFunc(r.Context(), state)
	snap, hub := s.hubSnapshot()
	reports := map[string]*hubstatus.Report{}
	if snap.Available() {
		for _, h := range snap.Status.Hosts {
			reports[h.Name] = h.Report
		}
	}
	out := make([]infraHostOut, 0, len(hosts))
	for _, h := range hosts {
		o := infraHostOut{Host: h.Host, Features: []string{}, Managed: s.o.Infra.Repo.Managed(h.Host)}
		for _, f := range h.Features {
			if f.Enabled {
				o.Features = append(o.Features, f.Name)
			}
		}
		if rep := reports[h.Name]; rep != nil {
			o.Report = rep
			o.Behind, o.CommitUnknown = behindHost(rep.AppliedCommit)
		}
		out = append(out, o)
	}
	writeJSON(w, http.StatusOK, map[string]any{"repo": state, "hub": hub, "hosts": out})
}

func (s *server) infraHost(w http.ResponseWriter, r *http.Request) {
	if !s.infraReader(w, r) {
		return
	}
	d, err := s.o.Infra.Repo.Host(r.PathValue("name"))
	if errors.Is(err, ansiblerepo.ErrNoHost) {
		writeError(w, http.StatusNotFound, "not_found", "no such host")
		return
	}
	if err != nil {
		s.internal(w, err)
		return
	}
	state := s.o.Infra.Repo.State()
	snap, hub := s.hubSnapshot()
	out := map[string]any{"repo": state, "hub": hub, "host": d, "behind": false}
	if snap.Available() {
		for _, h := range snap.Status.Hosts {
			if h.Name == d.Name && h.Report != nil {
				out["report"] = h.Report
				b, unknown := s.behindFunc(r.Context(), state)(h.Report.AppliedCommit)
				out["behind"] = b
				if unknown {
					out["commitUnknown"] = true
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) infraCerts(w http.ResponseWriter, r *http.Request) {
	if !s.infraReader(w, r) {
		return
	}
	snap, hub := s.hubSnapshot()
	certs := []hubstatus.Cert{}
	if snap.Available() {
		certs = append(certs, snap.Status.Certs...)
	}
	writeJSON(w, http.StatusOK, map[string]any{"hub": hub, "certs": certs})
}

func (s *server) infraIPLists(w http.ResponseWriter, r *http.Request) {
	if !s.infraReader(w, r) {
		return
	}
	snap, hub := s.hubSnapshot()
	lists := []hubstatus.IPList{}
	if snap.Available() && snap.Status.IPLists != nil {
		for _, l := range snap.Status.IPLists.Lists {
			if l.Warnings == nil {
				l.Warnings = []string{}
			}
			lists = append(lists, l)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"hub": hub, "lists": lists})
}

func (s *server) infraCommits(w http.ResponseWriter, r *http.Request) {
	if !s.infraReader(w, r) {
		return
	}
	history, err := s.o.Infra.Repo.History(r.Context(), 50)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"repo": s.o.Infra.Repo.State(), "commits": history, "canRevert": s.writesOn() && s.canInfraAdmin(r)})
}
