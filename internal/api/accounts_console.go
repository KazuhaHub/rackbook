package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/kazuhahub/rackbook/internal/accountview"
	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/clientip"
	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/edit"
	"github.com/kazuhahub/rackbook/internal/gitstore"
	"github.com/kazuhahub/rackbook/internal/roles"
	"github.com/kazuhahub/rackbook/internal/rolesedit"
)

// My account and Users administration of local accounts (docs/design-local-accounts.md, 5 and 12).
//
//   - /api/admin/accounts: administrators only, a person's session only (never an API token, an OAuth or MCPHub access token), and
//     every change needs a recent authentication. The operations are the online command line's, run by the same code with the
//     administrator as the actor of their audit events.
//   - /api/account/local: the signed-in local account's own, nobody else's: the account is the one the session names, never one the
//     request names. Every change needs a recent authentication.
//
// The same-origin and JSON checks are the guard's, as for every other mutating /api route.

// AccountsBackend is what these endpoints need of the account store and the sign-in of local accounts; internal/localauth implements it.
// nil = a deployment without local accounts (no state key): the endpoints say so.
type AccountsBackend interface {
	AccountList(self string) accountview.List
	AccountDo(a accountview.Actor, op accountview.Op) accountview.Result

	Mine(r *http.Request, username string) (accountview.Mine, error)
	ChangePassword(w http.ResponseWriter, r *http.Request, username, password string) error
	BeginTOTP(r *http.Request, username string) (accountview.TOTPEnrol, error)
	FinishTOTP(w http.ResponseWriter, r *http.Request, username, enrol, code string) error
	RemoveTOTP(w http.ResponseWriter, r *http.Request, username string) error
	BeginPasskey(r *http.Request, username string) (accountview.PasskeyBegin, error)
	FinishPasskey(r *http.Request, username, ceremony string, credential json.RawMessage, name string) error
	RenamePasskey(r *http.Request, username, id, name string) error
	RemovePasskey(w http.ResponseWriter, r *http.Request, username, id string) error
	EndMySessions(w http.ResponseWriter, r *http.Request, username string, revoke bool) (accountview.Ended, error)
	NoticesSeen(r *http.Request, username string, upTo time.Time) error
}

func (s *server) accountsConsoleRoutes(mux *routeMux) {
	mux.HandleFunc("GET /api/admin/accounts", s.accountsList)
	mux.HandleFunc("POST /api/admin/accounts", s.accountsInvite)
	mux.HandleFunc("POST /api/admin/accounts/{username}/{action}", s.accountsAction)

	mux.HandleFunc("GET /api/account/local", s.mineGet)
	mux.HandleFunc("POST /api/account/local/password", s.minePassword)
	mux.HandleFunc("POST /api/account/local/totp/begin", s.mineTOTPBegin)
	mux.HandleFunc("POST /api/account/local/totp/finish", s.mineTOTPFinish)
	mux.HandleFunc("DELETE /api/account/local/totp", s.mineTOTPRemove)
	mux.HandleFunc("POST /api/account/local/passkeys/begin", s.minePasskeyBegin)
	mux.HandleFunc("POST /api/account/local/passkeys/finish", s.minePasskeyFinish)
	mux.HandleFunc("PUT /api/account/local/passkeys/{id}", s.minePasskeyRename)
	mux.HandleFunc("DELETE /api/account/local/passkeys/{id}", s.minePasskeyRemove)
	mux.HandleFunc("POST /api/account/local/sessions/end", s.mineSessionsEnd)
	mux.HandleFunc("POST /api/account/local/notices/seen", s.mineNoticesSeen)
}

var usernameRe = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,31}$`)

// accountsFail answers a refusal of the backend with the code and status it chose.
func (s *server) accountsFail(w http.ResponseWriter, err error) {
	var ae *accountview.Error
	if errors.As(err, &ae) {
		extra := []any{}
		for k, v := range ae.Extra {
			extra = append(extra, k, v)
		}
		writeError(w, ae.Status, ae.Code, ae.Message, extra...)
		return
	}
	s.internal(w, err)
}

// ---- Users (administrators)

// accountsAdmin answers 403 unless the caller is an administrator on a person's session.
func (s *server) accountsAdmin(w http.ResponseWriter, r *http.Request) bool {
	id := s.who(r)
	if id == nil || !auth.Can(r.Context(), roles.Manage) || humanOnly(id) != nil {
		writeError(w, http.StatusForbidden, "forbidden", "only administrators signed in on the console may manage local accounts")
		return false
	}
	return true
}

// accountsWrite is the start of every change: an administrator, local accounts available, a fresh sign-in, an audit log that
// can be written (every account change fails closed without it, 10).
func (s *server) accountsWrite(w http.ResponseWriter, r *http.Request) bool {
	if !s.accountsAdmin(w, r) {
		return false
	}
	if s.o.Accounts == nil {
		writeError(w, http.StatusNotFound, "local_unavailable", "local accounts are not available on this server: it has no state key")
		return false
	}
	if s.needFresh(w, r) { // inviting, resetting, unlocking, a role, disabling, removing: a fresh sign-in, by whatever method
		return false
	}
	if s.o.Audit != nil && !s.o.Audit.Writable() {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "Account changes are unavailable: the server cannot write its audit log. An administrator must check the server")
		return false
	}
	return true
}

func (s *server) actorOf(r *http.Request) accountview.Actor {
	id := s.who(r)
	return accountview.Actor{Identity: id.ID, Name: id.Name, Method: id.Method, Addr: clientip.Addr(r, s.o.TrustedProxies)}
}

// selfName is the username of the caller when they are a local account.
func selfName(id *auth.Identity) string {
	if id != nil && id.Method == auth.MethodLocal {
		return strings.TrimPrefix(id.ID, roles.LocalPrefix)
	}
	return ""
}

type accountsAnswer struct {
	Available bool `json:"available"`
	accountview.List
	// AuditUp says the audit log can be written: without it every change is refused.
	AuditUp  bool `json:"auditUp"`
	ReadOnly bool `json:"readOnly"`
	// Self is the caller's own username when they are a local account.
	Self string `json:"self,omitempty"`
}

func (s *server) accountsList(w http.ResponseWriter, r *http.Request) {
	if !s.accountsAdmin(w, r) {
		return
	}
	if s.o.Accounts == nil {
		writeJSON(w, http.StatusOK, accountsAnswer{Available: false, List: accountview.List{Accounts: []accountview.Row{}, Evidence: []string{}}})
		return
	}
	self := selfName(s.who(r))
	l := s.o.Accounts.AccountList(self)
	l.CanAssignRole = !s.o.ReadOnly && s.rolesBlock()
	writeJSON(w, http.StatusOK, accountsAnswer{Available: true, List: l, AuditUp: s.o.Audit == nil || s.o.Audit.Writable(), ReadOnly: s.o.ReadOnly, Self: self})
}

// rolesBlock says rackbook.yml loads and has an auth.roles block, so that a role can be saved.
func (s *server) rolesBlock() bool {
	cfg := s.o.Store.Config()
	if s.o.Store.ConfigProblem() != "" {
		return false
	}
	_, explicit := rolesedit.Current(cfg)
	return explicit
}

type inviteBody struct {
	Username string `json:"username"`
	Name     string `json:"name"`
	Role     string `json:"role"`
}

func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

// roleOutcome is what became of the role an invite asked for: the invite stands whatever happens to it (5.1: Users then shows "no
// role" with Assign).
type roleOutcome struct {
	Role     string `json:"role"`
	Assigned bool   `json:"assigned"`
	Error    string `json:"error,omitempty"`
}

func (s *server) accountsInvite(w http.ResponseWriter, r *http.Request) {
	if !s.accountsWrite(w, r) {
		return
	}
	var b inviteBody
	if !decodeBody(w, r, &b) {
		return
	}
	b.Username = strings.TrimSpace(b.Username)
	if !usernameRe.MatchString(b.Username) {
		writeError(w, http.StatusBadRequest, "bad_username", "a username matches ^[a-z][a-z0-9._-]{0,31}$")
		return
	}
	if b.Role != "" && !slices.Contains([]string{"admin", "editor", "viewer"}, b.Role) {
		writeError(w, http.StatusBadRequest, "bad_role", "the role is admin, editor or viewer")
		return
	}
	res := s.o.Accounts.AccountDo(s.actorOf(r), accountview.Op{Cmd: "invite", Username: b.Username, Name: b.Name})
	if !res.OK {
		s.resultFail(w, res)
		return
	}
	out := map[string]any{"ok": true, "link": res.Link, "account": res.Account}
	if b.Role != "" {
		ro := roleOutcome{Role: b.Role}
		if code := s.assignRole(r, b.Username, b.Role); code != "" {
			ro.Error = code
		} else {
			ro.Assigned = true
			if row := s.o.Accounts.AccountList(selfName(s.who(r))); row.Accounts != nil {
				for i := range row.Accounts {
					if row.Accounts[i].Username == b.Username {
						out["account"] = row.Accounts[i]
					}
				}
			}
		}
		out["role"] = ro
	}
	writeJSON(w, http.StatusCreated, out)
}

// resultFail answers an operation the backend refused.
func (s *server) resultFail(w http.ResponseWriter, res accountview.Result) {
	status := map[string]int{
		"audit_unavailable": http.StatusServiceUnavailable, "revocations_failed": http.StatusServiceUnavailable,
		"no_such_account": http.StatusNotFound, "username_used": http.StatusConflict, "last_local_admin": http.StatusConflict,
		"bad_state": http.StatusConflict, "not_yourself": http.StatusConflict, "revocations_pending": http.StatusConflict,
		"no_revoker": http.StatusConflict,
	}[res.Code]
	if status == 0 {
		status = http.StatusBadRequest
	}
	extra := []any{}
	if res.Account != nil {
		extra = append(extra, "account", res.Account)
	}
	if res.Revoked != nil {
		extra = append(extra, "revoked", res.Revoked)
	}
	writeError(w, status, res.Code, res.Error, extra...)
}

type actionBody struct {
	Scope string `json:"scope"`
	Role  string `json:"role"`
}

func (s *server) accountsAction(w http.ResponseWriter, r *http.Request) {
	action, user := r.PathValue("action"), r.PathValue("username")
	cmd := map[string]string{
		"reset": "reset", "unlock": "unlock", "disable": "disable", "enable": "enable", "remove": "remove",
		"end-sessions": "end-sessions", "revocations": "revocations", "role": "role",
	}[action]
	if !s.accountsAdmin(w, r) {
		return
	}
	if cmd == "" {
		writeError(w, http.StatusNotFound, "not_found", "no such action")
		return
	}
	if !usernameRe.MatchString(user) {
		writeError(w, http.StatusBadRequest, "bad_username", "a username matches ^[a-z][a-z0-9._-]{0,31}$")
		return
	}
	var b actionBody
	if r.ContentLength != 0 && !decodeBody(w, r, &b) {
		return
	}
	if cmd == "role" {
		s.accountsRole(w, r, user, b.Role)
		return
	}
	if !s.accountsWrite(w, r) {
		return
	}
	if cmd == "reset" && !slices.Contains([]string{"password", "second_factor", "all"}, b.Scope) {
		writeError(w, http.StatusBadRequest, "bad_scope", "the scope is password, second_factor or all")
		return
	}
	res := s.o.Accounts.AccountDo(s.actorOf(r), accountview.Op{Cmd: cmd, Username: user, Scope: b.Scope})
	if !res.OK {
		s.resultFail(w, res)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// accountsRole gives an account without a role the role an administrator picks (5.1: "no role" with Assign). It only adds the entry
// local:<username> to the list; an account that already has an entry is for the role editor.
func (s *server) accountsRole(w http.ResponseWriter, r *http.Request, user, role string) {
	if !s.accountsWrite(w, r) || !s.writable(w, r, roles.Manage) || s.rolesDegraded(w) {
		return
	}
	if !slices.Contains([]string{"admin", "editor", "viewer"}, role) {
		writeError(w, http.StatusBadRequest, "bad_role", "the role is admin, editor or viewer")
		return
	}
	switch code := s.assignRole(r, user, role); code {
	case "":
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "role": role})
	case "has_role":
		writeError(w, http.StatusConflict, code, "this account already has an entry in auth.roles: change it in the role editor")
	case "no_such_account":
		writeError(w, http.StatusNotFound, code, "there is no such account")
	case "conflict":
		writeError(w, http.StatusConflict, code, "the roles changed meanwhile: try again")
	default:
		writeError(w, http.StatusUnprocessableEntity, code, "the role could not be saved: use the role editor")
	}
}

// assignRole commits local:<username> to the list of role through the role editor's own write path, with its refusals (the last
// administrator, a caller who would lock themselves out). It returns the code of what went wrong, "" when it is done.
func (s *server) assignRole(r *http.Request, user, role string) string {
	if s.o.ReadOnly {
		return "read_only"
	}
	// only an existing local account gets a role entry (a removed one is a tombstone: its name is never used again)
	exists := false
	for _, a := range s.o.Accounts.AccountList("").Accounts {
		if a.Username == user && a.State != "removed" {
			exists = true
		}
	}
	if !exists {
		return "no_such_account"
	}
	entry := roles.LocalPrefix + user
	var code string
	_, err := s.o.Store.WriteFunc(r.Context(), func(cfg *config.Config) (*edit.Result, error) {
		cur, explicit := rolesedit.Current(cfg)
		if !explicit {
			return nil, rolesedit.ErrNoRolesBlock
		}
		for _, l := range [][]string{cur.Admin, cur.Editor, cur.Viewer} {
			for _, e := range l {
				if strings.EqualFold(strings.TrimSpace(e), entry) {
					code = "has_role"
					return &edit.Result{}, nil
				}
			}
		}
		next := cur
		switch role {
		case "admin":
			next.Admin = append(slices.Clone(cur.Admin), entry)
		case "editor":
			next.Editor = append(slices.Clone(cur.Editor), entry)
		default:
			next.Viewer = append(slices.Clone(cur.Viewer), entry)
		}
		return rolesedit.Apply(cfg, rolesedit.Request{
			Version: rolesedit.Version(cur), Lists: next, Evaluate: s.callerEvaluator(r), Identities: s.signedInIdentities(), Local: s.localView(),
			Message: "roles: give " + entry + " the " + role + " role (users)",
		})
	}, s.who(r), gitstore.WriteOptions{})
	var ve *rolesedit.VersionError
	var rf *rolesedit.Refusal
	switch {
	case code != "":
		return code
	case errors.As(err, &ve):
		return "conflict"
	case errors.As(err, &rf):
		return rf.Code
	case errors.Is(err, rolesedit.ErrNoRolesBlock):
		return "no_roles_block"
	case err != nil:
		s.log.Warn("the role of an invited account could not be saved", "err", err)
		return "write_failed"
	}
	return ""
}

// ---- My account

// local returns the username of the caller when they are a local account on a person's session. It answers 403 otherwise: an API
// token, an OAuth or MCPHub access token, and a person from single sign-on all have no local account to change.
func (s *server) local(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := s.who(r)
	if id == nil || id.ID == "" || humanOnly(id) != nil {
		writeError(w, http.StatusForbidden, "forbidden", "this endpoint is for people signed in on the console, not API tokens")
		return "", false
	}
	if id.Method != auth.MethodLocal {
		writeError(w, http.StatusForbidden, "local_only", "this is for local accounts: your password and second factor are your identity provider's")
		return "", false
	}
	if s.o.Accounts == nil {
		writeError(w, http.StatusNotFound, "local_unavailable", "local accounts are not available on this server")
		return "", false
	}
	return selfName(id), true
}

// localWrite is local plus a recent authentication, for every change.
func (s *server) localWrite(w http.ResponseWriter, r *http.Request) (string, bool) {
	u, ok := s.local(w, r)
	if !ok || s.o.Auth.RequireRecentAuth(w, r) {
		return "", false
	}
	return u, true
}

func (s *server) mineGet(w http.ResponseWriter, r *http.Request) {
	u, ok := s.local(w, r)
	if !ok {
		return
	}
	m, err := s.o.Accounts.Mine(r, u)
	if err != nil {
		s.accountsFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, m)
}

func (s *server) mineDone(w http.ResponseWriter, err error) {
	var ae *accountview.Error
	if errors.As(err, &ae) && ae.Code == accountview.CodeChangedSignedOut {
		// the change was made; only the session could not continue: success, with the fact that the person is signed out
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true, "signed_out": true})
		return
	}
	if err != nil {
		s.accountsFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *server) minePassword(w http.ResponseWriter, r *http.Request) {
	u, ok := s.localWrite(w, r)
	if !ok {
		return
	}
	var b struct {
		Password string `json:"password"`
	}
	if !decodeBody(w, r, &b) {
		return
	}
	s.mineDone(w, s.o.Accounts.ChangePassword(w, r, u, b.Password))
}

func (s *server) mineTOTPBegin(w http.ResponseWriter, r *http.Request) {
	u, ok := s.localWrite(w, r)
	if !ok {
		return
	}
	e, err := s.o.Accounts.BeginTOTP(r, u)
	if err != nil {
		s.accountsFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, e)
}

func (s *server) mineTOTPFinish(w http.ResponseWriter, r *http.Request) {
	u, ok := s.localWrite(w, r)
	if !ok {
		return
	}
	var b struct {
		Enrol string `json:"enrol"`
		Code  string `json:"code"`
	}
	if !decodeBody(w, r, &b) {
		return
	}
	s.mineDone(w, s.o.Accounts.FinishTOTP(w, r, u, b.Enrol, strings.TrimSpace(b.Code)))
}

func (s *server) mineTOTPRemove(w http.ResponseWriter, r *http.Request) {
	u, ok := s.localWrite(w, r)
	if !ok {
		return
	}
	s.mineDone(w, s.o.Accounts.RemoveTOTP(w, r, u))
}

// localFresh is local plus a fresh sign-in: adding a passkey to one's own account gives a way to sign in as the account, and so
// is one of the actions that need it. The exception is an account with no second factor yet: it can never be fresh, and its first
// authenticator or passkey is how it becomes able to, so for it this keeps the recent authentication of localWrite. The other changes of one's own account (password, authenticator, renaming and removing a
// passkey, ending sessions) keep the recent authentication of localWrite.
func (s *server) localFresh(w http.ResponseWriter, r *http.Request) (string, bool) {
	if id := auth.FromContext(r.Context()); id != nil && id.NoSecondFactor {
		return s.localWrite(w, r)
	}
	u, ok := s.local(w, r)
	if !ok || s.needFresh(w, r) {
		return "", false
	}
	return u, true
}

func (s *server) minePasskeyBegin(w http.ResponseWriter, r *http.Request) {
	u, ok := s.localFresh(w, r)
	if !ok {
		return
	}
	p, err := s.o.Accounts.BeginPasskey(r, u)
	if err != nil {
		s.accountsFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *server) minePasskeyFinish(w http.ResponseWriter, r *http.Request) {
	u, ok := s.localFresh(w, r)
	if !ok {
		return
	}
	var b struct {
		Ceremony   string          `json:"ceremony"`
		Credential json.RawMessage `json:"credential"`
		Name       string          `json:"name"`
	}
	if !decodeBody(w, r, &b) {
		return
	}
	s.mineDone(w, s.o.Accounts.FinishPasskey(r, u, b.Ceremony, b.Credential, b.Name))
}

func (s *server) minePasskeyRename(w http.ResponseWriter, r *http.Request) {
	u, ok := s.localWrite(w, r)
	if !ok {
		return
	}
	var b struct {
		Name string `json:"name"`
	}
	if !decodeBody(w, r, &b) {
		return
	}
	s.mineDone(w, s.o.Accounts.RenamePasskey(r, u, r.PathValue("id"), b.Name))
}

func (s *server) minePasskeyRemove(w http.ResponseWriter, r *http.Request) {
	u, ok := s.localWrite(w, r)
	if !ok {
		return
	}
	s.mineDone(w, s.o.Accounts.RemovePasskey(w, r, u, r.PathValue("id")))
}

func (s *server) mineSessionsEnd(w http.ResponseWriter, r *http.Request) {
	u, ok := s.localWrite(w, r)
	if !ok {
		return
	}
	var b struct {
		Revoke bool `json:"revoke"`
	}
	if r.ContentLength != 0 && !decodeBody(w, r, &b) {
		return
	}
	e, err := s.o.Accounts.EndMySessions(w, r, u, b.Revoke)
	if err != nil {
		s.accountsFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, e)
}

func (s *server) mineNoticesSeen(w http.ResponseWriter, r *http.Request) {
	u, ok := s.local(w, r) // reading what an administrator did to the account needs no fresh authentication
	if !ok {
		return
	}
	var b struct {
		UpTo time.Time `json:"upTo"`
	}
	if r.ContentLength != 0 && !decodeBody(w, r, &b) {
		return
	}
	s.mineDone(w, s.o.Accounts.NoticesSeen(r, u, b.UpTo))
}
