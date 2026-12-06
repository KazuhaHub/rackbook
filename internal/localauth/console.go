package localauth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/kazuhahub/rackbook/internal/accounts"
	"github.com/kazuhahub/rackbook/internal/accountview"
	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/login"
	"github.com/kazuhahub/rackbook/internal/roles"
	"github.com/kazuhahub/rackbook/internal/rolesedit"
)

// The console's side of the local accounts (docs/design-local-accounts.md, 5 and 12): the Users administration and My account. Nothing
// here is a second path to the account store. The administrators' operations are the commands of the online command line, run by the same
// AdminEnv.Do with the administrator as the actor of their audit events; the holder's own changes are the store's self changes
// (accounts/self.go), and every one of them is a change of the one writer, audited before it is made. The HTTP layer (internal/api) decides
// who may call what (an administrator, a person's session, a recent authentication) and sees this through accountview's shapes only.

func apiErr(status int, code, msg string) *accountview.Error {
	return &accountview.Error{Status: status, Code: code, Message: msg}
}

// mapErr turns what the store, the hasher or the sealer say into the refusal the console words.
func mapErr(err error) error {
	var pe *accounts.PasswordError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &pe):
		return &accountview.Error{Status: http.StatusUnprocessableEntity, Code: "password_rules", Message: pe.Error(), Extra: map[string]any{"rule": pe.Code, "min": pe.Min}}
	case errors.Is(err, accounts.ErrAuditUnavailable), errors.Is(err, accounts.ErrStoreFailed):
		return apiErr(http.StatusServiceUnavailable, "audit_unavailable", msgAuditDown)
	case errors.Is(err, accounts.ErrLastFactor):
		return apiErr(http.StatusConflict, "last_factor", err.Error())
	case errors.Is(err, accounts.ErrNoSuchFactor):
		return apiErr(http.StatusNotFound, "no_such_factor", err.Error())
	case errors.Is(err, accounts.ErrTooManyPasskeys):
		return apiErr(http.StatusConflict, "too_many_passkeys", err.Error())
	case errors.Is(err, accounts.ErrCredentialUsed):
		return apiErr(http.StatusConflict, "passkey_used", err.Error())
	case errors.Is(err, accounts.ErrUnknownNetwork):
		return apiErr(http.StatusConflict, "unknown_network_locks_out", err.Error())
	case errors.Is(err, accounts.ErrSessionEnded):
		return apiErr(http.StatusUnauthorized, "login_required", "this session has ended")
	case errors.Is(err, accounts.ErrNotLive):
		return apiErr(http.StatusConflict, "not_live", err.Error())
	case errors.Is(err, accounts.ErrNoSuchUser):
		return apiErr(http.StatusNotFound, "no_such_account", err.Error())
	case errors.Is(err, accounts.ErrBadCode):
		return apiErr(http.StatusUnprocessableEntity, "bad_code", "the code is not right")
	case errors.Is(err, accounts.ErrBusy):
		return apiErr(http.StatusServiceUnavailable, "busy", msgBusy)
	}
	return apiErr(http.StatusInternalServerError, "internal", "internal error")
}

// ---- Users (administrators)

// staticRole is the role auth.roles gives local:<username> by name or by local:*, whatever the account's state is: the highest of the lists
// that name it. entry says a list names the account itself.
func staticRole(cfg *config.Config, username string) (role string, entry bool) {
	l, explicit := rolesedit.Current(cfg)
	if !explicit {
		return "", false
	}
	rank := map[string]int{"": 0, roles.Viewer.String(): 1, roles.Editor.String(): 2, roles.Admin.String(): 3}
	byName, wild := "local:"+username, "local:*"
	for _, g := range []struct {
		role string
		list []string
	}{{roles.Admin.String(), l.Admin}, {roles.Editor.String(), l.Editor}, {roles.Viewer.String(), l.Viewer}} {
		for _, e := range g.list {
			e = strings.ToLower(strings.TrimSpace(e))
			if e == byName || e == wild {
				if e == byName {
					entry = true
				}
				if rank[g.role] > rank[role] {
					role = g.role
				}
			}
		}
	}
	return role, entry
}

func rowOf(a *accounts.Account, cfg *config.Config, set config.SignInSettings, now time.Time, self string) accountview.Row {
	role, entry := staticRole(cfg, a.Username)
	r := accountview.Row{
		Username: a.Username, Name: a.Name, State: a.State, Role: role, RoleEntry: entry, Created: a.Created, CreatedBy: a.CreatedBy,
		HasPassword: a.Password != "", TOTP: a.TOTP != nil, Passkeys: len(a.Passkeys), Notices: len(a.Notices), Self: a.Username == self,
		Revocations: revocationsOf(a.PendingRevocations),
	}
	if a.LastLogin != nil {
		r.LastLogin = &accountview.Seen{Time: a.LastLogin.Time, Addr: a.LastLogin.Addr}
	}
	for _, l := range a.Locks {
		if l.Scope == "account" && l.Until.After(now) {
			r.Locked = true
			if l.Until.After(r.LockedUntil) {
				r.LockedUntil = l.Until
			}
		}
	}
	r.TOTPLocked = a.TOTP != nil && set.TOTPPerDay > 0 && totpCount(a, now) >= set.TOTPPerDay
	if p := a.Pending; p != nil {
		r.Pending = &accountview.Pending{Kind: p.Kind, Scope: p.Scope, Expires: p.Expires, Expired: len(p.TokenHash) > 0 && !now.Before(p.Expires), Issued: len(p.TokenHash) > 0, By: p.IssuedBy}
		if !p.HeldUntil.IsZero() && p.HeldUntil.After(now) {
			r.Pending.Held, r.Pending.HeldUntil = true, p.HeldUntil
		}
	}
	return r
}

func revocationsOf(r accounts.Revocations) accountview.Revocations {
	out := accountview.Revocations{Tokens: []string{}, Grants: []string{}}
	for _, n := range r.Tokens {
		if n == accounts.AllOwned {
			out.All = true
		} else {
			out.Tokens = append(out.Tokens, n)
		}
	}
	for _, g := range r.Grants {
		if g == accounts.AllOwned {
			out.All = true
		} else {
			out.Grants = append(out.Grants, g)
		}
	}
	return out
}

// AccountList is the Users screen's local accounts: state, role, factors present (never their material), last sign-in, locks, the
// pending link and the pending revocations. self is the username of the administrator when they are a local account.
func (s *Service) AccountList(self string) accountview.List {
	cfg, set, now := s.o.Config(), s.settings(), s.now()
	snap := s.store.Snapshot()
	out := accountview.List{
		Accounts: []accountview.Row{}, Evidence: s.store.Evidence(), SSO: s.sso(), SSOOnly: s.ssoOnly(set),
		InviteTTL: int64(set.InviteTTL.Seconds()), ResetTTL: int64(set.ResetTTL.Seconds()), MinLength: set.PasswordMinLength,
		Revoker: s.currentRevoker() != nil,
	}
	if out.Evidence == nil {
		out.Evidence = []string{}
	}
	for _, n := range snap.Names() {
		out.Accounts = append(out.Accounts, rowOf(snap.Accounts[n], cfg, set, now, self))
	}
	return out
}

// Account is one row, read now.
func (s *Service) accountRow(username, self string) *accountview.Row {
	a := s.store.Lookup(username)
	if a == nil {
		return nil
	}
	r := rowOf(a, s.o.Config(), s.settings(), s.now(), self)
	return &r
}

// AccountDo runs an administrator's operation on one local account: invite, reset, unlock, disable, enable, remove, end-sessions, or
// revocations (carry out the pending revocations now). It is the command of the online command line (AdminEnv.Do) with the administrator as
// the actor: the same writer, the same refusals (the last administrator, not on yourself), the same revocations, and the audit events of
// design 10 with target. The link of an invite or a reset is in the result and nowhere else.
func (s *Service) AccountDo(a accountview.Actor, op accountview.Op) accountview.Result {
	if !s.available() {
		return accountview.Result{Code: "audit_unavailable", Error: msgAuditDown}
	}
	actor := accounts.Actor{Identity: a.Identity, Name: a.Name, Method: a.Method, Addr: a.Addr}
	self := strings.TrimPrefix(a.Identity, roles.LocalPrefix)
	if !strings.HasPrefix(a.Identity, roles.LocalPrefix) {
		self = ""
	}
	user := normalise(op.Username)
	env := s.AdminEnv()
	if op.Cmd == "revocations" {
		return s.retryRevocations(env, actor, user, self)
	}
	req := AdminRequest{Cmd: op.Cmd, Username: op.Username, Name: op.Name, Scope: op.Scope, Actor: &actor}
	switch op.Cmd {
	case "invite", "reset", "unlock", "disable", "enable", "remove", "end-sessions":
	default:
		return accountview.Result{Code: "bad_request", Error: "unknown operation"}
	}
	resp := env.Do(req)
	out := accountview.Result{OK: resp.OK, Code: resp.Code, Error: resp.Error}
	if !resp.OK && out.Code == "" {
		out.Code = "bad_request"
	}
	for _, l := range resp.Links {
		exp, _ := time.Parse(time.RFC3339, l.Expires)
		out.Link = &accountview.Link{Username: l.Username, Kind: l.Kind, Scope: l.Scope, URL: l.URL, Expires: exp}
	}
	if resp.Revoked != nil || resp.RevokePending {
		out.Revoked = &accountview.Revoked{Pending: resp.RevokePending}
		if resp.Revoked != nil {
			out.Revoked.Tokens, out.Revoked.Grants = resp.Revoked.Tokens, resp.Revoked.Grants
		}
	}
	if !resp.OK && out.Error == "" && len(resp.Lines) > 0 {
		out.Error = strings.Join(resp.Lines, "; ")
	}
	if r := s.accountRow(user, self); r != nil {
		out.Account = r
		if out.Revoked != nil && !r.Revocations.Empty() {
			out.Revoked.Pending = true
		}
	}
	return out
}

// retryRevocations carries out the pending revocations of one account now (they are also retried every minute).
func (s *Service) retryRevocations(env AdminEnv, actor accounts.Actor, user, self string) accountview.Result {
	a := s.store.Lookup(user)
	if a == nil {
		return accountview.Result{Code: "no_such_account", Error: accounts.ErrNoSuchUser.Error()}
	}
	if env.Revoker == nil {
		return accountview.Result{Code: "no_revoker", Error: "this server cannot revoke API tokens and app connections now"}
	}
	var out AdminResponse
	if !a.PendingRevocations.Empty() {
		env.revoke(actor, user, &out)
	}
	res := accountview.Result{OK: !out.RevokePending}
	if out.RevokePending {
		res.Code, res.Error = "revocations_failed", "the revocations could not be carried out yet"
	}
	res.Revoked = &accountview.Revoked{Pending: out.RevokePending}
	if out.Revoked != nil {
		res.Revoked.Tokens, res.Revoked.Grants = out.Revoked.Tokens, out.Revoked.Grants
	}
	if r := s.accountRow(user, self); r != nil {
		res.Account = r
		if !r.Revocations.Empty() {
			res.Revoked.Pending = true
		}
	}
	return res
}

// ---- My account (a local account's own)

func (s *Service) owned(username string) (tokens, grants []string) {
	tokens, grants = []string{}, []string{}
	if rv := s.currentRevoker(); rv != nil {
		if t, g, err := rv.Owned(username); err == nil {
			tokens, grants = append(tokens, t...), append(grants, g...)
		}
	}
	return tokens, grants
}

// Mine is My account of the local account that signed in on this request.
func (s *Service) Mine(r *http.Request, username string) (accountview.Mine, error) {
	info, ok := s.o.Login.LocalSession(r)
	if !ok || info.Username != username {
		return accountview.Mine{}, apiErr(http.StatusForbidden, "local_only", "this is for local accounts")
	}
	a := s.store.Lookup(username)
	if a == nil {
		return accountview.Mine{}, apiErr(http.StatusNotFound, "no_such_account", accounts.ErrNoSuchUser.Error())
	}
	set := s.settings()
	m := accountview.Mine{
		Username: a.Username, Name: a.Name, State: a.State, Created: a.Created, HasPassword: a.Password != "",
		Passkeys: []accountview.Passkey{}, MaxPasskeys: accounts.MaxPasskeys, MinLength: set.PasswordMinLength,
		Warnings: []string{}, Notices: []accountview.Notice{}, Revocations: revocationsOf(a.PendingRevocations),
	}
	m.Tokens, m.Grants = s.owned(username)
	if a.TOTP != nil {
		t := a.TOTP.Added
		m.TOTP = &t
	}
	for _, k := range a.Passkeys {
		m.Passkeys = append(m.Passkeys, accountview.Passkey{ID: accounts.CredentialID(k.ID), Name: k.Name, Added: k.Added, BackupEligible: k.BackupEligible})
	}
	if a.LastLogin != nil {
		m.LastLogin = &accountview.Seen{Time: a.LastLogin.Time, Addr: a.LastLogin.Addr}
	}
	if f := a.LastSecondFactorFailure; f != nil {
		m.LastSecondFactorFailure = &accountview.Seen{Time: f.Time, Addr: f.Addr}
		if a.LastLogin == nil || f.Time.After(a.LastLogin.Time) {
			m.Warnings = append(m.Warnings, "second_factor_failed")
		}
	}
	switch a.State {
	case accounts.StateRestricted:
		m.Warnings = append(m.Warnings, "restricted")
	case accounts.StatePasskeyOnly:
		m.Warnings = append(m.Warnings, "passkey_only")
	}
	if n := len(a.Passkeys); (a.TOTP == nil && n == 1) || (a.TOTP != nil && n == 0) {
		m.Warnings = append(m.Warnings, "one_factor")
	}
	for _, n := range a.Notices {
		by := n.By
		if strings.HasPrefix(by, "cli:") {
			by = "cli"
		}
		m.Notices = append(m.Notices, accountview.Notice{Time: n.Time, Kind: n.Kind, By: by})
	}
	m.SignOutLocksOut = s.store.SignOutLocksOut(username, s.ref(r, info))
	m.Session = accountview.Session{Issued: info.Issued, AuthAt: info.AuthAt, Factor: info.Factor, WindowSeconds: int64(set.ReauthWindow.Seconds()), Recent: s.o.Login.RecentAuth(r, set.ReauthWindow)}
	return m, nil
}

// selfInfo is the local session of the request, which must be username's.
func (s *Service) selfInfo(r *http.Request, username string) (login.LocalInfo, error) {
	info, ok := s.o.Login.LocalSession(r)
	if !ok || info.Username != username {
		return login.LocalInfo{}, apiErr(http.StatusForbidden, "local_only", "this is for local accounts")
	}
	return info, nil
}

// ref names the request's session for the writer, which refuses a change when the session was ended meanwhile.
func (s *Service) ref(r *http.Request, info login.LocalInfo) accounts.SessionRef {
	cap := s.settings().NISTCap
	bucket, _ := s.where(r)
	return accounts.SessionRef{SID: info.Sid, Issued: info.Issued, NISTCap: cap, Bucket: bucket}
}

// reissue gives the browser a session again after the account renewed its session id (a new password, a changed factor): every other
// session ended, this one continues, with the time of the authentication it replaces and the time it was issued (the absolute lifetime
// does not start again). sid is the id the change left; if the sessions were ended since, nothing is issued.
func (s *Service) reissue(w http.ResponseWriter, r *http.Request, info login.LocalInfo, sid string) error {
	if _, err := s.o.Login.IssueLocal(w, r, login.LocalGrant{Username: info.Username, Name: info.Name, Factor: info.Factor, AuthAt: info.AuthAt, Reissue: true, Issued: info.Issued, Sid: sid}); err != nil {
		// the change is made (and audited); only the cookie could not be issued, because the sessions ended in between: the answer says so,
		// and never that the change failed
		s.o.Login.ClearSession(w)
		return apiErr(http.StatusOK, "changed_signed_out", "the change was made; this session ended meanwhile, so you are signed out")
	}
	return nil
}

// ChangePassword sets a new password for the signed-in account (the page has re-authenticated). Every other session of the account ends.
func (s *Service) ChangePassword(w http.ResponseWriter, r *http.Request, username, password string) error {
	info, err := s.selfInfo(r, username)
	if err != nil {
		return err
	}
	set := s.settings()
	if err := accounts.CheckPassword(password, accounts.PasswordRules{MinLen: set.PasswordMinLength, Username: username, Host: s.o.Login.Host()}); err != nil {
		return mapErr(err)
	}
	bucket, addr := s.where(r)
	h, err := s.hasher.Hash(withBucket(r.Context(), bucket), accounts.ClassPriority, password)
	if err != nil {
		return apiErr(http.StatusServiceUnavailable, "busy", msgBusy)
	}
	sid, err := s.store.ChangePassword(s.ref(r, info), username, addr, h)
	if err != nil {
		return mapErr(err)
	}
	return s.reissue(w, r, info, sid)
}

func selfHold(username string) string { return "self:" + username }

// BeginTOTP makes the secret of a new authenticator, sealed into the token the page sends back with a code. Nothing is stored yet.
func (s *Service) BeginTOTP(r *http.Request, username string) (accountview.TOTPEnrol, error) {
	if _, err := s.selfInfo(r, username); err != nil {
		return accountview.TOTPEnrol{}, err
	}
	secret, err := accounts.NewTOTPSecret()
	if err != nil {
		return accountview.TOTPEnrol{}, apiErr(http.StatusInternalServerError, "internal", "internal error")
	}
	tok, err := s.sealer.seal(purposeTOTP, totpEnrol{Secret: base64.RawURLEncoding.EncodeToString(secret), Hold: selfHold(username), Expires: s.now().Add(totpEnrolTTL).Unix()})
	if err != nil {
		return accountview.TOTPEnrol{}, apiErr(http.StatusInternalServerError, "internal", "internal error")
	}
	return accountview.TOTPEnrol{Enrol: tok, Secret: accounts.TOTPBase32(secret), URI: accounts.TOTPURI(s.productName(), username, secret)}, nil
}

// FinishTOTP confirms the code and stores the authenticator, replacing the one the account has.
func (s *Service) FinishTOTP(w http.ResponseWriter, r *http.Request, username, enrol, code string) error {
	info, err := s.selfInfo(r, username)
	if err != nil {
		return err
	}
	var t totpEnrol
	now := s.now()
	if s.sealer.open(purposeTOTP, enrol, &t) != nil || t.Hold != selfHold(username) || !now.Before(time.Unix(t.Expires, 0)) {
		return apiErr(http.StatusUnprocessableEntity, "bad_code", "the code is not right")
	}
	sec, _ := base64.RawURLEncoding.DecodeString(t.Secret)
	tf, err := accounts.NewTOTPFactor(sec, code, now)
	if err != nil {
		return apiErr(http.StatusUnprocessableEntity, "bad_code", "the code is not right")
	}
	_, addr := s.where(r)
	sid, err := s.store.SetTOTP(s.ref(r, info), username, addr, tf)
	if err != nil {
		return mapErr(err)
	}
	return s.reissue(w, r, info, sid)
}

// RemoveTOTP removes the authenticator; the last second factor cannot be removed.
func (s *Service) RemoveTOTP(w http.ResponseWriter, r *http.Request, username string) error {
	info, err := s.selfInfo(r, username)
	if err != nil {
		return err
	}
	_, addr := s.where(r)
	sid, err := s.store.RemoveTOTP(s.ref(r, info), username, addr)
	if err != nil {
		return mapErr(err)
	}
	return s.reissue(w, r, info, sid)
}

// BeginPasskey starts the registration of a passkey for the signed-in account.
func (s *Service) BeginPasskey(r *http.Request, username string) (accountview.PasskeyBegin, error) {
	if _, err := s.selfInfo(r, username); err != nil {
		return accountview.PasskeyBegin{}, err
	}
	a := s.store.Lookup(username)
	if a == nil {
		return accountview.PasskeyBegin{}, apiErr(http.StatusNotFound, "no_such_account", accounts.ErrNoSuchUser.Error())
	}
	if len(a.Passkeys) >= accounts.MaxPasskeys {
		return accountview.PasskeyBegin{}, mapErr(accounts.ErrTooManyPasskeys)
	}
	bucket, _ := s.where(r)
	creation, token, err := s.pk.BeginEnrol(withBucket(r.Context(), bucket), username, displayOf(a), selfHold(username))
	if err != nil {
		s.log.Error("could not start a passkey registration", "err", err)
		return accountview.PasskeyBegin{}, apiErr(http.StatusInternalServerError, "internal", "internal error")
	}
	b, err := json.Marshal(creation)
	if err != nil {
		return accountview.PasskeyBegin{}, apiErr(http.StatusInternalServerError, "internal", "internal error")
	}
	return accountview.PasskeyBegin{Ceremony: token, Options: b}, nil
}

// FinishPasskey verifies the attestation and stores the passkey.
func (s *Service) FinishPasskey(r *http.Request, username, ceremony string, credential json.RawMessage, name string) error {
	info, err := s.selfInfo(r, username)
	if err != nil {
		return err
	}
	bucket, addr := s.where(r)
	pk, err := s.pk.FinishEnrol(withBucket(r.Context(), bucket), username, selfHold(username), ceremony, credential, cleanKeyName(name), s.now())
	if err != nil {
		return apiErr(http.StatusUnprocessableEntity, "passkey_failed", "the passkey could not be added")
	}
	return mapErr(s.store.AddPasskey(s.ref(r, info), username, addr, *pk))
}

// RenamePasskey gives one of the account's passkeys a new name.
func (s *Service) RenamePasskey(r *http.Request, username, id, name string) error {
	info, err := s.selfInfo(r, username)
	if err != nil {
		return err
	}
	name = cleanKeyName(name)
	if name == "" {
		return apiErr(http.StatusBadRequest, "bad_name", "a passkey needs a name")
	}
	_, addr := s.where(r)
	return mapErr(s.store.RenamePasskey(s.ref(r, info), username, addr, id, name))
}

// RemovePasskey removes one of the account's passkeys; the last second factor cannot be removed.
func (s *Service) RemovePasskey(w http.ResponseWriter, r *http.Request, username, id string) error {
	info, err := s.selfInfo(r, username)
	if err != nil {
		return err
	}
	_, addr := s.where(r)
	sid, err := s.store.RemovePasskey(s.ref(r, info), username, addr, id)
	if err != nil {
		return mapErr(err)
	}
	return s.reissue(w, r, info, sid)
}

// EndMySessions is "sign out everywhere": every session of the account ends, this one included. With revoke, the account's API tokens
// and OAuth grants are revoked as well (5.11). The cookie of this browser is cleared.
func (s *Service) EndMySessions(w http.ResponseWriter, r *http.Request, username string, revoke bool) (accountview.Ended, error) {
	if _, err := s.selfInfo(r, username); err != nil {
		return accountview.Ended{}, err
	}
	a := s.store.Lookup(username)
	if a == nil {
		return accountview.Ended{}, apiErr(http.StatusNotFound, "no_such_account", accounts.ErrNoSuchUser.Error())
	}
	_, addr := s.where(r)
	by := accounts.Self(username, a.Name, addr)
	by.Bucket, _ = s.where(r)
	now := s.now()
	env := s.AdminEnv()
	out := accountview.Ended{OK: true}
	if !revoke {
		if err := s.store.EndSessions(by, username, "self", now); err != nil {
			return accountview.Ended{}, mapErr(err)
		}
		s.o.Login.ClearSession(w)
		return out, nil
	}
	if err := s.store.EndSessionsRevoking(by, username, "self", env.revocation(username), now); err != nil {
		return accountview.Ended{}, mapErr(err)
	}
	var resp AdminResponse
	env.revoke(by, username, &resp)
	out.Revoked = &accountview.Revoked{Pending: resp.RevokePending}
	if resp.Revoked != nil {
		out.Revoked.Tokens, out.Revoked.Grants = resp.Revoked.Tokens, resp.Revoked.Grants
	}
	if left := s.store.Lookup(username); left != nil && !left.PendingRevocations.Empty() {
		out.Revoked.Pending = true
	}
	s.o.Login.ClearSession(w)
	return out, nil
}

// NoticesSeen records that the holder has been shown the notices up to upTo (zero = all there are now).
func (s *Service) NoticesSeen(r *http.Request, username string, upTo time.Time) error {
	info, err := s.selfInfo(r, username)
	if err != nil {
		return err
	}
	if upTo.IsZero() {
		upTo = s.now()
	}
	_, addr := s.where(r)
	return mapErr(s.store.NoticesSeen(s.ref(r, info), username, addr, upTo))
}
