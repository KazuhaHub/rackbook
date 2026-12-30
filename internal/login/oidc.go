package login

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	authoidc "github.com/KazuhaHub/authcore/oidc"

	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/clientip"
	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/roles"
)

// loginFail sends the browser to the login page with an error the console
// knows how to explain. return is kept so a retry lands where the user was.
func (s *Service) loginFail(w http.ResponseWriter, r *http.Request, code, ret string) {
	http.Redirect(w, r, loginURL(ret, url.Values{"error": {code}}), http.StatusSeeOther)
}

// oidcStart begins the authorization-code flow: it stores the protocol state
// in memory, binds it to this browser with a cookie, and redirects to the IdP.
func (s *Service) oidcStart(w http.ResponseWriter, r *http.Request) {
	if !s.ssoOn() {
		writeErr(w, http.StatusNotFound, "sso_off", "single sign-on is not configured")
		return
	}
	ret := SafeReturn(r.URL.Query().Get("return"))
	if !s.limit.allow(clientip.Of(r, s.trusted)) {
		s.log.Warn("login start rate limited", "remote", clientip.Of(r, s.trusted))
		http.Error(w, "too many login attempts, wait a minute", http.StatusTooManyRequests)
		return
	}
	p, err := s.provider()
	if err != nil {
		s.log.Error("OIDC provider unavailable", "err", err)
		s.loginFail(w, r, "idp_unavailable", ret)
		return
	}
	az, err := p.Begin()
	if err != nil {
		s.log.Error("OIDC begin failed", "err", err)
		s.loginFail(w, r, "idp_unavailable", ret)
		return
	}
	fresh := r.URL.Query().Get("fresh") == "1"
	authURL := az.URL
	if fresh {
		// The provider is asked to sign the person in again (prompt=login) and to say when it did (max_age makes auth_time
		// part of the ID token, OIDC Core 3.1.2.1); the callback checks that it did.
		authURL, err = freshAuthURL(az.URL, s.loginHint(r))
		if err != nil {
			s.log.Error("OIDC begin failed", "err", err)
			s.loginFail(w, r, "idp_unavailable", ret)
			return
		}
	}
	id, err := s.pending.put(az.State, ret, fresh, s.now())
	if err != nil {
		s.log.Error("could not store the login state", "err", err)
		s.loginFail(w, r, "idp_unavailable", ret)
		return
	}
	setCookie(w, LoginCookie, id, int(pendingTTL.Seconds()))
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, authURL, http.StatusFound)
}

// freshMaxAge is the max_age, in seconds, of a forced sign-in. It is not 0 because Microsoft Entra likely (not confirmed on a
// tenant) sets the ID token's exp to about auth_time + max_age, so that a token asked for with max_age=0 is already expired when
// it arrives. It does not decide what counts as fresh: prompt=login asks for the new sign-in, and the callback holds auth_time to
// the start of the attempt.
const freshMaxAge = 600

// loginHint is the sign-in name of the session r carries, for the provider to fill in when that person signs in again; empty when
// there is none to give: no valid single sign-on session, an identity that is not a sign-in name (a subject, a display name), or the
// UPN Entra makes for a guest (user_home.example#EXT#@tenant), which is not the name the guest types.
// It is a convenience and decides nothing: the callback takes the identity from the ID token, whoever signs in.
func (s *Service) loginHint(r *http.Request) string {
	sess, err := s.readSession(r)
	if err != nil || sess.Method != auth.MethodOIDC || strings.Contains(sess.ID, "#ext#") {
		return ""
	}
	switch sess.Clm {
	case "preferred_username", "upn", "email":
		return sess.ID
	}
	return ""
}

// freshAuthURL adds prompt=login, max_age=freshMaxAge and, when hint is not empty, login_hint to an authorization URL, replacing
// any value already there.
func freshAuthURL(raw, hint string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", err
	}
	q.Set("prompt", "login")
	q.Set("max_age", strconv.Itoa(freshMaxAge))
	if hint != "" {
		q.Set("login_hint", hint)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// freshSkew is how far the provider's auth_time may differ from this server's clock, either way.
const freshSkew = 60 * time.Second

// authTime reads the auth_time claim of a verified ID token: a JSON number of seconds. ok is false when it is missing or not a
// number.
func authTime(a *authoidc.Assertion) (int64, bool) {
	var claims map[string]json.RawMessage
	if err := a.Claims(&claims); err != nil {
		return 0, false
	}
	raw, present := claims["auth_time"]
	if !present {
		return 0, false
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err != nil || f <= 0 || f > 1<<40 {
		return 0, false
	}
	return int64(f), true
}

// oneParam returns the single value of a query parameter; ok is false when
// the parameter is repeated (an ambiguous callback is refused outright).
func oneParam(q url.Values, k string) (string, bool) {
	v := q[k]
	if len(v) > 1 {
		return "", false
	}
	if len(v) == 0 {
		return "", true
	}
	return v[0], true
}

// oidcCallback completes the flow, exactly as docs/design-v0.2.md 2.2:
//  1. duplicate or missing state/code, and an IdP error, get a friendly page;
//  2. the browser-binding cookie must name a pending login whose state is the
//     callback's, and that login is taken atomically (a replay finds nothing);
//  3. Complete verifies the ID token; claims are decoded with an explicit schema;
//  4. tid is checked against allowed_tenants;
//  5. the identity claim is folded to lowercase ASCII;
//  6. a role is required (else 403, logged);
//  7. the session is issued and the browser goes to the stored return path.
func (s *Service) oidcCallback(w http.ResponseWriter, r *http.Request) {
	var bindID string
	if c, err := r.Cookie(LoginCookie); err == nil {
		bindID = c.Value
	}
	// A test sign-in is how a first setup or a fix is checked while single sign-on is still off (no secret yet, a secret bound to
	// another provider): its callback is let through, and it never issues a session. Any other callback needs single sign-on on.
	if !s.ssoOn() && !s.pending.isTest(bindID) {
		writeErr(w, http.StatusNotFound, "sso_off", "single sign-on is not configured")
		return
	}
	w.Header().Set("Cache-Control", "no-store")

	q := r.URL.Query()
	state, ok1 := oneParam(q, "state")
	code, ok2 := oneParam(q, "code")
	idpErr, ok3 := oneParam(q, "error")
	if !ok1 || !ok2 || !ok3 {
		s.log.Warn("login refused: duplicate callback parameters", "remote", r.RemoteAddr)
		s.loginFail(w, r, "bad_callback", "")
		return
	}
	if idpErr != "" {
		// The IdP echoes state: only the matching browser's pending login is
		// dropped, so a forged link cannot cancel someone else's login.
		if bindID != "" && state != "" {
			e, res := s.pending.take(bindID, state)
			if res != takeBinding {
				clearCookie(w, LoginCookie)
			}
			if res == takeOK && e.test != "" {
				// the provider refused a test sign-in: that is its result
				s.tests.fail(e.test, "idp_error")
				http.Redirect(w, r, s.trialPage(e.test, ""), http.StatusSeeOther)
				return
			}
		}
		s.log.Warn("login failed at the IdP", "error", sanitizeLog(idpErr), "remote", r.RemoteAddr)
		s.loginFail(w, r, "idp_error", "")
		return
	}
	if state == "" || code == "" {
		s.log.Warn("login refused: callback without state or code", "remote", r.RemoteAddr)
		s.loginFail(w, r, "bad_callback", "")
		return
	}
	if bindID == "" {
		s.log.Warn("login refused: no browser-binding cookie", "remote", r.RemoteAddr)
		s.loginFail(w, r, "expired", "")
		return
	}
	entry, res := s.pending.take(bindID, state)
	switch res {
	case takeUnknown:
		clearCookie(w, LoginCookie)
		s.log.Warn("login refused: unknown, expired or replayed state", "remote", r.RemoteAddr)
		s.loginFail(w, r, "expired", "")
		return
	case takeBinding:
		// the pending login (and its cookie) stay: a forged callback must not cancel it
		s.log.Warn("login refused: state does not match the browser", "remote", r.RemoteAddr)
		s.loginFail(w, r, "bad_callback", "")
		return
	}
	clearCookie(w, LoginCookie) // single use
	if entry.test != "" {
		s.trialCallback(w, r, entry, state, code)
		return
	}
	// One snapshot of single sign-on for the whole callback: the exchange, the claims, the tenants and the stamp of the session are
	// all of the provider the exchange was made with, whatever changes meanwhile.
	st := s.ssoState()
	if !st.Active {
		writeErr(w, http.StatusNotFound, "sso_off", "single sign-on is not configured")
		return
	}
	p, err := s.providerFor(st)
	if err != nil {
		s.log.Error("OIDC provider unavailable", "err", err)
		s.loginFail(w, r, "idp_unavailable", entry.ret)
		return
	}
	assertion, err := p.Complete(r.Context(), state, code, entry.state)
	if err != nil {
		s.log.Warn("login failed: ID token or code exchange rejected", "reason", completeReason(err), "detail", completeDetail(err), "remote", r.RemoteAddr)
		s.loginFail(w, r, "idp_error", entry.ret)
		return
	}
	id, tid, ov, err := s.identityFromClaimsWith(assertion, st.OIDC)
	if err != nil {
		s.log.Warn("login failed: claims", "reason", err.Error(), "subject", sanitizeLog(assertion.Subject))
		s.record(r, audit.Event{Event: "login_refused", Reason: "claims", Method: auth.MethodOIDC})
		s.loginFail(w, r, "claims", entry.ret)
		return
	}
	if allowed := st.OIDC.AllowedTenants; len(allowed) > 0 && !tenantAllowed(allowed, tid) {
		s.log.Warn("login refused: tenant not allowed", "identity", id.ID, "tid", sanitizeLog(tid))
		s.record(r, audit.Event{Event: "login_refused", Reason: "tenant", Identity: id.ID, Name: id.Name, Method: auth.MethodOIDC})
		s.loginFail(w, r, "tenant", entry.ret)
		return
	}
	if ov.groups || ov.appRoles {
		s.log.Warn("the ID token has more groups or app roles than the sign-in can use; the rest are ignored (use app roles, or have the provider send only the groups this app uses)",
			"identity", id.ID, "groups", ov.groups, "appRoles", ov.appRoles)
	}
	ev := s.evaluate(id)
	role := ev.EffectiveRole()
	if role == roles.None {
		s.log.Warn("login refused: identity has no role", "identity", id.ID, "method", auth.MethodOIDC)
		s.record(r, audit.Event{Event: "login_refused", Reason: "no_role", Identity: id.ID, Name: id.Name, Method: auth.MethodOIDC, Groups: overageNote(ov.groups), AppRoles: overageNote(ov.appRoles)})
		// someone who had a role and lost it is a change, though they get no session
		s.observeRole(r, ev, audit.CauseSignIn, false)
		s.loginFail(w, r, "no_role", "")
		return
	}
	authTimeUsed := false // an ordinary sign-in whose auth_time was taken as its fresh time
	// authTimeNote is the fixed word the login line carries about auth_time, never its value: fresh (a forced re-sign-in), used,
	// stale (used, but at least as old as auth.FreshSignInWindow), ignored (in the future), absent (missing or not a number)
	authTimeNote := "absent"
	if entry.fresh {
		// The person was sent to sign in again: the provider's own auth_time must say it happened since this attempt began.
		// A token without it, or with an old one, is a silent re-sign-in and is refused; the session they have stays as it is.
		now := s.now().Unix()
		at, ok := authTime(assertion)
		skew := int64(freshSkew.Seconds())
		// The token's iat is not compared: a provider may backdate it (Entra does, by about five minutes).
		why := "" // a fixed word for the log, never the value
		switch {
		case !ok:
			why = "missing"
		case at < entry.began.Unix()-skew:
			why = "before_attempt"
		case at > now+skew:
			why = "future"
		}
		if why != "" {
			s.log.Warn("login refused: the provider did not sign the person in again", "identity", id.ID, "auth_time", why)
			s.record(r, audit.Event{Event: "login_refused", Reason: "not_fresh", Identity: id.ID, Name: id.Name, Method: auth.MethodOIDC})
			s.loginFail(w, r, "not_fresh", entry.ret)
			return
		}
		id.FreshAt = time.Unix(min(at, now), 0)
		authTimeNote = "fresh"
	} else if at, ok := authTime(assertion); ok {
		// An ordinary sign-in counts too, when the provider says when the person really signed in: signing in once in the
		// morning is then enough. Without a sane auth_time it stays zero, and the person uses "sign in again" (which forces it).
		now := s.now().Unix()
		skew := int64(freshSkew.Seconds())
		if at <= now+skew {
			id.FreshAt = time.Unix(min(at, now), 0)
			authTimeUsed = true
			authTimeNote = "used"
			if now-at >= int64(auth.FreshSignInWindow.Seconds()) {
				// taken, but at least as old as the window: the session is not fresh and editing asks to sign in again
				authTimeNote = "stale"
			}
		} else {
			authTimeNote = "ignored"
		}
	}
	sess, cut, err := s.issueUnder(w, id, auth.MethodOIDC, "", &st.OIDC)
	if err != nil {
		// even without its groups and roles the session does not fit a cookie: say so, never loop
		s.log.Error("login refused: the session does not fit a cookie", "identity", id.ID, "err", err)
		s.record(r, audit.Event{Event: "login_refused", Reason: "session_too_large", Identity: id.ID, Name: id.Name, Method: auth.MethodOIDC})
		s.loginFail(w, r, "session_too_large", entry.ret)
		return
	}
	// values dropped to fit the cookie count as an overage, like a list cut at the cap
	ov.groups, ov.appRoles = ov.groups || cut.groups, ov.appRoles || cut.appRoles
	s.log.Info("login", "identity", id.ID, "method", auth.MethodOIDC, "auth_time", authTimeNote, "remote", r.RemoteAddr)
	e := audit.Event{Event: "login", Identity: id.ID, Name: id.Name, Method: auth.MethodOIDC, Role: role.String(), Groups: overageNote(ov.groups), AppRoles: overageNote(ov.appRoles)}
	if entry.fresh {
		e.Detail = []string{"fresh"}
	} else if authTimeUsed {
		// this ordinary sign-in took the provider's auth_time as its fresh time; it counts as fresh only while that time is less
		// than auth.FreshSignInWindow old, so one that was already stale is recorded here and is not fresh
		e.Detail = []string{"auth_time:" + strconv.FormatInt(id.FreshAt.Unix(), 10)}
	}
	if s.o.Infra != nil {
		// how the person is an infra administrator or auditor, from the claims the session kept
		now := s.now()
		kept := identityOf(sess)
		e.InfraVia, e.InfraAuditorVia = s.o.Infra.Via(kept, now)
		e.InfraOverage = s.o.Infra.Overage(kept, now, ov.groups, ov.appRoles)
	}
	s.record(r, e)
	s.observeRole(r, ev, audit.CauseSignIn, true)
	s.markObserved(sess)
	http.Redirect(w, r, SafeReturn(entry.ret), http.StatusSeeOther)
}

// SubjectPrefix starts the identity of a login in auth.oidc.identity: subject
// mode; auth.roles names such users oidc:<sub>.
const SubjectPrefix = "oidc:"

// identityFromSubject names the login by the ID token's sub, which the
// verified token binds to this issuer.
func (s *Service) identityFromSubject(claims map[string]json.RawMessage, str func(string, bool) (string, error), oc config.OIDC) (*auth.Identity, string, overage, error) {
	sub, err := str("sub", true)
	if err != nil {
		return nil, "", overage{}, err
	}
	sub = strings.TrimSpace(sub)
	if sub == "" || len(sub) > 255 || !utf8.ValidString(sub) || strings.ContainsFunc(sub, func(r rune) bool { return r <= 0x20 || r == 0x7f || r == '<' || r == '>' }) {
		return nil, "", overage{}, errors.New("claim sub is empty or not usable as an identity")
	}
	_, nameClaim := oc.ClaimsOrDefault()
	name, err := str(nameClaim, false)
	if err != nil {
		return nil, "", overage{}, err
	}
	tid, err := str("tid", false)
	if err != nil {
		return nil, "", overage{}, err
	}
	groups, appRoles, ov := listClaims(claims)
	return &auth.Identity{ID: roles.FoldASCII(SubjectPrefix + sub), Name: cleanName(name), Method: auth.MethodOIDC, Groups: groups, AppRoles: appRoles,
		OIDCClaim: "sub", OIDCTenant: roles.FoldASCII(strings.TrimSpace(tid))}, tid, ov, nil
}

// identityFromClaimsWith is identityFromClaims under the given OIDC settings: the settings in force, or those of a test
// sign-in that has not been saved.
func (s *Service) identityFromClaimsWith(a *authoidc.Assertion, oc config.OIDC) (*auth.Identity, string, overage, error) {
	var claims map[string]json.RawMessage
	if err := a.Claims(&claims); err != nil {
		return nil, "", overage{}, errors.New("claims are not a JSON object")
	}
	idClaim, nameClaim := oc.ClaimsOrDefault()
	str := func(k string, required bool) (string, error) {
		raw, ok := claims[k]
		if !ok {
			if required {
				return "", errors.New("claim " + k + " is missing")
			}
			return "", nil
		}
		var v string
		if json.Unmarshal(raw, &v) != nil {
			return "", errors.New("claim " + k + " is not a string")
		}
		return v, nil
	}
	if oc.BySubject() {
		return s.identityFromSubject(claims, str, oc)
	}
	ident, err := str(idClaim, true)
	if err != nil {
		return nil, "", overage{}, err
	}
	ident = strings.TrimSpace(ident)
	if ident == "" || len(ident) > 320 || !utf8.ValidString(ident) || strings.ContainsFunc(ident, func(r rune) bool {
		return r <= 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 || r == '<' || r == '>'
	}) {
		return nil, "", overage{}, errors.New("claim " + idClaim + " is empty or not usable as an identity")
	}
	if strings.HasPrefix(strings.ToLower(ident), SubjectPrefix) {
		// The oidc: prefix names subject identities only; a claim must not be able to forge one.
		return nil, "", overage{}, errors.New("claim " + idClaim + " must not start with " + SubjectPrefix)
	}
	if strings.HasPrefix(roles.FoldASCII(ident), roles.LocalPrefix) {
		// local:<username> is the identity of a local account; a claim must not be able to look like one
		return nil, "", overage{}, errors.New("claim " + idClaim + " must not start with " + roles.LocalPrefix)
	}
	if strings.HasPrefix(roles.FoldASCII(ident), auth.ModulePrefix) {
		// module:<name> is the identity of a module's host credential
		return nil, "", overage{}, errors.New("claim " + idClaim + " must not start with " + auth.ModulePrefix)
	}
	if strings.EqualFold(ident, auth.AnchorIdentity) {
		// the identity of the audit anchor's commit belongs to Rackbook itself
		return nil, "", overage{}, errors.New("claim " + idClaim + " must not be " + auth.AnchorIdentity)
	}
	if idClaim == "email" {
		// An e-mail address is only an identity if the IdP vouches for it
		// (Entra does not: its "email" claim is user-editable).
		var verified bool
		if raw, ok := claims["email_verified"]; !ok || json.Unmarshal(raw, &verified) != nil || !verified {
			return nil, "", overage{}, errors.New("claim email is used as the identity but email_verified is not true")
		}
	}
	name, err := str(nameClaim, false)
	if err != nil {
		return nil, "", overage{}, err
	}
	name = cleanName(name)
	tid, err := str("tid", false)
	if err != nil {
		return nil, "", overage{}, err
	}
	groups, appRoles, ov := listClaims(claims)
	id := &auth.Identity{ID: roles.FoldASCII(ident), Name: name, Method: auth.MethodOIDC, Groups: groups, AppRoles: appRoles,
		OIDCClaim: idClaim, OIDCTenant: roles.FoldASCII(strings.TrimSpace(tid))}
	if strings.Contains(ident, "@") {
		id.Email = id.ID
	}
	return id, tid, ov, nil
}

// overage says which claim lists of the ID token could not be used whole. The
// sign-in still succeeds, with the values that fit (none, for Entra's overage);
// the login event records it.
type overage struct{ groups, appRoles bool }

// listClaims reads the groups and the roles claims, bounded as the session keeps
// them (first 40 values, 700 bytes), and says which was cut off.
//
// Only the top-level claims are read: Keycloak's resource_access.<client>.roles
// is not, a mapper has to put the roles in the top-level roles claim.
func listClaims(claims map[string]json.RawMessage) (groups, appRoles []string, ov overage) {
	if entraGroupsOverage(claims) {
		// Entra sends no groups past 200 and points at Microsoft Graph instead: whatever
		// groups claim might be there is not the person's whole membership, so none is used.
		ov.groups = true
	} else {
		groups, ov.groups = boundGroups(stringList(claims, "groups"))
	}
	appRoles, ov.appRoles = boundAppRoles(stringList(claims, "roles"))
	return groups, appRoles, ov
}

// stringList reads a claim that is an array of strings, as Entra, Keycloak and
// Authentik send groups and roles; anything else is an empty list.
func stringList(claims map[string]json.RawMessage, name string) []string {
	raw, ok := claims[name]
	if !ok {
		return nil
	}
	var v []string
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	return v
}

// entraGroupsOverage detects Entra's two signals that the groups were left out
// because the person is in too many (more than 200 in a JWT): _claim_names has a
// "groups" key, and hasgroups is true (a boolean, or the string "true").
func entraGroupsOverage(claims map[string]json.RawMessage) bool {
	if raw, ok := claims["_claim_names"]; ok {
		var names map[string]json.RawMessage
		if json.Unmarshal(raw, &names) == nil {
			if _, ok := names["groups"]; ok {
				return true
			}
		}
	}
	if raw, ok := claims["hasgroups"]; ok {
		var b bool
		if json.Unmarshal(raw, &b) == nil {
			return b
		}
		var str string
		if json.Unmarshal(raw, &str) == nil {
			return strings.EqualFold(strings.TrimSpace(str), "true")
		}
	}
	return false
}

func tenantAllowed(allowed []string, tid string) bool {
	if tid == "" {
		return false
	}
	for _, a := range allowed {
		if roles.FoldASCII(strings.TrimSpace(a)) == roles.FoldASCII(tid) {
			return true
		}
	}
	return false
}

// cleanName makes a display name safe for logs, commit authors and the
// session cookie: control characters become spaces, the length is bounded.
func cleanName(n string) string {
	n = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 || r == '<' || r == '>' {
			return ' '
		}
		return r
	}, n)
	n = strings.TrimSpace(n)
	if len(n) > 200 {
		n = strings.ToValidUTF8(n[:200], "")
	}
	return n
}

func sanitizeLog(s string) string {
	if len(s) > 100 {
		s = s[:100]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}

func completeReason(err error) string {
	switch {
	case errors.Is(err, authoidc.ErrExchange):
		return "code exchange"
	case errors.Is(err, authoidc.ErrInvalidToken):
		return "id token"
	case errors.Is(err, authoidc.ErrNonceMismatch):
		return "nonce"
	case errors.Is(err, authoidc.ErrInvalidState):
		return "state"
	}
	return "other"
}

// completeDetail names the check inside the library that rejected the ID
// token. It is a fixed phrase chosen by the library, never token or claim
// content, so it is safe to log. It is empty when the library gave none.
func completeDetail(err error) string {
	return authoidc.TokenReason(err)
}
