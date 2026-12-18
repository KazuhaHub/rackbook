package auth

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Re-authentication (docs/design-local-accounts.md, 6): an action that is not one of the root-level ones below needs a person who
// fully authenticated recently. The session service answers whether a request's session did (login.Service.RecentAuth); the
// window is auth.local.reauth_window. A local account is sent to the re-authentication page, a person who signed in through
// single sign-on is sent through the provider (the last sign-in at the provider counts), and every other credential is not a
// person's session and is never asked.
//
// RequireRecentAuth is still the gate of: creating an API token (tokens.go), the local-account changes of one's own account other
// than adding a passkey (password, authenticator, renaming and removing a passkey, ending sessions), and the test sign-in of the
// single sign-on settings. RequireRecentLocalAuth is the gate of approving an MCP client in the built-in authorization server: it
// asks local accounts alone, because a grant's claims are bounded from the sign-in that approved it and an SSO session up to a day
// old may approve one. Everything that can make someone root or act as root uses RequireFreshSignIn below instead.

type recentAuther interface {
	RecentAuth(r *http.Request, window time.Duration) bool
}

// ReauthPath is the page that asks a local account for its password and second factor again.
const ReauthPath = "/auth/local/reauth"

// OIDCReauthPath is where a person from single sign-on goes to sign in at the provider again.
const OIDCReauthPath = "/auth/oidc/start"

// NeedsReauth says id is a local account's session whose last full authentication is older than the window, so that the
// sensitive action it asks for must wait for a re-authentication.
func (a *Authenticator) NeedsReauth(r *http.Request, id *Identity) bool { return a.needs(r, id, true) }

// needs is NeedsReauth, and with sso also for a person who signed in through single sign-on.
func (a *Authenticator) needs(r *http.Request, id *Identity, sso bool) bool {
	if id == nil || (id.Method != MethodLocal && !(sso && id.Method == MethodOIDC)) {
		return false
	}
	ra, ok := a.cfg.Sessions.(recentAuther)
	if !ok {
		// a local session that cannot say when it authenticated is not recent; a single sign-on identity whose session service cannot
		// say (a deployment that vouches for people some other way) is not asked
		return id.Method == MethodLocal
	}
	window := 10 * time.Minute
	if a.cfg.Config != nil {
		if c := a.cfg.Config(); c != nil {
			window = c.Auth.SignInSettings().ReauthWindow
		}
	}
	return !ra.RecentAuth(r, window)
}

// RequireRecentAuth answers 403 reauth_required, with the page to go to and to come back from, and returns true when the
// request is a local session that must re-authenticate first. The console opens the page and returns.
func (a *Authenticator) RequireRecentAuth(w http.ResponseWriter, r *http.Request) bool {
	return a.require(w, r, true)
}

// RequireRecentLocalAuth is RequireRecentAuth for local accounts alone: the gate of approving an MCP client, the one exception (see above).
func (a *Authenticator) RequireRecentLocalAuth(w http.ResponseWriter, r *http.Request) bool {
	return a.require(w, r, false)
}

func (a *Authenticator) require(w http.ResponseWriter, r *http.Request, sso bool) bool {
	if a == nil {
		return false
	}
	id := FromContext(r.Context())
	if !a.needs(r, id, sso) {
		return false
	}
	back := "/"
	if ref := r.Referer(); ref != "" {
		if u, err := url.Parse(ref); err == nil && strings.EqualFold(u.Host, r.Host) && strings.HasPrefix(u.Path, "/") && !strings.HasPrefix(u.Path, "//") && !strings.HasPrefix(u.Path, "/auth/") {
			back = u.RequestURI()
		}
	}
	path, msg := ReauthPath, "confirm it is you with your password and second factor, then try again"
	if id.Method == MethodOIDC {
		path, msg = OIDCReauthPath, "sign in again at your organisation's provider, then try again"
	}
	b, _ := json.Marshal(map[string]string{
		"error":   "reauth_required",
		"message": msg,
		"reauth":  path + "?return=" + url.QueryEscape(back),
	})
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write(append(b, '\n'))
	return true
}

// FreshSignInWindow is how recent a fresh sign-in must be for FreshSignIn. It is fixed here: no setting changes it.
const FreshSignInWindow = 15 * time.Minute

// The ways a person renews a sign-in, as the "method" of a fresh_signin_required answer. The web client uses it to know which
// prompt to show.
const (
	// FreshSSO: go through the single sign-on provider again (prompt=login, max_age=0, checked against auth_time).
	FreshSSO = "sso"
	// FreshPasskey: answer a new WebAuthn assertion with user verification (PasskeyFreshPath).
	FreshPasskey = "passkey"
	// FreshLocal: the password and the second factor again, on the re-authentication page of local accounts.
	FreshLocal = "local"
)

// FreshSignInPath is where a person from single sign-on is sent to sign in again at the provider and be asked for their
// credentials: it adds prompt=login and max_age=0 and the callback checks the provider's auth_time. The client replaces the
// return path with the page it is on, because the browser sends no Referer.
const FreshSignInPath = OIDCReauthPath + "?fresh=1&return=/"

// FreshLocalPath is the re-authentication page of a local account, which comes back to return.
const FreshLocalPath = ReauthPath + "?return=%2F"

// PasskeyFreshPath is the base of the two endpoints of a fresh passkey sign-in: POST <base>/begin and POST <base>/finish.
const PasskeyFreshPath = "/auth/passkey/fresh"

// FreshSignIn says id is a person's session whose last fresh sign-in was less than FreshSignInWindow ago (a minute of clock
// difference in the future is let through). Every method that has a person behind it can give one, and only these:
//
//   - single sign-on: a sign-in forced to ask again, as the provider timed it (auth_time);
//   - a passkey session: a WebAuthn assertion with user verification;
//   - a local account: its password and second factor (a sign-in or a re-authentication), and only while the account has a second
//     factor (Identity.NoSecondFactor is false).
//
// FreshAt carries that time. A token, an MCP or OAuth grant, MCPHub and a Cloudflare Access identity are never fresh, whatever
// FreshAt says. The one exception is a server run with --auth none, which has no sign-in at all: whoever reaches it is the
// owner already, so there is nothing to renew and nothing to prove, and the check passes (as it always has there).
func FreshSignIn(id *Identity, now time.Time) bool {
	if id != nil && id.Method == MethodNone && id.Token == "" && id.Via == "" {
		return true
	}
	if id == nil || id.FreshAt.IsZero() || id.Token != "" || id.Via != "" || id.NoSecondFactor {
		return false
	}
	switch id.Method {
	case MethodOIDC, MethodPasskey, MethodLocal:
	default:
		return false
	}
	age := now.Sub(id.FreshAt)
	return age >= -time.Minute && age < FreshSignInWindow
}

// FreshHow says how id can renew its sign-in (FreshSSO, FreshPasskey or FreshLocal) and the path that does it, or "" when no
// sign-in can make it fresh: a credential of any kind, and a local account with no second factor.
func FreshHow(id *Identity) (method, path string) {
	if id == nil || id.Token != "" || id.Via != "" {
		return "", ""
	}
	switch id.Method {
	case MethodOIDC:
		return FreshSSO, FreshSignInPath
	case MethodPasskey:
		return FreshPasskey, PasskeyFreshPath
	case MethodLocal:
		if id.NoSecondFactor {
			return "", ""
		}
		return FreshLocal, FreshLocalPath
	}
	return "", ""
}

// FreshBody is the JSON answer for an identity that is not fresh: fresh_signin_required with the way to renew (method and
// signin), or fresh_signin_unavailable when none can. It is what RequireFreshSignIn writes and what the infra editors repeat in
// their state.
func FreshBody(id *Identity) map[string]any {
	method, path := FreshHow(id)
	if method == "" {
		body := map[string]any{"error": "fresh_signin_unavailable", "message": "only a person who signs in on the console can do this: not a token, a grant or a proxy's identity"}
		if id != nil && id.Method == MethodLocal && id.NoSecondFactor {
			body["reason"] = "no_second_factor"
			body["message"] = "this local account has no second factor: add an authenticator or a passkey first, then sign in again"
		}
		return body
	}
	msg := map[string]string{
		FreshSSO:     "sign in again at your organisation's provider, then try again",
		FreshPasskey: "confirm with your passkey, then try again",
		FreshLocal:   "confirm it is you with your password and second factor, then try again",
	}[method]
	body := map[string]any{
		"error":         "fresh_signin_required",
		"message":       msg,
		"method":        method,
		"signin":        path,
		"maxAgeSeconds": int(FreshSignInWindow.Seconds()),
	}
	if !id.FreshAt.IsZero() {
		body["signedInAt"] = id.FreshAt.UTC().Format(time.RFC3339)
	}
	return body
}

// FreshState is what a page shows about the sign-in before anything is refused: whether it is fresh now, the window, when it
// was, and, when it is not, how to renew it (method, signin) or, when nothing can (a credential, or a local account with no second
// factor), why (reason). The infra editors' state and the remote console's state carry it.
func FreshState(id *Identity, now time.Time) map[string]any {
	fresh := FreshSignIn(id, now)
	out := map[string]any{"fresh": fresh, "maxAgeSeconds": int64(FreshSignInWindow / time.Second)}
	if id != nil && !id.FreshAt.IsZero() {
		out["signedInAt"] = id.FreshAt.UTC().Format(time.RFC3339)
	}
	if fresh {
		return out
	}
	if method, path := FreshHow(id); method != "" {
		out["method"], out["signin"] = method, path
	} else if reason, ok := FreshBody(id)["reason"]; ok {
		out["reason"] = reason
	}
	return out
}

// RequireFreshSignIn answers 403 and returns true when the request's identity (from its context) has no fresh sign-in, like
// RequireRecentAuth: true means it has refused and written the response, false means go on. A person who can renew gets
// fresh_signin_required, with the way to do it (FreshBody), and the console does not send the browser away by itself; an identity
// that cannot be made fresh gets fresh_signin_unavailable and no link. It checks neither the issuer nor the role: call it after
// the administrator gate, never in place of it. It is the gate of everything that can make someone root or act as root: infra
// writes and secrets, the remote console, every change of the auth block, local accounts, and accepting a rewritten history.
func RequireFreshSignIn(w http.ResponseWriter, r *http.Request, now time.Time) bool {
	id := FromContext(r.Context())
	if FreshSignIn(id, now) {
		return false
	}
	b, _ := json.Marshal(FreshBody(id))
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write(append(b, '\n'))
	return true
}
