package auth

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Re-authentication (docs/design-local-accounts.md, 6): a sensitive action needs a person who fully authenticated recently.
// The session service answers whether a request's session did (login.Service.RecentAuth); the window is
// auth.local.reauth_window. A local account is sent to the re-authentication page, a person who signed in through single
// sign-on is sent through the provider (the last sign-in at the provider counts), and every other credential is not a
// person's session and is never asked. The one exception is approving an MCP client in the built-in authorization server
// (RequireRecentLocalAuth): it asks local accounts alone, because a grant's claims are bounded from the sign-in that approved
// it and an SSO session up to a day old may approve one.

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

// FreshSignInWindow is how recent a forced sign-in must be for FreshSignIn (the remote console, docs/design-remote-console.md).
const FreshSignInWindow = 15 * time.Minute

// FreshSignInPath is where a person is sent to sign in again at the provider and be asked for their credentials: it adds
// prompt=login and max_age=0 and the callback checks the provider's auth_time. The console builds the return path itself, because
// the browser sends no Referer.
const FreshSignInPath = OIDCReauthPath + "?fresh=1&return=/"

// FreshSignIn says id is a single sign-on session whose last forced sign-in, as the provider timed it (auth_time), was less than
// FreshSignInWindow ago (a minute of clock difference in the future is let through).
func FreshSignIn(id *Identity, now time.Time) bool {
	if id == nil || id.Method != MethodOIDC || id.FreshAt.IsZero() {
		return false
	}
	age := now.Sub(id.FreshAt)
	return age >= -time.Minute && age < FreshSignInWindow
}

// RequireFreshSignIn answers 403 and returns true when the request's identity (from its context) has no fresh sign-in, like
// RequireRecentAuth: true means it has refused and written the response, false means go on. A single sign-on session without
// a fresh sign-in gets fresh_signin_required, with where to sign in again (not reauth_required, so the console does not send
// the browser away by itself); any other identity (a local account, a token, none) gets fresh_signin_unavailable and no link,
// because no sign-in at a provider can make it fresh. It checks neither the issuer nor the role: call it after the
// infrastructure administrator gate, never in place of it.
func RequireFreshSignIn(w http.ResponseWriter, r *http.Request, now time.Time) bool {
	id := FromContext(r.Context())
	if FreshSignIn(id, now) {
		return false
	}
	body := map[string]any{"error": "fresh_signin_unavailable", "message": "only a person who signs in through the organisation's provider can do this"}
	if id != nil && id.Method == MethodOIDC {
		body = map[string]any{
			"error":         "fresh_signin_required",
			"message":       "sign in again at your organisation's provider, then try again",
			"signin":        FreshSignInPath,
			"maxAgeSeconds": int(FreshSignInWindow.Seconds()),
		}
		if !id.FreshAt.IsZero() {
			body["signedInAt"] = id.FreshAt.UTC().Format(time.RFC3339)
		}
	}
	b, _ := json.Marshal(body)
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write(append(b, '\n'))
	return true
}
