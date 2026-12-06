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
