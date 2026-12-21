package login

import (
	"errors"
	"net/http"
	"time"

	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/roles"
)

// The one path that issues a local session (docs/design-local-accounts.md, 5.6 and 6). It is not a route: the
// sign-in service of local accounts (internal/localauth) calls it after it has verified a password and a second
// factor, and nothing else may. Service.issue still refuses the method.

// LocalGrant is a verified sign-in of a local account.
type LocalGrant struct {
	Username string
	Name     string
	// Factor is totp or passkey, the factor that was verified.
	Factor string
	// AuthAt, when set, is when the person last fully authenticated: a session issued again after the account renewed its session id
	// (a new password, a changed factor) keeps the time of the authentication it replaces. Zero means now.
	AuthAt time.Time
	// Reissue marks a session issued again after the account renewed its session id (a new password, a changed factor): Issued keeps the
	// time of the session it replaces (the absolute lifetime is not extended), no sign-in is observed, and Sid is the session id the change
	// left, which the account must still have: if the sessions were ended meanwhile nothing is issued.
	Reissue bool
	Issued  time.Time
	Sid     string
}

// LocalInfo is what a valid local session says about its holder.
type LocalInfo struct {
	Username string
	Name     string
	// AuthAt is when the person last fully authenticated (sign-in or re-authentication).
	AuthAt time.Time
	// Issued is when this session was issued.
	Issued time.Time
	// Sid is the account's session id the session carries.
	Sid    string
	Factor string
}

// LocalRole is the role the local account has now, by the same evaluation as every request.
func (s *Service) LocalRole(username string) roles.Role {
	return s.roleOf(&auth.Identity{ID: roles.LocalPrefix + username, Method: auth.MethodLocal})
}

// InfraOnLogin records on a login event how the person is an infra administrator or auditor (the same fields as the
// single sign-on login event), as the lists say it now. It does nothing without /infra.
func (s *Service) InfraOnLogin(id *auth.Identity, e *audit.Event) {
	if s.o.Infra == nil || id == nil {
		return
	}
	e.InfraVia, e.InfraAuditorVia = s.o.Infra.Via(id, s.now())
}

// ErrLocalSessionRefused is returned by IssueLocal for an account that is not live.
var ErrLocalSessionRefused = errors.New("the account cannot hold a session")

// IssueLocal starts a session for a verified local sign-in or re-authentication: the cookie is signed under the
// account's own key with its current session id, and carries when the person fully authenticated. It returns the
// role the account has. An account with no role gets no session (role none, nil error). The caller has written
// the login event.
func (s *Service) IssueLocal(w http.ResponseWriter, r *http.Request, g LocalGrant) (roles.Role, error) {
	id := &auth.Identity{ID: roles.LocalPrefix + g.Username, Name: g.Name, Method: auth.MethodLocal}
	ev := s.evaluate(id)
	role := ev.EffectiveRole()
	if role == roles.None {
		if !g.Reissue {
			s.observeRole(r, ev, audit.CauseSignIn, false)
		}
		return roles.None, nil
	}
	if s.o.Local == nil {
		return roles.None, ErrLocalSessionRefused
	}
	sid, secret, ok := s.o.Local.LiveSession(g.Username)
	clear(secret)
	if !ok || (g.Reissue && sid != g.Sid) {
		return roles.None, ErrLocalSessionRefused
	}
	now := s.now()
	authAt, issued := now, now
	if !g.AuthAt.IsZero() && g.AuthAt.Before(now) {
		authAt = g.AuthAt
	}
	if g.Reissue && !g.Issued.IsZero() && g.Issued.Before(now) {
		issued = g.Issued
	}
	sess := session{ID: id.ID, Name: g.Name, Method: auth.MethodLocal, Issued: issued.Unix(), Seen: now.Unix(), Sid: sid, AuthAt: authAt.Unix(), Factor: g.Factor}
	sent, _, _, err := s.setSession(w, sess)
	if err != nil {
		return roles.None, err
	}
	if g.Reissue {
		return role, nil // the same session, continued: not a sign-in
	}
	s.users.touch(id.ID, g.Name, auth.MethodLocal, nil, nil, now)
	s.observeRole(r, ev, audit.CauseSignIn, true)
	s.markObserved(sent)
	return role, nil
}

// LocalSession returns who the request's session is when it is a valid local one.
func (s *Service) LocalSession(r *http.Request) (LocalInfo, bool) {
	sess, err := s.readSession(r)
	if err != nil || sess.Method != auth.MethodLocal {
		return LocalInfo{}, false
	}
	name, ok := localAccountOf(sess.ID)
	if !ok {
		return LocalInfo{}, false
	}
	return LocalInfo{Username: name, Name: sess.Name, AuthAt: time.Unix(sess.AuthAt, 0), Issued: time.Unix(sess.Issued, 0), Sid: sess.Sid, Factor: sess.Factor}, true
}

// RecentAuth says the request's session fully authenticated within window (design 6, re-authentication): a local session by its
// last sign-in or re-authentication, a single sign-on session by its last sign-in at the provider. It is false for every other
// session and for a request with none.
func (s *Service) RecentAuth(r *http.Request, window time.Duration) bool {
	var at time.Time
	if info, ok := s.LocalSession(r); ok {
		at = info.AuthAt
	} else if sess, err := s.readSession(r); err == nil && sess.Method == auth.MethodOIDC && sess.OIDCAt != 0 {
		at = time.Unix(sess.OIDCAt, 0)
	}
	if at.IsZero() {
		return false
	}
	age := s.now().Sub(at)
	return age >= -time.Minute && age < window
}

// ClearSession ends the browser's session cookie.
func (s *Service) ClearSession(w http.ResponseWriter) { clearCookie(w, SessionCookie) }

// Origin is the https origin of the console.
func (s *Service) Origin() string { return s.base.String() }

// Host is the host name of --base-url: the passkey relying-party ID and what a password must not contain.
func (s *Service) Host() string { return s.base.Hostname() }

// SSOAvailable says single sign-on is configured: an OIDC provider exists in the settings. It never means the
// provider is healthy (design 2.1).
func (s *Service) SSOAvailable() bool { return s.ssoOn() }
