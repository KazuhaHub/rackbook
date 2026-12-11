package login

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"sync"
	"time"

	authoidc "github.com/KazuhaHub/authcore/oidc"

	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/clientip"
	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/roles"
)

// The test sign-in of the Sign-in & security page (docs/design-local-accounts.md, 9.4): an administrator signs in
// at the provider with settings that are not saved yet, so that a broken provider, client or claim is caught before it
// can lock anyone out. It runs the same authorization-code flow through the same redirect URI, but with a provider built
// from the unsaved settings, and it ends in a result, never in a session: nothing about the live settings, the sessions or
// the cookies of the person changes, and the secret of the test lives in memory until the test ends or expires.

const (
	trialTTL = 10 * time.Minute
	maxTrial = 8
)

// Trial states.
const (
	TrialPending = "pending"
	TrialOK      = "ok"
	TrialFailed  = "failed"
)

// Errors of StartTrial.
var (
	// ErrTrialNoSecret: no client secret is known for the settings under test: type one, or keep the issuer and client id
	// the stored or environment secret is for.
	ErrTrialNoSecret = errors.New("no client secret is available for these settings")
	// ErrTrialBusy: too many tests at once.
	ErrTrialBusy = errors.New("too many test sign-ins at once")
)

// Trial is the outcome of a test sign-in.
type Trial struct {
	ID    string `json:"id"`
	State string `json:"state"`
	// Reason says why it failed: session, idp_unavailable, idp_error, claims, tenant.
	Reason string `json:"reason,omitempty"`
	// Identity, Name and Role are who signed in and the role the current roles give them; Admin says it is admin.
	Identity string `json:"identity,omitempty"`
	Name     string `json:"name,omitempty"`
	Role     string `json:"role,omitempty"`
	Admin    bool   `json:"admin"`
	// Fingerprint names the settings the test was for (Fingerprint); Expires is when the test is forgotten.
	Fingerprint string    `json:"fingerprint"`
	Expires     time.Time `json:"expires"`
}

type trial struct {
	Trial
	// bind is a keyed hash of the client secret the test was made with, and typed says it was typed for the test (not the one in use): a
	// test vouches for the settings with that secret only. Neither is ever sent to a client.
	bind  string
	typed bool
	by    string // the identity that started it
	oidc  config.OIDC
	prov  *authoidc.Provider
}

type ssoTrials struct {
	mu sync.Mutex
	m  map[string]*trial
}

func (ts *ssoTrials) sweep(now time.Time) {
	for id, t := range ts.m {
		if !now.Before(t.Expires) {
			delete(ts.m, id)
		}
	}
}

// StartTrial prepares a test sign-in of oc for the administrator by. secret is the client secret typed for the test;
// when it is empty the secret in use is taken, but only when oc has the issuer and client id it is for (the environment
// secret's pins, or the stored secret's binding), so that a secret is never sent to a provider it was not entered for.
// The returned id goes to the browser with StartPath.
func (s *Service) StartTrial(by *auth.Identity, oc config.OIDC, secret string) (Trial, error) {
	if by == nil {
		return Trial{}, errors.New("no administrator")
	}
	if err := oc.Check(); err != nil {
		return Trial{}, err
	}
	typed := secret != ""
	if !typed {
		var ok bool
		if secret, ok = s.secretFor(oc); !ok {
			return Trial{}, ErrTrialNoSecret
		}
	}
	var rb [18]byte
	if _, err := rand.Read(rb[:]); err != nil {
		return Trial{}, err
	}
	id := base64.RawURLEncoding.EncodeToString(rb[:])
	// the slot is taken under the lock, before the provider is built (that talks to the network), so that the limit holds
	s.tests.mu.Lock()
	now := s.now()
	s.tests.sweep(now)
	if len(s.tests.m) >= maxTrial {
		s.tests.mu.Unlock()
		return Trial{}, ErrTrialBusy
	}
	t := &trial{by: by.ID, oidc: oc, bind: s.secretBind(secret), typed: typed}
	t.ID, t.State, t.Fingerprint, t.Expires = id, TrialPending, oc.Fingerprint(), now.Add(trialTTL)
	s.tests.m[id] = t
	s.tests.mu.Unlock()
	prov, err := authoidc.New(s.o.Context, authoidc.Config{
		IssuerURL: oc.Issuer, ClientID: oc.ClientID, ClientSecret: secret,
		RedirectURL: s.redirect, Scopes: oc.Scopes, HTTPClient: s.client,
	})
	s.tests.mu.Lock()
	defer s.tests.mu.Unlock()
	if err != nil {
		delete(s.tests.m, id)
		return Trial{}, err
	}
	t.prov = prov
	return t.Trial, nil
}

// secretBind is a keyed hash of a client secret, kept on the server to tell whether a save is made with the secret a test was made with. It
// is never sent to a client.
func (s *Service) secretBind(secret string) string {
	m := hmac.New(sha256.New, s.o.Key)
	m.Write([]byte("rackbook.sso.trial.secret\x00" + secret))
	return hex.EncodeToString(m.Sum(nil)[:8])
}

// secretFor is the client secret of the settings in use when oc names the same issuer and client id.
func (s *Service) secretFor(oc config.OIDC) (string, bool) {
	if s.o.ClientSecret != "" {
		if s.o.Pins.Set() && oc.Issuer == s.o.Pins.Issuer && oc.ClientID == s.o.Pins.ClientID {
			return s.o.ClientSecret, true
		}
		// (the environment secret always comes with its pins; this never reads rackbook.yml, which the save that asks holds locked)
		return "", false
	}
	if s.o.Secrets != nil {
		return s.o.Secrets.OIDCClientSecret(oc.Issuer, oc.ClientID)
	}
	return "", false
}

// TrialStartPath is where the browser goes to begin the test of id.
func TrialStartPath(id string) string { return "/auth/oidc/test/start?id=" + url.QueryEscape(id) }

// TrialResult is the state of test id, for the administrator who started it only.
func (s *Service) TrialResult(id string, by *auth.Identity) (Trial, bool) {
	s.tests.mu.Lock()
	defer s.tests.mu.Unlock()
	s.tests.sweep(s.now())
	t := s.tests.m[id]
	if t == nil || by == nil || t.by != by.ID {
		return Trial{}, false
	}
	return t.Trial, true
}

// TrialPassed says the administrator by has signed in successfully under settings with this fingerprint, and that the
// identity they signed in as is an administrator under the roles in force: the proof that they will still be one after the
// settings are saved.
func (s *Service) TrialPassed(oc config.OIDC, typed string, by *auth.Identity) bool {
	if by == nil {
		return false
	}
	secret := typed
	if secret == "" {
		var ok bool
		if secret, ok = s.secretFor(oc); !ok {
			return false
		}
	}
	fingerprint, bind := oc.Fingerprint(), s.secretBind(secret)
	s.tests.mu.Lock()
	defer s.tests.mu.Unlock()
	s.tests.sweep(s.now())
	for _, t := range s.tests.m {
		if t.by == by.ID && t.State == TrialOK && t.Admin && t.Fingerprint == fingerprint && t.bind == bind && t.typed == (typed != "") {
			return true
		}
	}
	return false
}

func (s *Service) trialPage(id, extra string) string {
	v := url.Values{"sso_test": {id}}
	if extra != "" {
		v.Set("error", extra)
	}
	return "/admin/signin/sso?" + v.Encode()
}

// finish records the result of a trial and forgets what only the flow needed.
func (ts *ssoTrials) finish(id string, f func(*trial)) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if t := ts.m[id]; t != nil {
		f(t)
		t.prov = nil // the provider holds the secret
	}
}

func (ts *ssoTrials) fail(id, reason string) {
	ts.finish(id, func(t *trial) { t.State, t.Reason = TrialFailed, reason })
}

// trialStart sends the browser of the administrator who made the test to the provider.
func (s *Service) trialStart(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id := r.URL.Query().Get("id")
	s.tests.mu.Lock()
	t := s.tests.m[id]
	var prov *authoidc.Provider
	var by string
	if t != nil && t.prov != nil && t.State == TrialPending && s.now().Before(t.Expires) {
		prov, by = t.prov, t.by
	}
	s.tests.mu.Unlock()
	if prov == nil {
		http.Redirect(w, r, s.trialPage(id, "expired"), http.StatusSeeOther)
		return
	}
	if !s.limit.allow(clientip.Of(r, s.trusted)) {
		http.Error(w, "too many login attempts, wait a minute", http.StatusTooManyRequests)
		return
	}
	if sess, err := s.readSession(r); err != nil || sess.ID != by || s.evaluate(identityOf(sess)).EffectiveRole() != roles.Admin {
		s.tests.fail(id, "session")
		http.Redirect(w, r, s.trialPage(id, ""), http.StatusSeeOther)
		return
	}
	az, err := prov.Begin()
	if err != nil {
		s.log.Warn("test sign-in: begin failed", "err", err)
		s.tests.fail(id, "idp_unavailable")
		http.Redirect(w, r, s.trialPage(id, ""), http.StatusSeeOther)
		return
	}
	pid, err := s.pending.put(az.State, s.trialPage(id, ""), false, time.Time{})
	if err != nil {
		s.tests.fail(id, "idp_unavailable")
		http.Redirect(w, r, s.trialPage(id, ""), http.StatusSeeOther)
		return
	}
	s.pending.tag(pid, id)
	setCookie(w, LoginCookie, pid, int(pendingTTL.Seconds()))
	http.Redirect(w, r, az.URL, http.StatusFound)
}

// trialCallback completes a test sign-in: the same checks as a sign-in, under the settings of the test, ending in a result.
// No session is issued, no cookie but the pending login's is touched, and nothing of the live settings changes.
func (s *Service) trialCallback(w http.ResponseWriter, r *http.Request, entry *pendingEntry, state, code string) {
	id := entry.test
	to := s.trialPage(id, "")
	s.tests.mu.Lock()
	t := s.tests.m[id]
	var prov *authoidc.Provider
	var oc config.OIDC
	var by string
	if t != nil && s.now().Before(t.Expires) {
		prov, oc, by = t.prov, t.oidc, t.by
	}
	s.tests.mu.Unlock()
	if prov == nil {
		http.Redirect(w, r, s.trialPage(id, "expired"), http.StatusSeeOther)
		return
	}
	if sess, err := s.readSession(r); err != nil || sess.ID != by {
		s.tests.fail(id, "session")
		http.Redirect(w, r, to, http.StatusSeeOther)
		return
	}
	assertion, err := prov.Complete(r.Context(), state, code, entry.state)
	if err != nil {
		s.log.Warn("test sign-in: ID token or code exchange rejected", "reason", completeReason(err))
		s.tests.fail(id, "idp_error")
		http.Redirect(w, r, to, http.StatusSeeOther)
		return
	}
	ident, tid, _, err := s.identityFromClaimsWith(assertion, oc)
	if err != nil {
		s.log.Warn("test sign-in: claims", "reason", err.Error())
		s.tests.fail(id, "claims")
		http.Redirect(w, r, to, http.StatusSeeOther)
		return
	}
	if len(oc.AllowedTenants) > 0 && !tenantAllowed(oc.AllowedTenants, tid) {
		s.tests.fail(id, "tenant")
		http.Redirect(w, r, to, http.StatusSeeOther)
		return
	}
	role := s.evaluate(ident).EffectiveRole()
	s.tests.finish(id, func(t *trial) {
		t.State, t.Identity, t.Name, t.Role, t.Admin = TrialOK, ident.ID, ident.Name, role.String(), role == roles.Admin
	})
	http.Redirect(w, r, to, http.StatusSeeOther)
}
