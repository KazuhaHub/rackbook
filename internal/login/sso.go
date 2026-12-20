package login

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/roles"
)

// Single sign-on is read from the current rackbook.yml and from the secrets on every use, not once at start
// (docs/design-local-accounts.md, 2.1, 9.3, 9.4): a change made in the console, or a pull, takes effect at once, and a
// client secret is used only for the issuer and client id it was entered for.

// SSOSecrets is where the client secret set in the console is kept (secrets.enc). Its answers are the whole of what
// the login learns of it: the secret for one (issuer, client id), and the pair it is bound to.
type SSOSecrets interface {
	OIDCClientSecret(issuer, clientID string) (string, bool)
	OIDCBinding() (issuer, clientID string, ok bool)
}

// Pins are what the deployment fixes of the single sign-on provider: the issuer and client id (RACKBOOK_OIDC_ISSUER,
// RACKBOOK_OIDC_CLIENT_ID), and, each on its own, the claim the identity is taken from (RACKBOOK_OIDC_IDENTITY_CLAIM,
// "sub" for subject identities) and the allowed tenants (RACKBOOK_OIDC_ALLOWED_TENANTS, the whole set). A pinned value
// cannot be edited in rackbook.yml or in the console.
type Pins struct {
	Issuer, ClientID string
	IdentityClaim    string
	AllowedTenants   []string
}

// Set says the deployment pins the provider.
func (p Pins) Set() bool { return p.Issuer != "" || p.ClientID != "" }

// Matches says o is what the pins fix: the issuer and client id, and the identity claim and the set of allowed tenants
// where those are pinned.
func (p Pins) Matches(o config.OIDC) bool {
	if o.Issuer != p.Issuer || o.ClientID != p.ClientID {
		return false
	}
	if p.IdentityClaim != "" && o.EffectiveIdentityClaim() != p.IdentityClaim {
		return false
	}
	return p.AllowedTenants == nil || sameTenants(p.AllowedTenants, o.AllowedTenants)
}

// sameTenants compares two tenant lists as sets, without regard to case.
func sameTenants(a, b []string) bool {
	set := func(l []string) map[string]bool {
		m := map[string]bool{}
		for _, t := range l {
			m[roles.FoldASCII(strings.TrimSpace(t))] = true
		}
		return m
	}
	x, y := set(a), set(b)
	if len(x) != len(y) {
		return false
	}
	for t := range x {
		if !y[t] {
			return false
		}
	}
	return true
}

// Why SSO is not on although auth.oidc is set.
const (
	// ProblemSecretBinding: the stored client secret belongs to another issuer or client id (9.3); it is not used.
	ProblemSecretBinding = "oidc_secret_binding"
	// ProblemPinMismatch: the issuer or client id of rackbook.yml differ from the deployment's pins.
	ProblemPinMismatch = "oidc_pin_mismatch"
	// ProblemSecretMissing: no client secret is set, in the environment or in the console.
	ProblemSecretMissing = "oidc_secret_missing"
	// ProblemInvalid: auth.oidc is set but is not a usable provider.
	ProblemInvalid = "oidc_invalid"
)

// Where the client secret in use comes from.
const (
	SourceEnv     = "env"
	SourceConsole = "console"
)

// SSOView is what single sign-on is right now. It never holds the secret.
type SSOView struct {
	OIDC config.OIDC
	// Configured: auth.oidc names a provider.
	Configured bool
	// Active: configured, valid, matching the pins, with a usable secret. It never means the provider is healthy.
	Active bool
	// Problem is why a configured provider is not Active ("" when it is).
	Problem string
	// Source is where the secret in use comes from ("" when none is).
	Source string
}

type ssoState struct {
	SSOView
	secret string
}

// providerKey names what a provider is built for: a change of any of it builds another.
func (st ssoState) providerKey() string {
	h := sha256.New()
	for _, p := range []string{st.OIDC.Issuer, st.OIDC.ClientID, strings.Join(st.OIDC.Scopes, " "), st.secret} {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// oidcSettings is auth.oidc of the current rackbook.yml.
func (s *Service) oidcSettings() config.OIDC {
	if s.o.Config != nil {
		return s.o.Config().Auth.Login.OIDC
	}
	return s.o.Login.OIDC
}

// ssoState works out what single sign-on is. It reads memory only.
func (s *Service) ssoState() ssoState {
	o := s.oidcSettings()
	st := ssoState{SSOView: SSOView{OIDC: o}}
	if o.Issuer == "" && o.ClientID == "" {
		return st
	}
	st.Configured = true
	if err := o.Check(); err != nil {
		st.Problem = ProblemInvalid
		return st
	}
	if s.o.Pins.Set() && !s.o.Pins.Matches(o) {
		st.Problem = ProblemPinMismatch
		return st
	}
	switch {
	case s.o.ClientSecret != "": // the environment wins (9.3)
		st.secret, st.Source, st.Active = s.o.ClientSecret, SourceEnv, true
	case s.o.Secrets != nil:
		if v, ok := s.o.Secrets.OIDCClientSecret(o.Issuer, o.ClientID); ok {
			st.secret, st.Source, st.Active = v, SourceConsole, true
		} else if _, _, bound := s.o.Secrets.OIDCBinding(); bound {
			st.Problem = ProblemSecretBinding
		} else {
			st.Problem = ProblemSecretMissing
		}
	default:
		// no secrets store and no environment secret: only a service built without either (the deployment refuses to start
		// without one of them) gets here, and its provider will fail at the exchange
		st.Active = true
	}
	return st
}

// ssoOn says single sign-on is configured and enabled (never "healthy", design 2.1).
func (s *Service) ssoOn() bool { return s.ssoState().Active }

// SSO says what single sign-on is now.
func (s *Service) SSO() SSOView { return s.ssoState().SSOView }

// identityClaim is the claim a session of these settings carries as its Clm: "sub" for subject identities.
func identityClaim(o config.OIDC) string { return o.SessionClaim() }

// sameSSOGeneration says the session was issued under the issuer, client id and identity claim in force now (the settings
// generation of design 6). A cookie that lacks the client id or the claim (one made before they were kept) is of an unknown
// generation and ends too: it could not be told from one of the provider before a change.
func (s *Service) sameSSOGeneration(sess session) bool {
	o := s.oidcSettings()
	return sess.Iss == o.Issuer && sess.Cli != "" && sess.Cli == o.ClientID && sess.Clm != "" && sess.Clm == identityClaim(o)
}

// PollSSO writes settings_problem once when single sign-on stops being usable for a reason of the secret or the
// pins, and again when the reason changes (design 10); it is meant to be called every few seconds. The problems are
// shown to administrators until they are resolved (SSO().Problem).
func (s *Service) PollSSO() {
	p := s.ssoState().Problem
	if p != ProblemSecretBinding && p != ProblemPinMismatch {
		p = ""
	}
	s.probMu.Lock()
	changed := s.probSeen != p
	s.probSeen = p
	s.probMu.Unlock()
	if changed && p != "" {
		s.o.Audit.Record(audit.Event{Event: "settings_problem", Code: p, Area: "sso"})
		s.log.Warn("single sign-on is off: " + problemText[p])
	}
}

var problemText = map[string]string{
	ProblemSecretBinding: "the stored client secret belongs to another issuer or client id; enter it again on the SSO tab",
	ProblemPinMismatch:   "auth.oidc.issuer or client_id in rackbook.yml differ from RACKBOOK_OIDC_ISSUER and RACKBOOK_OIDC_CLIENT_ID",
}
