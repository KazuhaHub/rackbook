package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/kazuhahub/rackbook/internal/accounts"
	"github.com/kazuhahub/rackbook/internal/api"
	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/localauth"
	"github.com/kazuhahub/rackbook/internal/login"
)

// signinBackend gives the Sign-in & security page what only this package may see: the account store, secrets.enc, the sign-in of
// local accounts and the login service (design-local-accounts.md, 9). Any of the first three may be nil, in a deployment that has
// no state key.
type signinBackend struct {
	accounts *accounts.Store
	secrets  *accounts.Secrets
	local    *localauth.Service
	login    *login.Service
	config   func() *config.Config
	// envOIDC says RACKBOOK_OIDC_CLIENT_SECRET is set. The value itself is never kept here.
	envOIDC bool
	pins    login.Pins
	// infraDir says /infra is in the data repository (--infra-dir): single sign-on settings must then satisfy the infra pin rules.
	infraDir bool
}

var _ api.SignInBackend = (*signinBackend)(nil)

func (b *signinBackend) LocalAvailable() bool { return b.accounts != nil }

func (b *signinBackend) LocalAdminExists() bool { return b.local != nil && b.local.LocalAdminExists() }

func (b *signinBackend) SecretsAvailable() bool { return b.secrets != nil }

func (b *signinBackend) CaptchaSecret() api.SecretState {
	if b.local == nil {
		return api.SecretState{}
	}
	return api.SecretState{Has: b.local.HasCaptchaSecret(), Env: b.local.CaptchaEnvSecretSet()}
}

func (b *signinBackend) CaptchaProviders() []string {
	if b.secrets == nil {
		return nil
	}
	return b.secrets.CaptchaProviders()
}

func (b *signinBackend) CaptchaSecretFor(provider string) bool {
	return b.local != nil && b.local.HasCaptchaSecretFor(provider)
}

func (b *signinBackend) OIDCSecret() api.SecretState {
	st := api.SecretState{Env: b.envOIDC, Has: b.envOIDC}
	if b.secrets != nil {
		if iss, cid, ok := b.secrets.OIDCBinding(); ok {
			cur := b.config().Auth.Login.OIDC
			st.Has = true
			st.Bound = iss == cur.Issuer && cid == cur.ClientID
		}
	}
	return st
}

func (b *signinBackend) ApplySecrets(u api.SecretUpdate, actor audit.Event) error {
	if b.secrets == nil {
		return errors.New("secrets cannot be stored without the state key")
	}
	return b.secrets.Apply(accounts.Update{Set: u.Set, Clear: u.Clear, Issuer: u.Issuer, ClientID: u.ClientID}, actor)
}

func (b *signinBackend) Pins() (string, string) { return b.pins.Issuer, b.pins.ClientID }

func (b *signinBackend) OIDCRule() func(config.OIDC) error {
	if !b.infraDir {
		return nil
	}
	return func(o config.OIDC) error {
		return requireInfraPins(b.pins, o, o.Issuer != "" || o.ClientID != "")
	}
}

func (b *signinBackend) ClaimPins() (string, []string) {
	return b.pins.IdentityClaim, b.pins.AllowedTenants
}

func (b *signinBackend) SSO() api.SSOStatus {
	if b.login == nil {
		return api.SSOStatus{}
	}
	v := b.login.SSO()
	return api.SSOStatus{Configured: v.Configured, Active: v.Active, Problem: v.Problem, Source: v.Source}
}

func (b *signinBackend) Problems() []string {
	var out []string
	if b.local != nil {
		out = append(out, b.local.Problems()...)
	}
	if b.login != nil {
		if p := b.login.SSO().Problem; p == login.ProblemSecretBinding || p == login.ProblemPinMismatch {
			out = append(out, p)
		}
	}
	return out
}

func (b *signinBackend) CaptchaOutage() bool { return b.local != nil && b.local.CaptchaOutage() }

func trialOf(t login.Trial) api.Trial {
	return api.Trial{ID: t.ID, State: t.State, Reason: t.Reason, Identity: t.Identity, Name: t.Name, Role: t.Role, Admin: t.Admin, Fingerprint: t.Fingerprint, Expires: t.Expires}
}

func (b *signinBackend) StartTrial(by *auth.Identity, oc config.OIDC, secret string) (api.Trial, error) {
	if b.login == nil {
		return api.Trial{}, errors.New("single sign-on is not available")
	}
	t, err := b.login.StartTrial(by, oc, secret)
	return trialOf(t), err
}

func (b *signinBackend) TrialResult(id string, by *auth.Identity) (api.Trial, bool) {
	if b.login == nil {
		return api.Trial{}, false
	}
	t, ok := b.login.TrialResult(id, by)
	return trialOf(t), ok
}

func (b *signinBackend) TrialPassed(oc config.OIDC, typed string, by *auth.Identity) bool {
	return b.login != nil && b.login.TrialPassed(oc, typed, by)
}

// oidcPins reads RACKBOOK_OIDC_ISSUER and RACKBOOK_OIDC_CLIENT_ID: the deployment's own fixing of the provider (9.3), and
// RACKBOOK_OIDC_IDENTITY_CLAIM (the claim the identity is taken from, "sub" for subject identities) and
// RACKBOOK_OIDC_ALLOWED_TENANTS (comma-separated, the whole set): what decides who a person is. They are not secrets. The
// issuer and the client id go together, and the other two need them.
func oidcPins() (login.Pins, error) {
	p := login.Pins{Issuer: strings.TrimSpace(os.Getenv("RACKBOOK_OIDC_ISSUER")), ClientID: strings.TrimSpace(os.Getenv("RACKBOOK_OIDC_CLIENT_ID")),
		IdentityClaim: strings.TrimSpace(os.Getenv("RACKBOOK_OIDC_IDENTITY_CLAIM"))}
	if v := strings.TrimSpace(os.Getenv("RACKBOOK_OIDC_ALLOWED_TENANTS")); v != "" {
		for _, t := range strings.Split(v, ",") {
			if t = strings.TrimSpace(t); t != "" {
				p.AllowedTenants = append(p.AllowedTenants, t)
			}
		}
		if p.AllowedTenants == nil {
			return p, errors.New("RACKBOOK_OIDC_ALLOWED_TENANTS names no tenant")
		}
	}
	if (p.Issuer == "") != (p.ClientID == "") {
		return p, errors.New("RACKBOOK_OIDC_ISSUER and RACKBOOK_OIDC_CLIENT_ID go together: set both, or neither")
	}
	if !p.Set() && (p.IdentityClaim != "" || p.AllowedTenants != nil) {
		return p, errors.New("RACKBOOK_OIDC_IDENTITY_CLAIM and RACKBOOK_OIDC_ALLOWED_TENANTS pin more of the provider that RACKBOOK_OIDC_ISSUER and RACKBOOK_OIDC_CLIENT_ID pin: set those too")
	}
	return p, nil
}

// checkPins refuses a rackbook.yml whose issuer, client id, identity claim or allowed tenants differ from the pins of the
// deployment (9.3): at start, and for a pulled config like any config that does not load (the last good one stays).
func checkPins(p login.Pins) func(*config.Config) error {
	if !p.Set() {
		return nil
	}
	return func(cfg *config.Config) error {
		o := cfg.Auth.Login.OIDC
		if p.Matches(o) {
			return nil
		}
		return fmt.Errorf("auth.oidc in rackbook.yml must be the values the deployment pins (RACKBOOK_OIDC_ISSUER=%q, RACKBOOK_OIDC_CLIENT_ID=%q, RACKBOOK_OIDC_IDENTITY_CLAIM=%q, RACKBOOK_OIDC_ALLOWED_TENANTS=%q; an empty claim or tenant pin is not set): it has issuer %q, client_id %q, identity claim %q, allowed_tenants %q",
			p.Issuer, p.ClientID, p.IdentityClaim, strings.Join(p.AllowedTenants, ","), o.Issuer, o.ClientID, o.EffectiveIdentityClaim(), strings.Join(o.AllowedTenants, ","))
	}
}
