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

func (b *signinBackend) TrialFingerprint(oc config.OIDC, typed string) string {
	if b.login == nil {
		return oc.Fingerprint()
	}
	return b.login.TrialFingerprint(oc, typed)
}

// oidcPins reads RACKBOOK_OIDC_ISSUER and RACKBOOK_OIDC_CLIENT_ID: the deployment's own fixing of the provider (9.3). They are not
// secrets. Both or neither.
func oidcPins() (login.Pins, error) {
	p := login.Pins{Issuer: strings.TrimSpace(os.Getenv("RACKBOOK_OIDC_ISSUER")), ClientID: strings.TrimSpace(os.Getenv("RACKBOOK_OIDC_CLIENT_ID"))}
	if (p.Issuer == "") != (p.ClientID == "") {
		return p, errors.New("RACKBOOK_OIDC_ISSUER and RACKBOOK_OIDC_CLIENT_ID go together: set both, or neither")
	}
	return p, nil
}

// checkPins refuses a rackbook.yml whose issuer or client id differ from the pins of the deployment (9.3): at start, and for a
// pulled config like any config that does not load (the last good one stays).
func checkPins(p login.Pins) func(*config.Config) error {
	if !p.Set() {
		return nil
	}
	return func(cfg *config.Config) error {
		o := cfg.Auth.Login.OIDC
		if o.Issuer == p.Issuer && o.ClientID == p.ClientID {
			return nil
		}
		return fmt.Errorf("auth.oidc.issuer and auth.oidc.client_id in rackbook.yml must be the values the deployment pins (RACKBOOK_OIDC_ISSUER=%q, RACKBOOK_OIDC_CLIENT_ID=%q): they are %q and %q", p.Issuer, p.ClientID, o.Issuer, o.ClientID)
	}
}
