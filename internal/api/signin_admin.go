package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/clientip"
	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/edit"
	"github.com/kazuhahub/rackbook/internal/gitstore"
	"github.com/kazuhahub/rackbook/internal/roles"
	"github.com/kazuhahub/rackbook/internal/signinedit"
)

// The Sign-in & security page (docs/design-local-accounts.md, 9): the auth.* settings of rackbook.yml, saved as one commit
// through the normal write path (direct push or pull request) with yamledit like the role editor, and the two secrets, which
// are write-only and live in secrets.enc, never in Git. Who may reach it: an administrator signed in on the console. An API token
// never may, and neither may an OAuth or MCPHub access token. An auditor without the admin role is refused like any other
// non-admin.

// SecretState says whether a secret is in use, and whose it is.
type SecretState struct {
	// Has says a secret is in use.
	Has bool
	// Env says it is the deployment's (RACKBOOK_CAPTCHA_SECRET, RACKBOOK_OIDC_CLIENT_SECRET): the console does not change it.
	Env bool
	// Bound (the client secret only) says the stored secret belongs to the issuer and client id in force.
	Bound bool
}

// SecretUpdate is one save of the secret fields: Set holds the new values, Clear the names removed.
type SecretUpdate struct {
	Set              map[string]string
	Clear            []string
	Issuer, ClientID string
}

// SSOStatus is what single sign-on is now.
type SSOStatus struct {
	Configured bool
	Active     bool
	// Problem is why a configured provider is not active: oidc_secret_binding, oidc_pin_mismatch, oidc_secret_missing,
	// oidc_invalid.
	Problem string
	// Source is where the client secret in use comes from: env or console ("" when none).
	Source string
}

// Trial is the state of a test sign-in.
type Trial struct {
	ID          string    `json:"id"`
	State       string    `json:"state"`
	Reason      string    `json:"reason,omitempty"`
	Identity    string    `json:"identity,omitempty"`
	Name        string    `json:"name,omitempty"`
	Role        string    `json:"role,omitempty"`
	Admin       bool      `json:"admin"`
	Fingerprint string    `json:"fingerprint"`
	Expires     time.Time `json:"expires"`
}

// SignInBackend is what the page needs of the parts of the server this package does not see (the account store, the
// secrets, the login service); cmd/rackbook adapts them. A nil backend is a deployment with none of them: no local accounts, no
// stored secrets, no test sign-in.
type SignInBackend interface {
	LocalAvailable() bool
	// LocalAdminExists says an active local account holds the admin role and has a password and a second factor.
	LocalAdminExists() bool
	// SecretsAvailable says secrets.enc can be written (the state key is loaded).
	SecretsAvailable() bool
	CaptchaSecret() SecretState
	// CaptchaSecretFor says a CAPTCHA secret would be in use if provider were the live provider (the environment's, or the one stored for it).
	CaptchaSecretFor(provider string) bool
	// CaptchaProviders lists the providers that have a stored CAPTCHA secret.
	CaptchaProviders() []string
	OIDCSecret() SecretState
	// ApplySecrets stores and clears secrets, one audited change each. A value never appears in an event or an error.
	ApplySecrets(u SecretUpdate, actor audit.Event) error
	// Pins are RACKBOOK_OIDC_ISSUER and RACKBOOK_OIDC_CLIENT_ID ("" when not set).
	Pins() (issuer, clientID string)
	// ClaimPins are RACKBOOK_OIDC_IDENTITY_CLAIM ("" when not set) and RACKBOOK_OIDC_ALLOWED_TENANTS (nil when not set).
	ClaimPins() (identityClaim string, tenants []string)
	// OIDCRule is the deployment's rule for single sign-on settings (nil: none), as with --infra-dir.
	OIDCRule() func(config.OIDC) error
	SSO() SSOStatus
	// Problems are the settings_problem codes that hold now.
	Problems() []string
	CaptchaOutage() bool
	StartTrial(by *auth.Identity, oc config.OIDC, secret string) (Trial, error)
	TrialResult(id string, by *auth.Identity) (Trial, bool)
	// TrialPassed says by signed in successfully, as an administrator, in a test of these settings made with the client secret typed (or, when
	// none is, the one in use for that issuer and client id). Whether the secret is the same is kept on the server and never leaves it.
	TrialPassed(oc config.OIDC, typed string, by *auth.Identity) bool
}

func (s *server) signinRoutes(mux *routeMux) {
	mux.HandleFunc("GET /api/admin/signin", s.signinGet)
	mux.HandleFunc("GET /api/admin/signin/banners", s.signinBanners)
	mux.HandleFunc("POST /api/admin/signin/preview", s.signinPreview)
	mux.HandleFunc("POST /api/admin/signin", s.signinSave)
	mux.HandleFunc("POST /api/admin/signin/sso/test", s.signinTrialStart)
	mux.HandleFunc("GET /api/admin/signin/sso/test/{id}", s.signinTrialGet)
}

// signinAdmin answers 403 unless the caller is an administrator on a person's session.
func (s *server) signinAdmin(w http.ResponseWriter, r *http.Request) bool {
	id := s.who(r)
	if id == nil || !auth.Can(r.Context(), roles.Manage) || humanOnly(id) != nil {
		writeError(w, http.StatusForbidden, "forbidden", "only administrators signed in on the console may change the sign-in settings")
		return false
	}
	return true
}

// signinDegraded answers 409 config_degraded when the latest rackbook.yml does not load.
func (s *server) signinDegraded(w http.ResponseWriter) bool {
	_ = s.o.Store.Config()
	if p := s.o.Store.ConfigProblem(); p != "" {
		writeError(w, http.StatusConflict, "config_degraded",
			"rackbook.yml does not load, so the sign-in settings cannot be edited: fix the file first ("+p+")", "problem", p)
		return true
	}
	return false
}

// signinAuditUp answers 503 audit_unavailable while the audit log is in its failed state: a change of the settings is audited,
// and fails closed (design 10). A deployment with no audit log has nothing to fail.
func (s *server) signinAuditUp(w http.ResponseWriter) bool {
	if s.o.Audit != nil && !s.o.Audit.Writable() {
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "The sign-in settings cannot be changed: the server cannot write its audit log. An administrator must check the server")
		return false
	}
	return true
}

// signinBody is the request of a preview and of a save. Keys of settings that are left out keep their value.
type signinBody struct {
	Version  string          `json:"version"`
	Settings json.RawMessage `json:"settings"`
	Secrets  *struct {
		Set   map[string]string `json:"set"`
		Clear []string          `json:"clear"`
	} `json:"secrets"`
	Message string `json:"message"`
}

type signinRequest struct {
	req signinedit.Request
	set map[string]string // the new secret values; never logged, never put in an event or an answer
}

const maxSecretValue = 4096

func (s *server) signinRequest(w http.ResponseWriter, r *http.Request, cfg *config.Config) (signinRequest, bool) {
	var b signinBody
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body: "+err.Error())
		return signinRequest{}, false
	}
	cur := signinedit.FromConfig(cfg)
	if len(b.Settings) > 0 && !bytes.Equal(bytes.TrimSpace(b.Settings), []byte("null")) {
		sd := json.NewDecoder(bytes.NewReader(b.Settings))
		sd.DisallowUnknownFields()
		if err := sd.Decode(&cur); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid settings: "+err.Error())
			return signinRequest{}, false
		}
	}
	out := signinRequest{set: map[string]string{}}
	out.req = signinedit.Request{Version: b.Version, Settings: cur, Message: b.Message}
	if b.Secrets != nil {
		for name, v := range b.Secrets.Set {
			v = strings.TrimSpace(v)
			if len(v) > maxSecretValue || strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
				writeError(w, http.StatusBadRequest, "bad_request", "the secret is too long or has control characters", "field", name)
				return signinRequest{}, false
			}
			if v == "" {
				continue // empty means keep (design 9.3)
			}
			out.set[name] = v
			out.req.Secrets.Set = append(out.req.Secrets.Set, name)
		}
		slices.Sort(out.req.Secrets.Set)
		out.req.Secrets.Clear = slices.Clone(b.Secrets.Clear)
	}
	out.req.Facts = s.signinFacts(r, cfg, out.set[signinedit.SecretOIDCClient])
	return out, true
}

// signinFacts is what the plan needs to know of the deployment.
func (s *server) signinFacts(r *http.Request, cfg *config.Config, typedOIDC string) signinedit.Facts {
	f := signinedit.Facts{PR: cfg.Write.Mode == "pr"}
	b := s.o.SignIn
	if b == nil {
		return f
	}
	f.LocalAvailable, f.LocalAdminExists, f.SecretsAvailable = b.LocalAvailable(), b.LocalAdminExists(), b.SecretsAvailable()
	cs, os := b.CaptchaSecret(), b.OIDCSecret()
	f.CaptchaSecretSet, f.CaptchaSecretEnv = cs.Has, cs.Env
	f.OIDCSecretEnv, f.OIDCSecretBound = os.Env, os.Bound
	f.PinIssuer, f.PinClientID = b.Pins()
	f.PinIdentityClaim, f.PinTenants = b.ClaimPins()
	f.OIDCRule = b.OIDCRule()
	who := s.who(r)
	f.CaptchaSecretFor = b.CaptchaSecretFor
	f.TrialPassed = func(oc config.OIDC) bool { return b.TrialPassed(oc, typedOIDC, who) }
	return f
}

func secretView(st SecretState, available bool, providers ...string) map[string]any {
	source := "none"
	switch {
	case st.Env:
		source = "env"
	case st.Has:
		source = "console"
	}
	out := map[string]any{"source": source, "editable": available && !st.Env, "bound": st.Bound}
	if providers != nil {
		out["providers"] = providers // the providers that have a stored secret (names only): one is used only while its provider is live
	}
	return out
}

// signinView is the page: the settings in force, what is set (never the values), what the deployment fixes, and the banners.
func (s *server) signinView(r *http.Request) map[string]any {
	cfg := s.o.Store.Config()
	problem := s.o.Store.ConfigProblem()
	cur := signinedit.FromConfig(cfg)
	b := s.o.SignIn
	out := map[string]any{
		"version":  signinedit.Version(cur),
		"loads":    problem == "",
		"file":     "rackbook.yml",
		"settings": cur,
		"defaults": signinedit.Defaults(),
		"bounds":   signinedit.Bounds,
		// writeMode is how a save reaches the repository: push (a commit) or pr (a pull request)
		"writeMode": cfg.Write.Mode,
		"readOnly":  s.o.ReadOnly,
		"authMode":  s.o.Auth.Mode(),
		// the page changes how people sign in; with auth none nobody does
		"auditAvailable": s.o.Audit == nil || s.o.Audit.Writable(),
		"trustedIssuers": trustedIssuers(cfg),
		"oidcWarning":    oidcWarning(cfg),
	}
	if problem != "" {
		out["problem"] = problem
	}
	local := map[string]any{"available": false, "adminExists": false}
	secrets := map[string]any{"available": false}
	sso := map[string]any{"configured": cur.OIDC.Issuer != "" || cur.OIDC.ClientID != "", "active": false}
	pins := map[string]any{"pinned": false}
	out["has_captcha_secret"], out["has_oidc_client_secret"] = false, false
	if b != nil {
		local["available"], local["adminExists"] = b.LocalAvailable(), b.LocalAdminExists()
		cs, os := b.CaptchaSecret(), b.OIDCSecret()
		av := b.SecretsAvailable()
		secrets = map[string]any{"available": av, "captcha": secretView(cs, av, nonNilStrings(b.CaptchaProviders())...), "oidc": secretView(os, av)}
		out["has_captcha_secret"], out["has_oidc_client_secret"] = cs.Has, os.Has
		st := b.SSO()
		sso = map[string]any{"configured": st.Configured, "active": st.Active, "problem": st.Problem, "source": st.Source}
		pi, pc := b.Pins()
		pclaim, ptenants := b.ClaimPins()
		pins = map[string]any{"pinned": pi != "" || pc != "", "issuer": pi != "", "clientId": pc != "", "identityClaim": pclaim != "", "allowedTenants": ptenants != nil}
		if pclaim != "" {
			pins["identityClaimValue"] = pclaim
		}
		if ptenants != nil {
			pins["allowedTenantsValue"] = ptenants
		}
		if pi != "" {
			pins["issuerValue"] = pi
		}
		if pc != "" {
			pins["clientIdValue"] = pc
		}
	}
	out["local"], out["secrets"], out["sso"], out["pins"] = local, secrets, sso, pins
	// the MCP switch (settings.mcp.admins_direct): whether MCP is on, and the direct_push entries written by hand
	out["mcp"] = map[string]any{"enabled": cfg.Auth.MCP.Enabled(), "otherDirectPush": signinedit.OtherDirectPush(cfg)}
	out["banners"] = s.signinBannerList()
	return out
}

// signinBannerList is what administrators are told until it is resolved: the settings_problem codes, the outage of the CAPTCHA
// provider, and an audit log that cannot be written.
func (s *server) signinBannerList() []map[string]string {
	out := []map[string]string{}
	if b := s.o.SignIn; b != nil {
		for _, c := range b.Problems() {
			out = append(out, map[string]string{"code": c, "kind": "settings_problem"})
		}
		if b.CaptchaOutage() {
			out = append(out, map[string]string{"code": "captcha_outage", "kind": "outage"})
		}
	}
	if s.o.Audit != nil && !s.o.Audit.Writable() {
		out = append(out, map[string]string{"code": "audit_unavailable", "kind": "audit"})
	}
	return out
}

// oidcWarning is the warning about the identity claim as a code and its parameters, which the console words in the person's language
// (null when there is none); the English text goes along for other clients and is not what the console shows.
func oidcWarning(cfg *config.Config) any {
	o := cfg.Auth.Login.OIDC
	if o.Issuer == "" && o.ClientID == "" {
		return nil
	}
	claim, risky := o.IdentityClaimRisk()
	if !risky {
		return nil
	}
	return map[string]any{"code": "identity_claim", "params": map[string]any{"claim": claim}, "message": o.IdentityClaimWarning()}
}

func trustedIssuers(cfg *config.Config) []map[string]any {
	out := []map[string]any{}
	for _, t := range cfg.Auth.MCP.TrustedIssuers {
		kind := t.Kind
		if kind == "" {
			kind = config.KindOAuth
		}
		out = append(out, map[string]any{"issuer": t.Issuer, "alias": t.Name(), "kind": kind, "audience": cfg.Auth.MCP.Audience(t), "introspection": t.Introspection != nil})
	}
	return out
}

func (s *server) signinGet(w http.ResponseWriter, r *http.Request) {
	if !s.signinAdmin(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, s.signinView(r))
}

// signinBanners is the short form of the page for the console's banner: only what an administrator must know now.
func (s *server) signinBanners(w http.ResponseWriter, r *http.Request) {
	if !s.signinAdmin(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"banners": s.signinBannerList()})
}

func refusalJSON(rf *signinedit.Refusal) map[string]any {
	m := map[string]any{"code": rf.Code, "message": rf.Message}
	if rf.Field != "" {
		m["field"] = rf.Field
	}
	if len(rf.Fields) > 0 {
		m["fields"] = rf.Fields
	}
	return m
}

func secretActions(in signinedit.SecretIntent) []map[string]string {
	out := []map[string]string{}
	for _, n := range in.Set {
		out = append(out, map[string]string{"name": n, "action": "set"})
	}
	for _, n := range in.Clear {
		out = append(out, map[string]string{"name": n, "action": "clear"})
	}
	return out
}

// signinPreview says what a save would do and writes nothing: the diff of rackbook.yml, the keys that change, the warnings and,
// when a save would be refused, the refusal.
func (s *server) signinPreview(w http.ResponseWriter, r *http.Request) {
	if !s.signinAdmin(w, r) || s.signinDegraded(w) {
		return
	}
	sr, ok := s.signinRequest(w, r, s.o.Store.Config())
	if !ok {
		return
	}
	var plan *signinedit.Plan
	_, pr, err := s.o.Store.DryRunFunc(r.Context(), func(cfg *config.Config) (*edit.Result, error) {
		// the facts and the settings were read from the config before the lock; the version check decides whether they still hold
		p, err := signinedit.Build(cfg, sr.req)
		plan = p
		return &edit.Result{}, err
	}, gitstore.WriteOptions{})
	if err != nil {
		s.signinFailure(w, err)
		return
	}
	out := map[string]any{
		"version": plan.Version, "changed": plan.Changed, "file": plan.File, "diff": plan.Diff, "subject": plan.Subject,
		"changes": nonNilChanges(plan.Changes), "areas": nonNilStrings(plan.Areas), "notes": nonNilNotes(plan.Notes),
		"secrets": secretActions(sr.req.Secrets), "repoints": plan.Repoints,
		"fingerprint": plan.After.OIDCConfig().Fingerprint(), "tested": s.trialTested(r, plan.After.OIDCConfig(), sr.set[signinedit.SecretOIDCClient]),
		"pullRequest": pr, "readOnly": s.o.ReadOnly,
	}
	if plan.Refusal != nil {
		out["refusal"] = refusalJSON(plan.Refusal)
	}
	writeJSON(w, http.StatusOK, out)
}

// trialTested says the caller has passed a test sign-in, as an administrator, with these settings and the client secret the save would leave in force.
func (s *server) trialTested(r *http.Request, oc config.OIDC, typed string) bool {
	b := s.o.SignIn
	return b != nil && oc.Issuer != "" && b.TrialPassed(oc, typed, s.who(r))
}

func nonNilActions(a []map[string]string) []map[string]string {
	if a == nil {
		return []map[string]string{}
	}
	return a
}

func nonNilChanges(c []signinedit.Change) []signinedit.Change {
	if c == nil {
		return []signinedit.Change{}
	}
	return c
}

func nonNilNotes(n []signinedit.Note) []signinedit.Note {
	if n == nil {
		return []signinedit.Note{}
	}
	return n
}

// signinSave commits the change and applies the secrets. The order is the one that cannot leave sign-in worse off if a step fails:
// the CAPTCHA secret first (harmless alone), then rackbook.yml, then the client secret (bound to the issuer and client id the
// file now holds).
func (s *server) signinSave(w http.ResponseWriter, r *http.Request) {
	if !s.signinAdmin(w, r) || !s.writable(w, r, roles.Manage) || s.signinDegraded(w) || s.needFresh(w, r) || !s.signinAuditUp(w) {
		return
	}
	sr, ok := s.signinRequest(w, r, s.o.Store.Config())
	if !ok {
		return
	}
	who := s.who(r)
	actor := audit.Event{}
	actor.By(who)
	actor.Addr = clientip.Addr(r, s.o.TrustedProxies)
	// refuse before anything is written: the plan against the tip, as the write will see it
	var plan *signinedit.Plan
	if _, _, err := s.o.Store.DryRunFunc(r.Context(), func(cfg *config.Config) (*edit.Result, error) {
		p, err := signinedit.Build(cfg, sr.req)
		plan = p
		if err == nil && p.Refusal != nil {
			return nil, p.Refusal
		}
		return &edit.Result{}, err
	}, gitstore.WriteOptions{}); err != nil {
		s.signinFailure(w, err)
		return
	}
	b := s.o.SignIn
	provider := plan.After.Captcha.Provider
	var res *gitstore.WriteResult
	var werr, serr error        // serr: a secret that could not be stored after the file was committed
	var stored []string         // the secrets whose change was made: names only
	var did []map[string]string // what was really done: {name, action}
	var saved *signinedit.Plan
	s.o.SignInWatch.Do(func() []signinedit.Change {
		// The CAPTCHA secret, before the file that may enable the provider. It is stored for the provider the save leaves live, and the
		// server uses it only while that provider is the live one: while a pull request waits, or if the push below fails, the provider in
		// force keeps the secret it has.
		capClear := slices.ContainsFunc(sr.req.Secrets.Clear, func(n string) bool { return strings.HasPrefix(n, signinedit.SecretCaptcha) })
		if v, set := sr.set[signinedit.SecretCaptcha]; set || capClear {
			u := SecretUpdate{Set: map[string]string{}}
			if set {
				u.Set[signinedit.SecretCaptchaFor(provider)] = v
			}
			for _, n := range sr.req.Secrets.Clear { // the bare name removes every stored CAPTCHA secret, a named one that provider's
				if strings.HasPrefix(n, signinedit.SecretCaptcha) {
					u.Clear = append(u.Clear, n)
				}
			}
			if b == nil {
				werr = errors.New("no secret store")
				return nil
			}
			if werr = b.ApplySecrets(u, actor); werr != nil {
				return nil
			}
			stored = append(stored, signinedit.SecretCaptcha)
			if set {
				did = append(did, map[string]string{"name": signinedit.SecretCaptcha, "action": "set"})
			}
			for _, n := range u.Clear {
				did = append(did, map[string]string{"name": n, "action": "clear"})
			}
		}
		res, werr = s.o.Store.WriteFunc(r.Context(), func(cfg *config.Config) (*edit.Result, error) {
			p, rs, err := signinedit.ApplyPlan(cfg, sr.req)
			saved = p
			return rs, err
		}, who, gitstore.WriteOptions{})
		if werr != nil {
			return nil
		}
		var own []signinedit.Change
		if !res.PullRequest && res.Changed() {
			own = saved.Changes
			// the event of a commit that landed is written whatever happens next
			if s.o.Audit != nil {
				for _, e := range signinedit.Events(saved.Changes, actor) {
					e.Hash = res.Commit
					if _, err := s.o.Audit.RecordSync(e); err != nil {
						s.log.Error("sign-in settings were saved but the audit event could not be written", "err", err)
						werr = errAuditAfterWrite
						break
					}
				}
			}
		}
		next := plan.After
		// the client secret, bound to the issuer and client id now in force; removing single sign-on takes the secret with it
		if b != nil {
			var u SecretUpdate
			if !res.PullRequest {
				u.Issuer, u.ClientID = next.OIDC.Issuer, next.OIDC.ClientID
			} else { // a pull request leaves the provider in force as it is, so the secret (bound to it) may still be set
				cur := signinedit.FromConfig(s.o.Store.Config())
				u.Issuer, u.ClientID = cur.OIDC.Issuer, cur.OIDC.ClientID
			}
			if v, set := sr.set[signinedit.SecretOIDCClient]; set {
				u.Set = map[string]string{signinedit.SecretOIDCClient: v}
			}
			if !res.PullRequest && (slices.Contains(sr.req.Secrets.Clear, signinedit.SecretOIDCClient) || (next.OIDC.Issuer == "" && b.OIDCSecret().Has && !b.OIDCSecret().Env)) {
				u.Clear = []string{signinedit.SecretOIDCClient}
			}
			if len(u.Set)+len(u.Clear) > 0 {
				if serr = b.ApplySecrets(u, actor); serr == nil {
					stored = append(stored, signinedit.SecretOIDCClient)
					if len(u.Set) > 0 {
						did = append(did, map[string]string{"name": signinedit.SecretOIDCClient, "action": "set"})
					}
					if len(u.Clear) > 0 {
						did = append(did, map[string]string{"name": signinedit.SecretOIDCClient, "action": "clear"})
					}
				}
			}
		}
		return own
	})
	if errors.Is(werr, errAuditAfterWrite) {
		// the client secret is stored whatever the event did (it is made after it): the answer says which secrets were
		writeError(w, http.StatusServiceUnavailable, "audit_unavailable", "The settings were saved, but the audit event could not be written: an administrator must check the server", "committed", true, "secrets_stored", nonNilStrings(stored))
		return
	}
	if werr != nil {
		s.signinFailure(w, werr)
		return
	}
	if serr != nil {
		// the file landed (its event is written) and the client secret did not: say both, so that it is entered again
		s.log.Error("sign-in settings were saved but the client secret could not be stored", "err", serr)
		writeError(w, http.StatusInternalServerError, "secret_failed", "The settings were saved, but the client secret could not be stored: enter it again", "committed", res.Changed(), "commit", res.Commit, "secrets_stored", nonNilStrings(stored))
		return
	}
	s.log.Info("sign-in settings changed", "by", who.ID, "commit", res.Commit, "pullRequest", res.PullRequest, "changed", res.Changed(), "secrets", len(sr.set)+len(sr.req.Secrets.Clear))
	out := map[string]any{"changed": res.Changed(), "pullRequest": res.PullRequest, "subject": res.Subject(), "file": "rackbook.yml", "secrets": nonNilActions(did)}
	if res.PullRequest {
		out["pullRequestUrl"] = res.Commit // in pr mode nothing changes until the pull request is merged
	} else {
		out["commit"] = res.Commit
	}
	view := s.signinView(r)
	out["version"], out["settings"] = view["version"], view["settings"]
	out["has_captcha_secret"], out["has_oidc_client_secret"] = view["has_captcha_secret"], view["has_oidc_client_secret"]
	writeJSON(w, http.StatusOK, out)
}

var errAuditAfterWrite = errors.New("audit event not written")

func (s *server) signinFailure(w http.ResponseWriter, err error) {
	var ve *signinedit.VersionError
	var rf *signinedit.Refusal
	switch {
	case errors.As(err, &ve):
		writeError(w, http.StatusConflict, "conflict", ve.Error(), "current", map[string]any{"version": ve.Version, "settings": ve.Current})
	case errors.As(err, &rf):
		extra := []any{}
		if rf.Field != "" {
			extra = append(extra, "field", rf.Field)
		}
		if len(rf.Fields) > 0 {
			extra = append(extra, "fields", rf.Fields)
		}
		status := http.StatusUnprocessableEntity
		writeError(w, status, rf.Code, rf.Message, extra...)
	case errors.Is(err, signinedit.ErrNoVersion):
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
	default:
		s.writeFailure(w, err)
	}
}

// the test sign-in --------------------------------------------------------------------------------------------------------

type trialBody struct {
	Settings json.RawMessage `json:"settings"`
	Secret   string          `json:"secret"`
}

// signinTrialStart prepares a test sign-in of the SSO settings as the page has them, saved or not. The browser then goes to the
// URL in the answer; the page reads the result with GET /api/admin/signin/sso/test/{id}.
func (s *server) signinTrialStart(w http.ResponseWriter, r *http.Request) {
	if !s.signinAdmin(w, r) || s.o.Auth.RequireRecentAuth(w, r) {
		return
	}
	b := s.o.SignIn
	if b == nil {
		writeError(w, http.StatusUnprocessableEntity, "sso_unavailable", "single sign-on is not available in this deployment")
		return
	}
	var body trialBody
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON body: "+err.Error())
		return
	}
	cur := signinedit.FromConfig(s.o.Store.Config())
	if len(body.Settings) > 0 {
		sd := json.NewDecoder(bytes.NewReader(body.Settings))
		sd.DisallowUnknownFields()
		if err := sd.Decode(&cur); err != nil {
			writeError(w, http.StatusBadRequest, "bad_request", "invalid settings: "+err.Error())
			return
		}
	}
	cur = cur.Normalized()
	pclaim, ptenants := b.ClaimPins()
	if pi, pc := b.Pins(); (pi != "" && cur.OIDC.Issuer != pi) || (pc != "" && cur.OIDC.ClientID != pc) ||
		(pclaim != "" && cur.OIDCConfig().EffectiveIdentityClaim() != pclaim) || (ptenants != nil && !signinedit.SameTenants(cur.OIDC.AllowedTenants, ptenants)) {
		writeError(w, http.StatusUnprocessableEntity, signinedit.CodePinned, "the issuer, the client id, the identity claim and the allowed tenants are pinned by the deployment where it sets them")
		return
	}
	for _, fe := range cur.Validate() {
		if strings.HasPrefix(fe.Field, "oidc.") {
			writeError(w, http.StatusUnprocessableEntity, signinedit.CodeInvalid, fe.Error(), "field", fe.Field)
			return
		}
	}
	if cur.OIDC.Issuer == "" {
		writeError(w, http.StatusUnprocessableEntity, signinedit.CodeInvalid, "oidc.issuer: is required to test a sign-in", "field", "oidc.issuer")
		return
	}
	t, err := b.StartTrial(s.who(r), cur.OIDCConfig(), strings.TrimSpace(body.Secret))
	if err != nil {
		code := "sso_test_failed"
		status := http.StatusUnprocessableEntity
		if strings.Contains(err.Error(), "no client secret") {
			code = "oidc_secret_required"
		} else if strings.Contains(err.Error(), "too many") {
			status = http.StatusTooManyRequests
		}
		// the error is about the provider (discovery) or the settings; it never holds the secret
		writeError(w, status, code, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": t.ID, "url": "/auth/oidc/test/start?id=" + t.ID, "fingerprint": t.Fingerprint, "expires": t.Expires})
}

func (s *server) signinTrialGet(w http.ResponseWriter, r *http.Request) {
	if !s.signinAdmin(w, r) {
		return
	}
	if b := s.o.SignIn; b != nil {
		if t, ok := b.TrialResult(r.PathValue("id"), s.who(r)); ok {
			writeJSON(w, http.StatusOK, t)
			return
		}
	}
	writeError(w, http.StatusNotFound, "not_found", "no such test sign-in: it may have expired")
}
