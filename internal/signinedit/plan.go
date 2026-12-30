package signinedit

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/edit"
	"github.com/kazuhahub/rackbook/internal/secretscan"
	"github.com/kazuhahub/rackbook/internal/types"
	"github.com/kazuhahub/rackbook/internal/yamledit"
)

// KindSignIn is the edit.Result kind of a change of the sign-in settings.
const KindSignIn edit.Kind = "signin"

// SecretCaptchaFor is the name of the CAPTCHA secret of one provider ("captcha_secret:turnstile"): each token provider has its own,
// used only while it is the live provider. The page's "captcha_secret" means the secret of the provider the save leaves live.
func SecretCaptchaFor(provider string) string { return SecretCaptcha + ":" + provider }

// Names of the two secrets the page can set or clear (docs/design-local-accounts.md, 9.3).
const (
	SecretCaptcha    = "captcha_secret"
	SecretOIDCClient = "oidc_client_secret"
)

// Refusal codes. The console words each one in the three languages; Message is the English text.
const (
	CodeInvalid          = "invalid_settings"
	CodeSSOOnlyNoAdmin   = "sso_only_no_local_admin"
	CodeNoLocalAdmin     = "no_local_admin"
	CodeLocalUnavailable = "local_unavailable"
	CodeCaptchaSecret    = "captcha_secret_required"
	CodeOIDCSecret       = "oidc_secret_required"
	CodePinned           = "pinned_by_deployment"
	CodeSecretEnv        = "secret_from_environment"
	CodeSecretsOff       = "secrets_unavailable"
	CodeSSOTest          = "sso_test_required"
	CodePRRepoint        = "pr_mode_repoint"
	CodeSecret           = "secret_detected"
	CodeUnknownSecret    = "unknown_secret"
	CodeMCPDisabled      = "mcp_disabled"
)

// Refusal is a change that is not allowed, with the code the API answers by.
type Refusal struct {
	Code    string
	Message string
	// Field is the key the refusal is about, as the page names it ("" when it is about the save as a whole).
	Field string
	// Fields lists every invalid key of an invalid_settings refusal.
	Fields []FieldError
}

func (r *Refusal) Error() string { return r.Message }

// Errors of Plan and Apply other than a Refusal.
var (
	// ErrNoVersion: the request did not say which version it started from.
	ErrNoVersion = errors.New("version is required: send the version you read (GET /api/admin/signin)")
)

// VersionError means the settings changed since the version the page read.
type VersionError struct {
	Current  Settings
	Version  string
	Provider config.OIDC
}

func (e *VersionError) Error() string {
	return "the sign-in settings changed since you opened them; reload and make your change again"
}

// SecretIntent says what the save does with the two secrets: Set names the secrets that get a new value (the value
// itself is not given here), Clear the ones that are removed.
type SecretIntent struct {
	Set   []string
	Clear []string
}

func (i SecretIntent) sets(name string) bool   { return slices.Contains(i.Set, name) }
func (i SecretIntent) clears(name string) bool { return slices.Contains(i.Clear, name) }

// clearsCaptchaFor says the save removes the CAPTCHA secret of provider: all of them (the bare name) or that one.
func (i SecretIntent) clearsCaptchaFor(provider string) bool {
	return i.clears(SecretCaptcha) || i.clears(SecretCaptchaFor(provider))
}

// isProviderSecret says name is "captcha_secret:<provider>" of a token provider.
func isProviderSecret(name string) bool {
	p, ok := strings.CutPrefix(name, SecretCaptcha+":")
	return ok && config.TokenProvider(p)
}

// Facts are what the plan needs to know of the deployment, which this package cannot see for itself.
type Facts struct {
	// LocalAvailable: the state key is loaded and the account store is open.
	LocalAvailable bool
	// LocalAdminExists: an active local account holds the admin role and has a password and a second factor.
	LocalAdminExists bool
	// SecretsAvailable: secrets.enc can be written (the state key is loaded). Without it a secret can only come from the
	// environment.
	SecretsAvailable bool
	// CaptchaSecretSet says a CAPTCHA secret is in use (stored or from the environment); CaptchaSecretEnv says it is the
	// environment's, which the console cannot change. CaptchaSecretFor says one would be in use if the given provider were the live
	// one: a stored secret belongs to the provider it was entered for.
	CaptchaSecretSet, CaptchaSecretEnv bool
	CaptchaSecretFor                   func(provider string) bool
	// OIDCSecretEnv says the client secret is the environment's. OIDCSecretBound says a client secret is stored and is
	// bound to the issuer and client id now in force.
	OIDCSecretEnv, OIDCSecretBound bool
	// Pins are RACKBOOK_OIDC_ISSUER and RACKBOOK_OIDC_CLIENT_ID ("" when not pinned).
	PinIssuer, PinClientID string
	// PinIdentityClaim is RACKBOOK_OIDC_IDENTITY_CLAIM ("sub" for subject identities; "" when not pinned) and PinTenants is
	// RACKBOOK_OIDC_ALLOWED_TENANTS (nil when not pinned).
	PinIdentityClaim string
	PinTenants       []string
	// OIDCRule is a rule the deployment puts on the single sign-on settings that will be in force (nil: none). With --infra-dir
	// it is the start check: a provider may be configured only with the pins and a safe identity claim.
	OIDCRule func(config.OIDC) error
	// PR says a save becomes a pull request (write.mode pr or a deployment that forces it).
	PR bool
	// TrialPassed says the person saving has signed in successfully, as an administrator, under these SSO settings and with the
	// client secret that will be in force after the save.
	TrialPassed func(oc config.OIDC) bool
}

// Request is a change: the complete new settings, built from the version that was read.
type Request struct {
	Version  string
	Settings Settings
	Secrets  SecretIntent
	// Message replaces the default commit subject when it is not empty.
	Message string
	Facts   Facts
}

// Note is something to know about the change that is not a refusal.
type Note struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Note codes.
const (
	NoteSessionsEnd   = "sso_sessions_end"
	NoteSSOUntested   = "sso_untested"
	NoteIdentityClaim = "identity_claim"
	// NoteCaptchaEnvSecret: the provider changes while RACKBOOK_CAPTCHA_SECRET is set, which serves whichever provider is live.
	NoteCaptchaEnvSecret = "captcha_env_secret"
)

// Plan is what a change would do.
type Plan struct {
	Version string
	Before  Settings
	After   Settings
	Changes []Change
	Areas   []string
	Changed bool
	File    string // config-relative path of rackbook.yml
	Out     []byte // the new text of the file (nil when nothing changes in it)
	Diff    string
	Subject string
	Notes   []Note
	// SecretsChange says the save sets or clears a secret.
	SecretsChange bool
	// Repoints says the identity provider, the client or the identity claim change: every SSO session ends.
	Repoints bool
	// Refusal is set when a save would be refused; the plan still holds what could be worked out, so a preview can show it.
	Refusal *Refusal
	// Source is the file text the plan was made from.
	Source []byte
}

func relConfig(cfg *config.Config) string {
	rel, err := filepath.Rel(cfg.Dir, cfg.Path)
	if err != nil {
		return filepath.Base(cfg.Path)
	}
	return filepath.ToSlash(rel)
}

// Build plans req against cfg without writing anything. The error is a *VersionError, ErrNoVersion, or what yamledit
// says when the layout of the file cannot be edited (yamledit.ErrUnsupported); a change that is not allowed is a Plan with
// Refusal set.
func Build(cfg *config.Config, req Request) (*Plan, error) {
	if req.Version == "" {
		return nil, ErrNoVersion
	}
	cur := FromConfig(cfg)
	if ver := Version(cur); req.Version != ver {
		return nil, &VersionError{Current: cur, Version: ver, Provider: cfg.Auth.Login.OIDC}
	}
	next := req.Settings.Normalized()
	// whether a save is a pull request is decided here, against the config of the tip the plan is made for (the write path plans
	// again under its lock), not by what the caller saw earlier
	req.Facts.PR = cfg.Write.Mode == "pr"
	p := &Plan{Version: req.Version, Before: cur, After: next, File: relConfig(cfg)}
	p.Changes = Diff(cur, next)
	p.Areas = Areas(p.Changes)
	p.Changed = len(p.Changes) > 0
	p.SecretsChange = len(req.Secrets.Set)+len(req.Secrets.Clear) > 0
	p.Repoints = Has(p.Changes, "oidc.issuer", "oidc.client_id", "oidc.identity_claim", "oidc.identity")
	refuse := func(r *Refusal) *Plan {
		if p.Refusal == nil {
			p.Refusal = r
		}
		return p
	}
	if errs := next.Validate(); len(errs) > 0 {
		sort := errs[0]
		return refuse(&Refusal{Code: CodeInvalid, Message: sort.Error(), Field: sort.Field, Fields: errs}), nil
	}
	if r := checkRules(cfg, cur, next, req, p); r != nil {
		p.Refusal = r
	}
	p.Notes = notes(cur, next, req, p)
	// without MCP there may be no auth.mcp to edit: the refusal is the whole answer
	if !p.Changed || (p.Refusal != nil && p.Refusal.Code == CodeMCPDisabled) {
		return p, nil
	}
	// the new text of the file
	src, err := os.ReadFile(cfg.Path)
	if err != nil {
		return nil, err
	}
	p.Source = src
	out, err := edited(src, p.Changes)
	if err != nil {
		return nil, fmt.Errorf("%w: the console cannot edit rackbook.yml in this form (%v); change it by hand", yamledit.ErrUnsupported, err)
	}
	// the result must load and say what was asked, whatever the file looked like
	chk, err := config.Parse(out, cfg.Path)
	if err != nil {
		msg := err.Error()
		field := ""
		if rest, ok := strings.CutPrefix(msg, "auth."); ok {
			field, _, _ = strings.Cut(rest, " ")
		}
		return refuse(&Refusal{Code: CodeInvalid, Message: msg, Field: field, Fields: []FieldError{{Field: field, Message: msg, Code: FieldLoader, Params: map[string]any{"detail": msg}}}}), nil
	}
	if got := FromConfig(chk); len(Diff(got, next)) > 0 {
		return nil, fmt.Errorf("%w: the edit would not give the settings you asked for; change them in rackbook.yml by hand", yamledit.ErrUnsupported)
	}
	p.Out = out
	p.Diff = types.UnifiedDiff(p.File, string(src), string(out))
	p.Subject = subject(p.Changes, req.Message)
	if p.Refusal == nil {
		sc := cfg.SecretScanner()
		if bad, _ := secretscan.Split(secretscan.Introduced(sc.ScanYAML(p.File, src), sc.ScanYAML(p.File, out))); len(bad) > 0 {
			p.Refusal = &Refusal{Code: CodeSecret, Message: (&secretscan.Error{Findings: bad}).Error()}
		}
	}
	return p, nil
}

// edited writes the changes into src: the scalars first (which may add the blocks the lists then go into), then the lists,
// then the entry of the MCP switch.
func edited(src []byte, changes []Change) ([]byte, error) {
	var scalars []yamledit.PathChange
	var lists []Change
	var direct *bool
	for _, c := range changes {
		if c.Path == pathAdminsDirect { // not a key of the file: an entry of auth.mcp.direct_push
			on, _ := c.value.(bool)
			direct = &on
			continue
		}
		if l, ok := c.value.([]string); ok {
			_ = l
			lists = append(lists, c)
			continue
		}
		scalars = append(scalars, yamledit.PathChange{Path: "auth." + c.Path, Value: c.value})
	}
	out := src
	var err error
	if len(scalars) > 0 {
		if out, err = yamledit.SetPaths(out, scalars); err != nil {
			return nil, err
		}
	}
	for _, c := range lists {
		if out, err = yamledit.SetStringList(out, "auth."+c.Path, c.value.([]string)); err != nil {
			return nil, err
		}
	}
	if direct != nil {
		if out, err = setAdminsDirect(out, *direct); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// checkRules applies the refusals of the design in the order of their severity. It returns the first that holds.
func checkRules(cfg *config.Config, cur, next Settings, req Request, p *Plan) *Refusal {
	f := req.Facts
	sec := req.Secrets
	// secrets: only the two the design names, and only where they can be changed
	for _, n := range append(slices.Clone(sec.Set), sec.Clear...) {
		if n != SecretCaptcha && n != SecretOIDCClient && !isProviderSecret(n) {
			return &Refusal{Code: CodeUnknownSecret, Message: fmt.Sprintf("unknown secret %q", n), Field: n}
		}
	}
	for _, n := range sec.Set {
		if isProviderSecret(n) {
			return &Refusal{Code: CodeInvalid, Message: "set the CAPTCHA secret as captcha_secret: it is stored for the provider this save leaves live (a named secret can only be cleared)", Field: n}
		}
		if sec.clears(n) {
			return &Refusal{Code: CodeInvalid, Message: "a secret cannot be set and cleared in the same save", Field: n}
		}
	}
	if p.SecretsChange && !f.SecretsAvailable {
		return &Refusal{Code: CodeSecretsOff, Message: "secrets cannot be stored without the state key (RACKBOOK_STATE_KEY or --state-key-file) and --state-dir: set them in the deployment's environment", Field: firstSecret(sec)}
	}
	capClears := slices.ContainsFunc(sec.Clear, func(n string) bool { return n == SecretCaptcha || isProviderSecret(n) })
	if (sec.sets(SecretCaptcha) || capClears) && f.CaptchaSecretEnv {
		return &Refusal{Code: CodeSecretEnv, Message: "the CAPTCHA secret is set by the deployment (RACKBOOK_CAPTCHA_SECRET) and cannot be changed here", Field: SecretCaptcha}
	}
	if (sec.sets(SecretOIDCClient) || sec.clears(SecretOIDCClient)) && f.OIDCSecretEnv {
		return &Refusal{Code: CodeSecretEnv, Message: "the SSO client secret is set by the deployment (RACKBOOK_OIDC_CLIENT_SECRET) and cannot be changed here", Field: SecretOIDCClient}
	}
	// the pins: the deployment fixes the issuer and the client id
	if f.PinIssuer != "" && next.OIDC.Issuer != cur.OIDC.Issuer {
		return &Refusal{Code: CodePinned, Message: "the issuer is pinned by the deployment (RACKBOOK_OIDC_ISSUER) and cannot be changed here", Field: "oidc.issuer"}
	}
	if f.PinClientID != "" && next.OIDC.ClientID != cur.OIDC.ClientID {
		return &Refusal{Code: CodePinned, Message: "the client id is pinned by the deployment (RACKBOOK_OIDC_CLIENT_ID) and cannot be changed here", Field: "oidc.client_id"}
	}
	if f.PinIdentityClaim != "" && next.OIDCConfig().EffectiveIdentityClaim() != cur.OIDCConfig().EffectiveIdentityClaim() {
		return &Refusal{Code: CodePinned, Message: "the identity claim is pinned by the deployment (RACKBOOK_OIDC_IDENTITY_CLAIM) and cannot be changed here", Field: "oidc.identity_claim"}
	}
	if f.PinTenants != nil && !sameSet(next.OIDC.AllowedTenants, cur.OIDC.AllowedTenants) {
		return &Refusal{Code: CodePinned, Message: "the allowed tenants are pinned by the deployment (RACKBOOK_OIDC_ALLOWED_TENANTS) and cannot be changed here", Field: "oidc.allowed_tenants"}
	}
	if f.OIDCRule != nil && (next.OIDC.Issuer != "" || next.OIDC.ClientID != "") {
		if err := f.OIDCRule(next.OIDCConfig()); err != nil {
			return &Refusal{Code: CodePinned, Message: err.Error(), Field: "oidc.issuer"}
		}
	}
	// the MCP switch needs MCP
	if Has(p.Changes, pathAdminsDirect) && !cfg.Auth.MCP.Enabled() {
		return &Refusal{Code: CodeMCPDisabled, Message: "no OAuth issuer is configured for MCP (auth.mcp.builtin_issuer or auth.mcp.trusted_issuers), so the direct-commit switch cannot be changed", Field: pathAdminsDirect}
	}
	// SSO fields other than the provider need a provider
	if next.OIDC.Issuer == "" && next.OIDC.ClientID == "" && Has(p.Changes, "oidc.scopes", "oidc.identity_claim", "oidc.identity", "oidc.name_claim", "oidc.label", "oidc.allowed_tenants") {
		return &Refusal{Code: CodeInvalid, Message: "set the issuer and the client id first: the other SSO fields belong to a provider", Field: "oidc.issuer"}
	}
	// a CAPTCHA secret belongs to a token provider
	if sec.sets(SecretCaptcha) && !config.TokenProvider(next.Captcha.Provider) {
		return &Refusal{Code: CodeInvalid, Message: "a CAPTCHA secret belongs to a token provider (Turnstile, reCAPTCHA or hCaptcha): choose one in the same save", Field: SecretCaptcha}
	}
	// the CAPTCHA secret: a token provider cannot be enabled without one
	if next.Captcha.Enabled && config.TokenProvider(next.Captcha.Provider) {
		have := f.CaptchaSecretSet
		if f.CaptchaSecretFor != nil {
			have = f.CaptchaSecretFor(next.Captcha.Provider)
		}
		if sec.clearsCaptchaFor(next.Captcha.Provider) {
			have = false
		}
		if sec.sets(SecretCaptcha) {
			have = true
		}
		if !have {
			return &Refusal{Code: CodeCaptchaSecret, Message: "a " + next.Captcha.Provider + " CAPTCHA cannot be enabled without its secret: enter the secret in the same save", Field: SecretCaptcha}
		}
	}
	// the SSO client secret is bound to its issuer and client id: changing either needs a new one in the same save
	oidcNow := cur.OIDC.Issuer != "" && cur.OIDC.ClientID != ""
	oidcNext := next.OIDC.Issuer != "" && next.OIDC.ClientID != ""
	pairChanged := Has(p.Changes, "oidc.issuer", "oidc.client_id")
	switch {
	case oidcNext && pairChanged && !f.OIDCSecretEnv && !sec.sets(SecretOIDCClient):
		return &Refusal{Code: CodeOIDCSecret, Message: "the issuer or the client id changed: the stored client secret belongs to the old ones, so enter the client secret again in the same save", Field: SecretOIDCClient}
	case oidcNext && !pairChanged && !f.OIDCSecretEnv && !f.OIDCSecretBound && !sec.sets(SecretOIDCClient) && hasOIDCChange(p.Changes):
		return &Refusal{Code: CodeOIDCSecret, Message: "single sign-on needs its client secret: enter it in this save", Field: SecretOIDCClient}
	case oidcNext && sec.clears(SecretOIDCClient) && !sec.sets(SecretOIDCClient):
		return &Refusal{Code: CodeOIDCSecret, Message: "the client secret cannot be cleared while single sign-on is on: to remove single sign-on, clear the issuer and the client id (the secret goes with them)", Field: SecretOIDCClient}
	case !oidcNext && sec.sets(SecretOIDCClient):
		return &Refusal{Code: CodeInvalid, Message: "a client secret belongs to an issuer and a client id: set them first", Field: SecretOIDCClient}
	}
	// a pull request is not in effect until it is merged, and the secret is bound to the provider now in force, so a
	// change of provider cannot be made as one (the secret would be bound to settings that are not live)
	if f.PR && pairChanged && (oidcNow || oidcNext) {
		return &Refusal{Code: CodePRRepoint, Message: "the identity provider cannot be changed through a pull request: the client secret is bound to the provider in force, and the pull request is not in force until it is merged. Change auth.oidc in rackbook.yml by hand, then enter the secret again here", Field: "oidc.issuer"}
	}
	// lockout: sso_only needs a local administrator (2.1)
	if next.Login.SSOOnly && !cur.Login.SSOOnly && !f.LocalAdminExists {
		return &Refusal{Code: CodeSSOOnlyNoAdmin, Message: "sso_only cannot be turned on without a local administrator: an active local account with the admin role, a password and a second factor. Without one nobody could sign in when the identity provider breaks", Field: "login.sso_only"}
	}
	// lockout: with the local form as the only page, or with single sign-on removed, local administrators are the way in
	if next.Login.Mode == config.LoginLocalOnly && cur.Login.Mode != config.LoginLocalOnly && !f.LocalAdminExists {
		return &Refusal{Code: CodeNoLocalAdmin, Message: "local_only shows only the password form, and there is no local administrator to sign in with: administrators who sign in through single sign-on would be locked out", Field: "login.mode"}
	}
	if oidcNow && !oidcNext && cfg.Auth.Mode == config.AuthModeOIDC {
		return &Refusal{Code: CodeInvalid, Message: "single sign-on cannot be removed while auth.mode is oidc in rackbook.yml: the file's loader would refuse it. Change auth.mode by hand first", Field: "oidc.issuer"}
	}
	if oidcNow && !oidcNext && !f.LocalAdminExists {
		return &Refusal{Code: CodeNoLocalAdmin, Message: "single sign-on cannot be removed while there is no local administrator: nobody could sign in", Field: "oidc.issuer"}
	}
	// lockout: a change of who may sign in through single sign-on needs a local way back, or a test that passed
	// (a new client secret counts as a change: the settings are vouched for with the secret they are tried with)
	if oidcNow && oidcNext && (cur.OIDCConfig().Fingerprint() != next.OIDCConfig().Fingerprint() || sec.sets(SecretOIDCClient)) && !f.LocalAdminExists {
		if f.TrialPassed == nil || !f.TrialPassed(next.OIDCConfig()) {
			return &Refusal{Code: CodeSSOTest, Message: "there is no local administrator to come back with, so these single sign-on settings must be tested first: use Test sign-in with the settings as they are now, and sign in as an administrator", Field: "oidc.issuer"}
		}
	}
	return nil
}

func hasOIDCChange(ch []Change) bool {
	for _, c := range ch {
		if strings.HasPrefix(c.Path, "oidc.") {
			return true
		}
	}
	return false
}

func firstSecret(i SecretIntent) string {
	if len(i.Set) > 0 {
		return i.Set[0]
	}
	if len(i.Clear) > 0 {
		return i.Clear[0]
	}
	return ""
}

// notes are the warnings of a change that is allowed.
func notes(cur, next Settings, req Request, p *Plan) []Note {
	var out []Note
	if req.Facts.CaptchaSecretEnv && cur.Captcha.Provider != next.Captcha.Provider && config.TokenProvider(next.Captcha.Provider) {
		out = append(out, Note{Code: NoteCaptchaEnvSecret, Message: "RACKBOOK_CAPTCHA_SECRET is set for the server and is used for whichever provider is live: it will be sent to " + next.Captcha.Provider + ". Make sure it is that provider's secret"})
	}
	if p.Repoints && cur.OIDC.Issuer != "" {
		out = append(out, Note{Code: NoteSessionsEnd, Message: "everyone signed in through SSO will be signed out; roles matched by SSO entries will follow the new provider"})
		if !req.Facts.LocalAdminExists && (req.Facts.TrialPassed == nil || !req.Facts.TrialPassed(next.OIDCConfig())) {
			out = append(out, Note{Code: NoteSSOUntested, Message: "these settings have not been tested: use Test sign-in first"})
		} else if req.Facts.LocalAdminExists && (req.Facts.TrialPassed == nil || !req.Facts.TrialPassed(next.OIDCConfig())) {
			out = append(out, Note{Code: NoteSSOUntested, Message: "these settings have not been tested: use Test sign-in first (a local administrator remains the way back)"})
		}
	}
	if next.OIDC.Issuer != "" {
		if w := next.OIDCConfig().IdentityClaimWarning(); w != "" && Has(p.Changes, "oidc.identity_claim", "oidc.identity", "oidc.allowed_tenants", "oidc.issuer") {
			out = append(out, Note{Code: NoteIdentityClaim, Message: w})
		}
	}
	return out
}

// subject is the commit subject: the page's own message, or a short summary of the keys.
func subject(changes []Change, message string) string {
	if m := oneLine(message, 200); m != "" {
		return m
	}
	parts := make([]string, len(changes))
	for i, c := range changes {
		parts[i] = c.Path + "=" + c.To
	}
	return oneLine("sign-in settings: "+strings.Join(parts, ", "), 120)
}

// oneLine puts s on one line, without control characters, at most max runes.
func oneLine(s string, max int) string {
	s = strings.Join(strings.FieldsFunc(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, s), func(r rune) bool { return r == ' ' }), " ")
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max]) + "…"
	}
	return s
}

// Apply plans the change against cfg and, when it is allowed and changes something, writes rackbook.yml. The result names
// the file so the caller commits it. A change that is not allowed is the plan's *Refusal.
func Apply(cfg *config.Config, req Request) (*edit.Result, error) {
	_, res, err := ApplyPlan(cfg, req)
	return res, err
}

// ApplyPlan is Apply that also returns the plan it made.
func ApplyPlan(cfg *config.Config, req Request) (*Plan, *edit.Result, error) {
	p, err := Build(cfg, req)
	if err != nil {
		return nil, nil, err
	}
	if p.Refusal != nil {
		return p, nil, p.Refusal
	}
	res := &edit.Result{Kind: KindSignIn, Collection: "auth", ID: "signin"}
	if !p.Changed {
		return p, res, nil
	}
	sc := cfg.SecretScanner()
	if bad, _ := secretscan.Split(secretscan.Introduced(sc.ScanYAML(p.File, p.Source), sc.ScanYAML(p.File, p.Out))); len(bad) > 0 {
		return p, nil, &secretscan.Error{Findings: bad}
	}
	if err := edit.WriteFile(cfg.Path, p.Out); err != nil {
		return p, nil, err
	}
	res.Files = []string{p.File}
	res.SubjectText = p.Subject
	return p, res, nil
}

// sameSet says two lists hold the same values, without regard to order, repeats and the case of ASCII letters.
func SameTenants(a, b []string) bool { return sameSet(a, b) }

func sameSet(a, b []string) bool {
	set := func(l []string) map[string]bool {
		m := map[string]bool{}
		for _, v := range l {
			m[strings.ToLower(strings.TrimSpace(v))] = true
		}
		return m
	}
	x, y := set(a), set(b)
	if len(x) != len(y) {
		return false
	}
	for v := range x {
		if !y[v] {
			return false
		}
	}
	return true
}
