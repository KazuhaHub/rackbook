package signinedit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/testutil"
	"github.com/kazuhahub/rackbook/internal/yamledit"
)

// load makes a config whose auth block is block, in a copy of the test ledger.
func load(t *testing.T, block string) *config.Config {
	t.Helper()
	dir := testutil.CopyExample(t)
	p := filepath.Join(dir, "rackbook.yml")
	b, _ := os.ReadFile(p)
	if err := os.WriteFile(p, append(b, block...), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

const baseBlock = `
auth:
  mode: oidc
  oidc:
    issuer: https://login.example.com/
    client_id: client-1       # the app
    scopes: [openid, profile]
  roles:
    admin: [boss@example.com]
  throttle: {max: 10, window: 15m}
  captcha:
    enabled: false
    provider: image
    site_key: ""
`

// facts: a deployment with local accounts, a local administrator and a stored client secret.
func facts() Facts {
	return Facts{LocalAvailable: true, LocalAdminExists: true, SecretsAvailable: true, OIDCSecretBound: true}
}

func req(cfg *config.Config, mod func(*Settings), f Facts) Request {
	s := FromConfig(cfg)
	mod(&s)
	return Request{Version: Version(FromConfig(cfg)), Settings: s, Facts: f}
}

func TestBuildWritesTheKeysAndKeepsTheFile(t *testing.T) {
	cfg := load(t, baseBlock)
	p, err := Build(cfg, req(cfg, func(s *Settings) {
		s.Login.Mode = "sso_first"
		s.Throttle.Max = 5
		s.Captcha.Threshold = 7
		s.Lock.Enabled = true
		s.Local.InviteTTL = "48h"
	}, facts()))
	if err != nil || p.Refusal != nil {
		t.Fatalf("%v %+v", err, p.Refusal)
	}
	out := string(p.Out)
	for _, w := range []string{"throttle: {max: 5, window: 15m}", "    threshold: 7\n", "  login:\n    mode: sso_first\n", "  lock:\n    enabled: true\n", "  local:\n    invite_ttl: 48h\n", "client_id: client-1       # the app"} {
		if !strings.Contains(out, w) {
			t.Fatalf("missing %q in\n%s", w, out)
		}
	}
	if !strings.Contains(p.Diff, "-  throttle: {max: 10, window: 15m}") || !strings.Contains(p.Diff, "+  throttle: {max: 5, window: 15m}") {
		t.Fatalf("diff:\n%s", p.Diff)
	}
	if !p.Changed || len(p.Changes) != 5 || strings.Join(p.Areas, ",") != "security,captcha,lockout" {
		t.Fatalf("%+v %v", p.Changes, p.Areas)
	}
	// what is written loads and says the same
	chk, err := config.Parse(p.Out, cfg.Path)
	if err != nil || len(Diff(FromConfig(chk), p.After)) != 0 {
		t.Fatalf("%v", err)
	}
}

func TestBuildIsANoopWhenNothingChanges(t *testing.T) {
	cfg := load(t, baseBlock)
	p, err := Build(cfg, req(cfg, func(*Settings) {}, facts()))
	if err != nil || p.Changed || p.Out != nil || p.Refusal != nil {
		t.Fatalf("%v %+v", err, p)
	}
}

func TestVersionConflict(t *testing.T) {
	cfg := load(t, baseBlock)
	r := req(cfg, func(s *Settings) { s.Login.Mode = "dual" }, facts())
	r.Version = "stale"
	_, err := Build(cfg, r)
	var ve *VersionError
	if !errors.As(err, &ve) || ve.Version == "stale" {
		t.Fatalf("%v", err)
	}
	r.Version = ""
	if _, err := Build(cfg, r); !errors.Is(err, ErrNoVersion) {
		t.Fatalf("%v", err)
	}
}

func refusal(t *testing.T, cfg *config.Config, mod func(*Settings), f Facts, sec SecretIntent) *Refusal {
	t.Helper()
	r := req(cfg, mod, f)
	r.Secrets = sec
	p, err := Build(cfg, r)
	if err != nil {
		t.Fatal(err)
	}
	return p.Refusal
}

func TestRefusals(t *testing.T) {
	cfg := load(t, baseBlock)
	noAdmin := facts()
	noAdmin.LocalAdminExists = false
	for name, c := range map[string]struct {
		mod  func(*Settings)
		f    Facts
		sec  SecretIntent
		want string
	}{
		"sso_only without a local admin":   {func(s *Settings) { s.Login.SSOOnly = true }, noAdmin, SecretIntent{}, CodeSSOOnlyNoAdmin},
		"local_only without a local admin": {func(s *Settings) { s.Login.Mode = "local_only" }, noAdmin, SecretIntent{}, CodeNoLocalAdmin},
		"a token provider without a secret": {func(s *Settings) {
			s.Captcha.Enabled, s.Captcha.Provider, s.Captcha.SiteKey = true, "turnstile", "site-key"
		}, facts(), SecretIntent{}, CodeCaptchaSecret},
		"clearing the captcha secret in use": {func(s *Settings) {
			s.Captcha.Enabled, s.Captcha.Provider, s.Captcha.SiteKey = true, "turnstile", "site-key"
		}, Facts{LocalAvailable: true, LocalAdminExists: true, SecretsAvailable: true, CaptchaSecretSet: true, OIDCSecretBound: true}, SecretIntent{Clear: []string{SecretCaptcha}}, CodeCaptchaSecret},
		"the issuer changes without a new secret":           {func(s *Settings) { s.OIDC.Issuer = "https://other.example.com/" }, facts(), SecretIntent{}, CodeOIDCSecret},
		"the client id changes without a new secret":        {func(s *Settings) { s.OIDC.ClientID = "client-2" }, facts(), SecretIntent{}, CodeOIDCSecret},
		"clearing the SSO secret while SSO is on":           {func(*Settings) {}, facts(), SecretIntent{Clear: []string{SecretOIDCClient}}, CodeOIDCSecret},
		"a pinned issuer":                                   {func(s *Settings) { s.OIDC.Issuer = "https://other.example.com/" }, Facts{LocalAdminExists: true, SecretsAvailable: true, PinIssuer: "https://login.example.com/", PinClientID: "client-1", OIDCSecretEnv: true}, SecretIntent{}, CodePinned},
		"a provider the deployment's rule refuses":          {func(s *Settings) { s.OIDC.IdentityClaim = "upn" }, Facts{LocalAdminExists: true, SecretsAvailable: true, OIDCSecretEnv: true, OIDCRule: func(config.OIDC) error { return errors.New("not pinned") }}, SecretIntent{}, CodePinned},
		"a pinned client id":                                {func(s *Settings) { s.OIDC.ClientID = "x" }, Facts{LocalAdminExists: true, PinIssuer: "https://login.example.com/", PinClientID: "client-1", OIDCSecretEnv: true}, SecretIntent{}, CodePinned},
		"an environment secret":                             {func(*Settings) {}, Facts{LocalAdminExists: true, SecretsAvailable: true, CaptchaSecretEnv: true, CaptchaSecretSet: true}, SecretIntent{Set: []string{SecretCaptcha}}, CodeSecretEnv},
		"an environment SSO secret":                         {func(*Settings) {}, Facts{LocalAdminExists: true, SecretsAvailable: true, OIDCSecretEnv: true}, SecretIntent{Set: []string{SecretOIDCClient}}, CodeSecretEnv},
		"no state key":                                      {func(*Settings) {}, Facts{LocalAdminExists: true, OIDCSecretBound: true}, SecretIntent{Set: []string{SecretCaptcha}}, CodeSecretsOff},
		"an untested provider change without a local admin": {func(s *Settings) { s.OIDC.IdentityClaim = "email" }, noAdmin, SecretIntent{}, CodeSSOTest},
		"a bad bound":                                       {func(s *Settings) { s.Throttle.Max = 5000 }, facts(), SecretIntent{}, CodeInvalid},
		"a bad duration":                                    {func(s *Settings) { s.Local.ResetTTL = "soon" }, facts(), SecretIntent{}, CodeInvalid},
		"a bad site key":                                    {func(s *Settings) { s.Captcha.SiteKey = "a b" }, facts(), SecretIntent{}, CodeInvalid},
		"passwordless is not built":                         {func(s *Settings) { s.Local.Passwordless = "synced" }, facts(), SecretIntent{}, CodeInvalid},
		"an unknown secret":                                 {func(*Settings) {}, facts(), SecretIntent{Set: []string{"other"}}, CodeUnknownSecret},
		"a secret set and cleared":                          {func(*Settings) {}, facts(), SecretIntent{Set: []string{SecretCaptcha}, Clear: []string{SecretCaptcha}}, CodeInvalid},
	} {
		if r := refusal(t, cfg, c.mod, c.f, c.sec); r == nil || r.Code != c.want {
			t.Errorf("%s: got %+v, want %s", name, r, c.want)
		}
	}
}

func TestAllowedChanges(t *testing.T) {
	cfg := load(t, baseBlock)
	noAdmin := facts()
	noAdmin.LocalAdminExists = false
	pass := facts()
	pass.TrialPassed = func(config.OIDC) bool { return true }
	for name, c := range map[string]struct {
		mod func(*Settings)
		f   Facts
		sec SecretIntent
	}{
		"a token provider with a secret in the same save": {func(s *Settings) {
			s.Captcha.Enabled, s.Captcha.Provider, s.Captcha.SiteKey = true, "turnstile", "site-key"
		}, facts(), SecretIntent{Set: []string{SecretCaptcha}}},
		"a new issuer with a new secret":                               {func(s *Settings) { s.OIDC.Issuer = "https://other.example.com/" }, facts(), SecretIntent{Set: []string{SecretOIDCClient}}},
		"sso_only with a local admin":                                  {func(s *Settings) { s.Login.SSOOnly = true }, facts(), SecretIntent{}},
		"a tested provider change without a local admin":               {func(s *Settings) { s.OIDC.IdentityClaim = "email" }, Facts{SecretsAvailable: true, OIDCSecretBound: true, TrialPassed: func(config.OIDC) bool { return true }}, SecretIntent{}},
		"the label alone needs no test":                                {func(s *Settings) { s.OIDC.Label = "Sign in with Acme" }, noAdmin, SecretIntent{}},
		"an unrelated change when SSO has no secret (a pushed config)": {func(s *Settings) { s.Throttle.Max = 3 }, Facts{LocalAdminExists: true}, SecretIntent{}},
	} {
		if r := refusal(t, cfg, c.mod, c.f, c.sec); r != nil {
			t.Errorf("%s: refused: %+v", name, r)
		}
	}
	_ = pass
}

func TestSSORemovedWithModeOIDCIsRefusedByTheLoader(t *testing.T) {
	cfg := load(t, baseBlock)
	r := refusal(t, cfg, func(s *Settings) { s.OIDC.Issuer, s.OIDC.ClientID = "", "" }, facts(), SecretIntent{Clear: []string{SecretOIDCClient}})
	if r == nil || r.Code != CodeInvalid || !strings.Contains(r.Message, "auth.mode is oidc") {
		t.Fatalf("%+v", r)
	}
}

func TestNotesWarnOfARepoint(t *testing.T) {
	cfg := load(t, baseBlock)
	r := req(cfg, func(s *Settings) { s.OIDC.ClientID = "client-2" }, facts())
	r.Secrets = SecretIntent{Set: []string{SecretOIDCClient}}
	p, err := Build(cfg, r)
	if err != nil || p.Refusal != nil || !p.Repoints {
		t.Fatalf("%v %+v", err, p)
	}
	codes := ""
	for _, n := range p.Notes {
		codes += n.Code + " "
	}
	if !strings.Contains(codes, NoteSessionsEnd) || !strings.Contains(codes, NoteSSOUntested) {
		t.Fatalf("notes %q", codes)
	}
}

func TestScopesAndTenantsAreEditedAsLists(t *testing.T) {
	cfg := load(t, baseBlock)
	p, err := Build(cfg, req(cfg, func(s *Settings) {
		s.OIDC.Scopes = []string{"openid", "profile", "groups"}
		s.OIDC.AllowedTenants = []string{"11111111-2222-3333-4444-555555555555"}
	}, facts()))
	if err != nil || p.Refusal != nil {
		t.Fatalf("%v %+v", err, p.Refusal)
	}
	if !strings.Contains(string(p.Out), "scopes: [openid, profile, groups]") || !strings.Contains(string(p.Out), "allowed_tenants: [11111111-2222-3333-4444-555555555555]") {
		t.Fatalf("\n%s", p.Out)
	}
}

func TestAFlowMappingForOIDCIsEditedForScalarsAndRefusedForLists(t *testing.T) {
	cfg := load(t, "\nauth:\n  mode: oidc\n  oidc: {issuer: 'https://login.example.com/', client_id: c1}\n  roles:\n    admin: [boss@example.com]\n")
	p, err := Build(cfg, req(cfg, func(s *Settings) { s.OIDC.Label = "Acme" }, facts()))
	if err != nil || p.Refusal != nil || !strings.Contains(string(p.Out), "label: Acme}") {
		t.Fatalf("%v %+v\n%s", err, p, p.Out)
	}
	_, err = Build(cfg, req(cfg, func(s *Settings) { s.OIDC.Scopes = []string{"openid"} }, facts()))
	if !errors.Is(err, yamledit.ErrUnsupported) {
		t.Fatalf("%v", err)
	}
}

func TestNoSecretValueCanReachTheFile(t *testing.T) {
	// the settings carry no field for a secret, and a site key that looks like one is still only a site key
	cfg := load(t, baseBlock)
	p, err := Build(cfg, req(cfg, func(s *Settings) { s.Captcha.SiteKey = "0x4AAAAAAABkMYinukE8nzYS" }, facts()))
	if err != nil {
		t.Fatal(err)
	}
	if p.Refusal != nil && p.Refusal.Code == CodeSecret {
		t.Logf("the secret scan flags a Turnstile site key: %v", p.Refusal.Message)
		t.Fatal("a site key must not be mistaken for a secret")
	}
}

func TestApplyWritesTheFile(t *testing.T) {
	cfg := load(t, baseBlock)
	res, err := Apply(cfg, req(cfg, func(s *Settings) { s.Throttle.Max = 4 }, facts()))
	if err != nil || !res.Changed() || res.Kind != KindSignIn || !strings.HasPrefix(res.SubjectText, "sign-in settings: throttle.max=4") {
		t.Fatalf("%v %+v", err, res)
	}
	b, _ := os.ReadFile(cfg.Path)
	if !strings.Contains(string(b), "throttle: {max: 4, window: 15m}") {
		t.Fatalf("%s", b)
	}
	// refused: nothing is written
	before, _ := os.ReadFile(cfg.Path)
	cfg2, _ := config.Load(cfg.Path)
	if _, err := Apply(cfg2, req(cfg2, func(s *Settings) { s.Login.SSOOnly = true }, Facts{})); err == nil {
		t.Fatal("applied a refused change")
	}
	after, _ := os.ReadFile(cfg.Path)
	if string(before) != string(after) {
		t.Fatal("a refused change wrote the file")
	}
}

func TestSSORemovedWhenTheModeAllowsIt(t *testing.T) {
	cfg := load(t, "\nauth:\n  oidc:\n    issuer: https://login.example.com/\n    client_id: c1\n  roles:\n    admin: [boss@example.com]\n")
	p, err := Build(cfg, req(cfg, func(s *Settings) { s.OIDC.Issuer, s.OIDC.ClientID = "", "" }, facts()))
	if err != nil {
		t.Fatal(err)
	}
	if p.Refusal != nil {
		t.Fatalf("%+v", p.Refusal)
	}
	chk, err := config.Parse(p.Out, cfg.Path)
	if err != nil || chk.Auth.Login.OIDC.Issuer != "" {
		t.Fatalf("%v %+v", err, chk.Auth.Login.OIDC)
	}
}

func TestSSORemovalNeedsALocalAdmin(t *testing.T) {
	cfg := load(t, "\nauth:\n  oidc:\n    issuer: https://login.example.com/\n    client_id: c1\n  roles:\n    admin: [boss@example.com]\n")
	noAdmin := facts()
	noAdmin.LocalAdminExists = false
	if r := refusal(t, cfg, func(s *Settings) { s.OIDC.Issuer, s.OIDC.ClientID = "", "" }, noAdmin, SecretIntent{}); r == nil || r.Code != CodeNoLocalAdmin {
		t.Fatalf("%+v", r)
	}
}

func TestASecretOnlyChangeWithoutALocalAdminNeedsATrialWithThatSecret(t *testing.T) {
	cfg := load(t, baseBlock)
	noAdmin := facts()
	noAdmin.LocalAdminExists = false
	r := refusal(t, cfg, func(*Settings) {}, noAdmin, SecretIntent{Set: []string{SecretOIDCClient}})
	if r == nil || r.Code != CodeSSOTest {
		t.Fatalf("%+v", r)
	}
	noAdmin.TrialPassed = func(config.OIDC) bool { return true }
	if r := refusal(t, cfg, func(*Settings) {}, noAdmin, SecretIntent{Set: []string{SecretOIDCClient}}); r != nil {
		t.Fatalf("%+v", r)
	}
}

func TestPullRequestModeIsDecidedAgainstTheConfigOfThePlan(t *testing.T) {
	cfg := load(t, baseBlock)
	b, _ := os.ReadFile(cfg.Path)
	if err := os.WriteFile(cfg.Path, []byte(strings.Replace(string(b), "mode: push", "mode: pr", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfg.Path)
	if err != nil || cfg.Write.Mode != "pr" {
		t.Fatalf("%v %q", err, cfg.Write.Mode)
	}
	// the caller thought it was a push (it read the mode earlier): the plan still refuses
	f := facts()
	f.PR = false
	r := refusal(t, cfg, func(s *Settings) { s.OIDC.ClientID = "client-2" }, f, SecretIntent{Set: []string{SecretOIDCClient}})
	if r == nil || r.Code != CodePRRepoint {
		t.Fatalf("%+v", r)
	}
}

func TestACaptchaSecretBelongsToAProvider(t *testing.T) {
	cfg := load(t, baseBlock)
	// a secret with the image provider has no place
	if r := refusal(t, cfg, func(*Settings) {}, facts(), SecretIntent{Set: []string{SecretCaptcha}}); r == nil || r.Code != CodeInvalid {
		t.Fatalf("%+v", r)
	}
	// switching to a token provider that has no secret of its own is refused although another provider has one
	f := facts()
	f.CaptchaSecretSet = true
	f.CaptchaSecretFor = func(p string) bool { return p == "recaptcha" }
	turn := func(s *Settings) {
		s.Captcha.Enabled, s.Captcha.Provider, s.Captcha.SiteKey = true, "turnstile", "site-key"
	}
	if r := refusal(t, cfg, turn, f, SecretIntent{}); r == nil || r.Code != CodeCaptchaSecret {
		t.Fatalf("%+v", r)
	}
	if r := refusal(t, cfg, turn, f, SecretIntent{Set: []string{SecretCaptcha}}); r != nil {
		t.Fatalf("%+v", r)
	}
	f.CaptchaSecretFor = func(p string) bool { return p == "turnstile" }
	if r := refusal(t, cfg, turn, f, SecretIntent{}); r != nil {
		t.Fatalf("%+v", r)
	}
}

func TestAProviderChangeWithTheEnvironmentSecretWarns(t *testing.T) {
	cfg := load(t, baseBlock)
	f := facts()
	f.CaptchaSecretEnv, f.CaptchaSecretSet = true, true
	r := req(cfg, func(s *Settings) {
		s.Captcha.Enabled, s.Captcha.Provider, s.Captcha.SiteKey = true, "hcaptcha", "site-key"
	}, f)
	p, err := Build(cfg, r)
	if err != nil || p.Refusal != nil {
		t.Fatalf("%v %+v", err, p.Refusal)
	}
	found := false
	for _, n := range p.Notes {
		found = found || n.Code == NoteCaptchaEnvSecret
	}
	if !found {
		t.Fatalf("%+v", p.Notes)
	}
	// no warning when the provider stays, or without an environment secret
	for _, g := range []Facts{f, facts()} {
		r := req(cfg, func(s *Settings) { s.Throttle.Max = 3 }, g)
		if p, _ := Build(cfg, r); p != nil {
			for _, n := range p.Notes {
				if n.Code == NoteCaptchaEnvSecret {
					t.Fatalf("a warning without a provider change: %+v", p.Notes)
				}
			}
		}
	}
	h := facts()
	r = req(cfg, func(s *Settings) {
		s.Captcha.Enabled, s.Captcha.Provider, s.Captcha.SiteKey = true, "hcaptcha", "site-key"
	}, h)
	r.Secrets = SecretIntent{Set: []string{SecretCaptcha}}
	if p, _ := Build(cfg, r); p != nil {
		for _, n := range p.Notes {
			if n.Code == NoteCaptchaEnvSecret {
				t.Fatal("a warning with no environment secret")
			}
		}
	}
}

func TestANamedCaptchaSecretCannotBeSet(t *testing.T) {
	cfg := load(t, baseBlock)
	r := refusal(t, cfg, func(s *Settings) {
		s.Captcha.Enabled, s.Captcha.Provider, s.Captcha.SiteKey = true, "hcaptcha", "site-key"
	}, facts(), SecretIntent{Set: []string{SecretCaptchaFor("hcaptcha")}})
	if r == nil || r.Code != CodeInvalid || r.Field != "captcha_secret:hcaptcha" {
		t.Fatalf("%+v", r)
	}
	// a named one can be cleared
	if r := refusal(t, cfg, func(*Settings) {}, facts(), SecretIntent{Clear: []string{SecretCaptchaFor("hcaptcha")}}); r != nil {
		t.Fatalf("%+v", r)
	}
}
