package config

import (
	"fmt"
	"time"
)

// The sign-in settings of local accounts and SSO together (docs/design-local-accounts.md, 2 and 9.2). They are
// read from rackbook.yml on every request, so a change by a push takes effect without a restart. The bounds are
// enforced here; a hand edit outside them is refused like any invalid config.

// Login presentation modes (auth.login.mode).
const (
	LoginDual        = "dual"
	LoginSSOFirst    = "sso_first"
	LoginSSORedirect = "sso_redirect"
	LoginLocalOnly   = "local_only"
)

// Lock scopes (auth.lock.scope).
const (
	LockScopeIP        = "ip"
	LockScopeIPAccount = "ip_account"
	LockScopeAccount   = "account"
)

// Hard bounds that stay in code (design 3, 9.2).
const (
	MaxNISTCap = 100
	MinNISTCap = 10
)

// SignIn is auth.login: what the sign-in page shows and what the local endpoint accepts. (The block
// auth.mode, auth.oidc, auth.passkeys and auth.session are the older settings of Login.)
type SignIn struct {
	Mode    string `yaml:"mode"`
	SSOOnly bool   `yaml:"sso_only"`
}

// LocalSettings is auth.local.
type LocalSettings struct {
	// Passwordless is off, synced or device_bound. Only off is built (piece 4).
	Passwordless      string   `yaml:"passwordless"`
	PasswordMinLength int      `yaml:"password_min_length"`
	InviteTTL         Duration `yaml:"invite_ttl"`
	ResetTTL          Duration `yaml:"reset_ttl"`
	ReauthWindow      Duration `yaml:"reauth_window"`
}

// Throttle is auth.throttle: at most Max failed sign-ins per bucket in Window (always on).
type Throttle struct {
	Max    int      `yaml:"max"`
	Window Duration `yaml:"window"`
}

// Lock is auth.lock: when enabled, reaching the throttle's max locks the scope's key for Duration.
type Lock struct {
	Enabled  bool     `yaml:"enabled"`
	Duration Duration `yaml:"duration"`
	Scope    string   `yaml:"scope"`
}

// TwoFALimits is auth.twofa_limits.
type TwoFALimits struct {
	TOTPPerDay         int `yaml:"totp_per_day"`
	PasskeyPathPerHour int `yaml:"passkey_path_per_hour"`
}

// CAPTCHA providers (auth.captcha.provider) and triggers (auth.captcha.trigger).
const (
	CaptchaImage     = "image"
	CaptchaTurnstile = "turnstile"
	CaptchaRecaptcha = "recaptcha"
	CaptchaHCaptcha  = "hcaptcha"

	CaptchaAlways        = "always"
	CaptchaAfterFailures = "after_failures"
)

// CaptchaSettings is auth.captcha (docs/design-local-accounts.md, 8.5). The secret of a token provider is not here: it is
// in secrets.enc, or in RACKBOOK_CAPTCHA_SECRET, and never in rackbook.yml.
type CaptchaSettings struct {
	Enabled  bool   `yaml:"enabled"`
	Provider string `yaml:"provider"`
	SiteKey  string `yaml:"site_key"`
	// Login and Links say where it applies; both default to true. A pointer tells "not set" from "false".
	Login     *bool  `yaml:"login"`
	Links     *bool  `yaml:"links"`
	Trigger   string `yaml:"trigger"`
	Threshold int    `yaml:"threshold"`
	// Secret is read only to be refused: a secret in rackbook.yml would sit in Git.
	Secret *string `yaml:"secret"`
}

// TokenProvider says the provider is one of the three third-party widgets (it has a site key and a secret).
func TokenProvider(p string) bool {
	return p == CaptchaTurnstile || p == CaptchaRecaptcha || p == CaptchaHCaptcha
}

// SignInSettings are the effective values, with defaults filled in and every bound applied.
type SignInSettings struct {
	Mode    string
	SSOOnly bool

	PasswordMinLength int
	InviteTTL         time.Duration
	ResetTTL          time.Duration
	ReauthWindow      time.Duration

	ThrottleMax    int
	ThrottleWindow time.Duration

	LockEnabled  bool
	LockDuration time.Duration
	LockScope    string

	NISTCap            int
	TOTPPerDay         int
	PasskeyPathPerHour int

	// The CAPTCHA (8.5): off until enabled, image by default, on the sign-in and on opening links, after three failures.
	CaptchaEnabled   bool
	CaptchaProvider  string
	CaptchaSiteKey   string
	CaptchaLogin     bool
	CaptchaLinks     bool
	CaptchaTrigger   string
	CaptchaThreshold int
}

// SignInDefaults are the values of an auth block that sets none of them.
func SignInDefaults() SignInSettings {
	return SignInSettings{
		Mode: LoginDual, PasswordMinLength: 12,
		InviteTTL: 72 * time.Hour, ResetTTL: 24 * time.Hour, ReauthWindow: 10 * time.Minute,
		ThrottleMax: 10, ThrottleWindow: 15 * time.Minute,
		LockDuration: 30 * time.Minute, LockScope: LockScopeIPAccount,
		NISTCap: MaxNISTCap, TOTPPerDay: 10, PasskeyPathPerHour: 10,
		CaptchaProvider: CaptchaImage, CaptchaLogin: true, CaptchaLinks: true, CaptchaTrigger: CaptchaAfterFailures, CaptchaThreshold: 3,
	}
}

// SignInSettings returns the effective sign-in settings of the auth block. The block was validated at load, so
// every value is within its bounds.
func (a Auth) SignInSettings() SignInSettings {
	s := SignInDefaults()
	if a.SignIn.Mode != "" {
		s.Mode = a.SignIn.Mode
	}
	s.SSOOnly = a.SignIn.SSOOnly
	if a.Local.PasswordMinLength != 0 {
		s.PasswordMinLength = a.Local.PasswordMinLength
	}
	if a.Local.InviteTTL != 0 {
		s.InviteTTL = time.Duration(a.Local.InviteTTL)
	}
	if a.Local.ResetTTL != 0 {
		s.ResetTTL = time.Duration(a.Local.ResetTTL)
	}
	if a.Local.ReauthWindow != 0 {
		s.ReauthWindow = time.Duration(a.Local.ReauthWindow)
	}
	if a.Throttle.Max != 0 {
		s.ThrottleMax = a.Throttle.Max
	}
	if a.Throttle.Window != 0 {
		s.ThrottleWindow = time.Duration(a.Throttle.Window)
	}
	s.LockEnabled = a.Lock.Enabled
	if a.Lock.Duration != 0 {
		s.LockDuration = time.Duration(a.Lock.Duration)
	}
	if a.Lock.Scope != "" {
		s.LockScope = a.Lock.Scope
	}
	if a.NISTCap != 0 {
		s.NISTCap = a.NISTCap
	}
	if a.TwoFALimits.TOTPPerDay != 0 {
		s.TOTPPerDay = a.TwoFALimits.TOTPPerDay
	}
	if a.TwoFALimits.PasskeyPathPerHour != 0 {
		s.PasskeyPathPerHour = a.TwoFALimits.PasskeyPathPerHour
	}
	c := a.Captcha
	s.CaptchaEnabled, s.CaptchaSiteKey = c.Enabled, c.SiteKey
	if c.Provider != "" {
		s.CaptchaProvider = c.Provider
	}
	if c.Login != nil {
		s.CaptchaLogin = *c.Login
	}
	if c.Links != nil {
		s.CaptchaLinks = *c.Links
	}
	if c.Trigger != "" {
		s.CaptchaTrigger = c.Trigger
	}
	if c.Threshold != 0 {
		s.CaptchaThreshold = c.Threshold
	}
	return s
}

func inRange(name string, v, lo, hi int) error {
	if v != 0 && (v < lo || v > hi) {
		return fmt.Errorf("%s must be between %d and %d, got %d", name, lo, hi, v)
	}
	return nil
}

func durRange(name string, d Duration, lo, hi time.Duration) error {
	if d != 0 && (time.Duration(d) < lo || time.Duration(d) > hi) {
		return fmt.Errorf("%s must be between %s and %s, got %s", name, lo, hi, time.Duration(d))
	}
	return nil
}

// checkSignIn validates auth.login, auth.local, auth.throttle, auth.lock, auth.nist_cap and
// auth.twofa_limits against the bounds of the design (9.2).
func (a *Auth) checkSignIn() error {
	switch a.SignIn.Mode {
	case "", LoginDual, LoginSSOFirst, LoginSSORedirect, LoginLocalOnly:
	default:
		return fmt.Errorf("auth.login.mode must be dual, sso_first, sso_redirect or local_only, got %q", a.SignIn.Mode)
	}
	switch a.Local.Passwordless {
	case "", "off":
	case "synced", "device_bound":
		return fmt.Errorf("auth.local.passwordless %q is not built yet: only off is available", a.Local.Passwordless)
	default:
		return fmt.Errorf("auth.local.passwordless must be off, synced or device_bound, got %q", a.Local.Passwordless)
	}
	for _, c := range []error{
		inRange("auth.local.password_min_length", a.Local.PasswordMinLength, 12, 64),
		durRange("auth.local.invite_ttl", a.Local.InviteTTL, time.Hour, 14*24*time.Hour),
		durRange("auth.local.reset_ttl", a.Local.ResetTTL, time.Hour, 7*24*time.Hour),
		durRange("auth.local.reauth_window", a.Local.ReauthWindow, time.Minute, time.Hour),
		inRange("auth.throttle.max", a.Throttle.Max, 1, 1000),
		durRange("auth.throttle.window", a.Throttle.Window, time.Minute, 24*time.Hour),
		durRange("auth.lock.duration", a.Lock.Duration, time.Minute, 7*24*time.Hour),
		inRange("auth.nist_cap", a.NISTCap, MinNISTCap, MaxNISTCap),
		inRange("auth.twofa_limits.totp_per_day", a.TwoFALimits.TOTPPerDay, 3, 20),
		inRange("auth.twofa_limits.passkey_path_per_hour", a.TwoFALimits.PasskeyPathPerHour, 3, 20),
	} {
		if c != nil {
			return c
		}
	}
	switch a.Lock.Scope {
	case "", LockScopeIP, LockScopeIPAccount, LockScopeAccount:
	default:
		return fmt.Errorf("auth.lock.scope must be ip, ip_account or account, got %q", a.Lock.Scope)
	}
	return a.checkCaptcha()
}

// MaxSiteKeyLen bounds auth.captcha.site_key.
const MaxSiteKeyLen = 128

// checkCaptcha validates auth.captcha (8.5). The site key is public and is put into the sign-in page, so it is
// limited to the characters the providers use.
func (a *Auth) checkCaptcha() error {
	c := a.Captcha
	if c.Secret != nil {
		return fmt.Errorf("auth.captcha.secret must not be in rackbook.yml (it would be in Git): set it with `rackbook accounts captcha-secret set` or RACKBOOK_CAPTCHA_SECRET")
	}
	switch c.Provider {
	case "", CaptchaImage, CaptchaTurnstile, CaptchaRecaptcha, CaptchaHCaptcha:
	default:
		return fmt.Errorf("auth.captcha.provider must be image, turnstile, recaptcha or hcaptcha, got %q", c.Provider)
	}
	switch c.Trigger {
	case "", CaptchaAlways, CaptchaAfterFailures:
	default:
		return fmt.Errorf("auth.captcha.trigger must be always or after_failures, got %q", c.Trigger)
	}
	if err := inRange("auth.captcha.threshold", c.Threshold, 1, 100); err != nil {
		return err
	}
	if len(c.SiteKey) > MaxSiteKeyLen {
		return fmt.Errorf("auth.captcha.site_key is longer than %d characters", MaxSiteKeyLen)
	}
	for _, r := range c.SiteKey {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return fmt.Errorf("auth.captcha.site_key may hold only letters, digits, - and _")
		}
	}
	if c.Enabled && TokenProvider(c.Provider) && c.SiteKey == "" {
		return fmt.Errorf("auth.captcha.provider %s needs auth.captcha.site_key (the secret is set with `rackbook accounts captcha-secret set`)", c.Provider)
	}
	return nil
}

// PageMode is the login mode the sign-in page is shaped by (2.1): without a configured single sign-on
// provider every mode degrades to local_only, because there is nothing to redirect to and an administrator could
// not undo it from inside the product. "Configured" never means "healthy": a provider outage changes nothing here.
func (s SignInSettings) PageMode(sso bool) string {
	if !sso {
		return LoginLocalOnly
	}
	return s.Mode
}

// SSOOnlyConfigured says sso_only is on and means something: it is inert unless the page actually offers single
// sign-on, so it is inert under local_only and without a configured provider (2.1). Whether a local administrator
// exists, which decides if it is enforced, is the sign-in service's to say.
func (s SignInSettings) SSOOnlyConfigured(sso bool) bool {
	return s.SSOOnly && sso && s.PageMode(sso) != LoginLocalOnly
}
