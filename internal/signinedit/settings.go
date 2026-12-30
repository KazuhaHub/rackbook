// Package signinedit changes the sign-in and security settings of rackbook.yml (the auth.login, auth.local,
// auth.captcha, auth.throttle, auth.lock, auth.nist_cap, auth.twofa_limits and auth.oidc keys, and one entry of
// auth.mcp.direct_push) for the console's Sign-in & security page (docs/design-local-accounts.md, 9). Like the role editor (internal/rolesedit) it plans a
// change (the new text of the file, its unified diff, the keys that change), refuses the changes that would lock
// somebody out or that the design forbids, and writes the file with yamledit so comments, key order and layout
// stay as they are. It never sees a secret: whether one is set, and what the save does with one, is all it is told.
package signinedit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kazuhahub/rackbook/internal/config"
)

// Settings are the non-secret sign-in settings, shaped like the keys of rackbook.yml under auth (design 9.2). Durations
// are written 90m, 24h, 72h (hours when whole, else minutes or seconds).
type Settings struct {
	Login    Login    `json:"login"`
	Local    Local    `json:"local"`
	Captcha  Captcha  `json:"captcha"`
	Throttle Throttle `json:"throttle"`
	Lock     Lock     `json:"lock"`
	NISTCap  int      `json:"nist_cap"`
	TwoFA    TwoFA    `json:"twofa_limits"`
	OIDC     OIDC     `json:"oidc"`
	MCP      MCP      `json:"mcp"`
}

// MCP is what the console edits of auth.mcp.
type MCP struct {
	// AdminsDirect says auth.mcp.direct_push has the entry of the console's switch, {roles: [admin], collections: ["*"]}:
	// what admins create and update through MCP is committed straight to the branch.
	AdminsDirect bool `json:"admins_direct"`
}

// Login is auth.login.
type Login struct {
	Mode    string `json:"mode"`
	SSOOnly bool   `json:"sso_only"`
}

// Local is auth.local.
type Local struct {
	Passwordless      string `json:"passwordless"`
	PasswordMinLength int    `json:"password_min_length"`
	InviteTTL         string `json:"invite_ttl"`
	ResetTTL          string `json:"reset_ttl"`
	ReauthWindow      string `json:"reauth_window"`
}

// Captcha is auth.captcha, without its secret.
type Captcha struct {
	Enabled   bool   `json:"enabled"`
	Provider  string `json:"provider"`
	SiteKey   string `json:"site_key"`
	Login     bool   `json:"login"`
	Links     bool   `json:"links"`
	Trigger   string `json:"trigger"`
	Threshold int    `json:"threshold"`
}

// Throttle is auth.throttle.
type Throttle struct {
	Max    int    `json:"max"`
	Window string `json:"window"`
}

// Lock is auth.lock.
type Lock struct {
	Enabled  bool   `json:"enabled"`
	Duration string `json:"duration"`
	Scope    string `json:"scope"`
}

// TwoFA is auth.twofa_limits.
type TwoFA struct {
	TOTPPerDay         int `json:"totp_per_day"`
	PasskeyPathPerHour int `json:"passkey_path_per_hour"`
}

// OIDC is auth.oidc, the fields the console edits (design 9.4). The client secret is not here.
type OIDC struct {
	Issuer         string   `json:"issuer"`
	ClientID       string   `json:"client_id"`
	Scopes         []string `json:"scopes"`
	IdentityClaim  string   `json:"identity_claim"`
	Identity       string   `json:"identity"`
	NameClaim      string   `json:"name_claim"`
	Label          string   `json:"label"`
	AllowedTenants []string `json:"allowed_tenants"`
}

// Areas of a change, as settings_changed names them (design 10).
const (
	AreaSecurity = "security"
	AreaCaptcha  = "captcha"
	AreaLockout  = "lockout"
	AreaSSO      = "sso"
	AreaMCP      = "mcp"
	// AreaTrustedIssuers is the list of outside issuers /mcp trusts: the console shows it and does not edit it, but a change by a
	// pull is recorded under this area.
	AreaTrustedIssuers = "trusted_issuers"
)

// FormatDuration writes d the way the settings are shown and saved.
func FormatDuration(d time.Duration) string {
	switch {
	case d%time.Hour == 0:
		return strconv.FormatInt(int64(d/time.Hour), 10) + "h"
	case d%time.Minute == 0:
		return strconv.FormatInt(int64(d/time.Minute), 10) + "m"
	}
	return strconv.FormatInt(int64(d/time.Second), 10) + "s"
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// FromConfig is the effective settings of cfg: what is in force, with every default filled in.
func FromConfig(cfg *config.Config) Settings {
	e := cfg.Auth.SignInSettings()
	o := cfg.Auth.Login.OIDC
	idc, name := o.ClaimsOrDefault()
	identity := config.IdentityClaim
	if o.BySubject() {
		identity = config.IdentitySubject
	}
	pw := cfg.Auth.Local.Passwordless
	if pw == "" {
		pw = "off"
	}
	return Settings{
		Login: Login{Mode: e.Mode, SSOOnly: e.SSOOnly},
		Local: Local{Passwordless: pw, PasswordMinLength: e.PasswordMinLength, InviteTTL: FormatDuration(e.InviteTTL),
			ResetTTL: FormatDuration(e.ResetTTL), ReauthWindow: FormatDuration(e.ReauthWindow)},
		Captcha: Captcha{Enabled: e.CaptchaEnabled, Provider: e.CaptchaProvider, SiteKey: e.CaptchaSiteKey, Login: e.CaptchaLogin,
			Links: e.CaptchaLinks, Trigger: e.CaptchaTrigger, Threshold: e.CaptchaThreshold},
		Throttle: Throttle{Max: e.ThrottleMax, Window: FormatDuration(e.ThrottleWindow)},
		Lock:     Lock{Enabled: e.LockEnabled, Duration: FormatDuration(e.LockDuration), Scope: e.LockScope},
		NISTCap:  e.NISTCap,
		TwoFA:    TwoFA{TOTPPerDay: e.TOTPPerDay, PasskeyPathPerHour: e.PasskeyPathPerHour},
		OIDC: OIDC{Issuer: o.Issuer, ClientID: o.ClientID, Scopes: nonNil(o.Scopes), IdentityClaim: idc, Identity: identity,
			NameClaim: name, Label: o.Label, AllowedTenants: nonNil(o.AllowedTenants)},
		MCP: MCP{AdminsDirect: slices.ContainsFunc(cfg.Auth.MCP.DirectPush, adminsDirectEntry)},
	}
}

// Defaults are the settings of an auth block that sets none of them.
func Defaults() Settings {
	var cfg config.Config
	return FromConfig(&cfg)
}

// Version identifies the content of the settings. A change that leaves them as they were (a comment, another key of
// rackbook.yml) does not change it, so an edit of something else never makes a draft stale.
func Version(s Settings) string {
	b, _ := json.Marshal(s.Normalized())
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// OIDCConfig is the OIDC part as the login reads it.
func (s Settings) OIDCConfig() config.OIDC {
	o := s.OIDC
	identity := o.Identity
	if identity == config.IdentityClaim {
		identity = ""
	}
	return config.OIDC{Issuer: o.Issuer, ClientID: o.ClientID, Scopes: o.Scopes, IdentityClaim: o.IdentityClaim, Identity: identity,
		NameClaim: o.NameClaim, Label: o.Label, AllowedTenants: o.AllowedTenants}
}

// Normalized has trimmed strings, canonical durations and no nil list. A value that does not parse is left as typed
// (Validate says so).
func (s Settings) Normalized() Settings {
	trim := strings.TrimSpace
	s.Login.Mode, s.Local.Passwordless = trim(s.Login.Mode), trim(s.Local.Passwordless)
	s.Captcha.Provider, s.Captcha.SiteKey, s.Captcha.Trigger = trim(s.Captcha.Provider), trim(s.Captcha.SiteKey), trim(s.Captcha.Trigger)
	s.Lock.Scope = trim(s.Lock.Scope)
	canon := func(v string) string {
		if d, err := config.ParseDuration(trim(v)); err == nil {
			return FormatDuration(d)
		}
		return trim(v)
	}
	s.Local.InviteTTL, s.Local.ResetTTL, s.Local.ReauthWindow = canon(s.Local.InviteTTL), canon(s.Local.ResetTTL), canon(s.Local.ReauthWindow)
	s.Throttle.Window, s.Lock.Duration = canon(s.Throttle.Window), canon(s.Lock.Duration)
	o := &s.OIDC
	o.Issuer, o.ClientID, o.IdentityClaim, o.Identity, o.NameClaim, o.Label = trim(o.Issuer), trim(o.ClientID), trim(o.IdentityClaim), trim(o.Identity), trim(o.NameClaim), trim(o.Label)
	if o.Identity == "" {
		o.Identity = config.IdentityClaim
	}
	o.Scopes, o.AllowedTenants = cleanList(o.Scopes), cleanList(o.AllowedTenants)
	return s
}

func cleanList(in []string) []string {
	out := []string{}
	for _, v := range in {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// A bound of a number or a duration setting, as the page shows it (the bounds themselves are enforced by
// rackbook.yml's loader: config.checkSignIn).
type Bound struct {
	Min int64 `json:"min"`
	Max int64 `json:"max"`
}

// Bounds lists the bounds of the numeric and duration settings by key, with durations in seconds.
var Bounds = map[string]Bound{
	"local.password_min_length":          {12, 64},
	"local.invite_ttl":                   {3600, 14 * 86400},
	"local.reset_ttl":                    {3600, 7 * 86400},
	"local.reauth_window":                {60, 3600},
	"captcha.threshold":                  {1, 100},
	"throttle.max":                       {1, 1000},
	"throttle.window":                    {60, 86400},
	"lock.duration":                      {60, 7 * 86400},
	"nist_cap":                           {config.MinNISTCap, config.MaxNISTCap},
	"twofa_limits.totp_per_day":          {3, 20},
	"twofa_limits.passkey_path_per_hour": {3, 20},
}

// FieldError is one setting that cannot be saved as it is, with the key as the page names it.
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
	// Code and Params are what the console words in the person's language; Message is the English text, for logs and other clients.
	Code   string         `json:"code,omitempty"`
	Params map[string]any `json:"params,omitempty"`
}

// Codes of a FieldError.
const (
	FieldOutOfRange     = "out_of_range"      // min, max, value
	FieldNotOneOf       = "not_one_of"        // choices, value
	FieldBadDuration    = "bad_duration"      // value
	FieldDurationRange  = "duration_range"    // min, max, value
	FieldSiteKeyTooLong = "site_key_too_long" // max
	FieldSiteKeyChars   = "site_key_chars"
	FieldSiteKeyNeeded  = "site_key_needed" // provider
	FieldNotBuilt       = "not_built"
	FieldIssuerNeeded   = "issuer_needed"
	FieldClientIDNeeded = "client_id_needed"
	FieldIssuerNotHTTPS = "issuer_not_https"
	FieldLabelTooLong   = "label_too_long" // max
	FieldLoader         = "loader"         // detail: what rackbook.yml's loader said (English, a technical detail)
)

func (e FieldError) Error() string { return e.Field + ": " + e.Message }

// Validate lists what is wrong with s: a value outside its bounds, one that is not one of the choices, a bad URL.
// It is the page's check; the file's loader checks the same again on the new text.
func (s Settings) Validate() []FieldError {
	var errs []FieldError
	bad := func(field, code string, params map[string]any, msg string, a ...any) {
		errs = append(errs, FieldError{Field: field, Code: code, Params: params, Message: fmt.Sprintf(msg, a...)})
	}
	oneOf := func(field, v string, choices ...string) {
		if !slices.Contains(choices, v) {
			bad(field, FieldNotOneOf, map[string]any{"choices": choices, "value": v}, "must be %s, got %q", strings.Join(choices, ", "), v)
		}
	}
	oneOf("login.mode", s.Login.Mode, config.LoginDual, config.LoginSSOFirst, config.LoginSSORedirect, config.LoginLocalOnly)
	if s.Local.Passwordless != "off" {
		bad("local.passwordless", FieldNotBuilt, nil, "only off is available: passwordless sign-in is not built yet")
	}
	num := func(field string, v int) {
		if b := Bounds[field]; int64(v) < b.Min || int64(v) > b.Max {
			bad(field, FieldOutOfRange, map[string]any{"min": b.Min, "max": b.Max, "value": v}, "must be between %d and %d, got %d", b.Min, b.Max, v)
		}
	}
	dur := func(field, v string) {
		d, err := config.ParseDuration(v)
		if err != nil {
			bad(field, FieldBadDuration, map[string]any{"value": v}, "is not a duration (for example 15m, 24h or 7d): %q", v)
			return
		}
		if b := Bounds[field]; d < time.Duration(b.Min)*time.Second || d > time.Duration(b.Max)*time.Second {
			lo, hi := FormatDuration(time.Duration(b.Min)*time.Second), FormatDuration(time.Duration(b.Max)*time.Second)
			bad(field, FieldDurationRange, map[string]any{"min": lo, "max": hi, "value": v}, "must be between %s and %s, got %s", lo, hi, v)
		}
	}
	num("local.password_min_length", s.Local.PasswordMinLength)
	dur("local.invite_ttl", s.Local.InviteTTL)
	dur("local.reset_ttl", s.Local.ResetTTL)
	dur("local.reauth_window", s.Local.ReauthWindow)
	oneOf("captcha.provider", s.Captcha.Provider, config.CaptchaImage, config.CaptchaTurnstile, config.CaptchaRecaptcha, config.CaptchaHCaptcha)
	oneOf("captcha.trigger", s.Captcha.Trigger, config.CaptchaAlways, config.CaptchaAfterFailures)
	num("captcha.threshold", s.Captcha.Threshold)
	if len(s.Captcha.SiteKey) > config.MaxSiteKeyLen {
		bad("captcha.site_key", FieldSiteKeyTooLong, map[string]any{"max": config.MaxSiteKeyLen}, "is longer than %d characters", config.MaxSiteKeyLen)
	}
	for _, r := range s.Captcha.SiteKey {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			bad("captcha.site_key", FieldSiteKeyChars, nil, "may hold only letters, digits, - and _")
			break
		}
	}
	if s.Captcha.Enabled && config.TokenProvider(s.Captcha.Provider) && s.Captcha.SiteKey == "" {
		bad("captcha.site_key", FieldSiteKeyNeeded, map[string]any{"provider": s.Captcha.Provider}, "is needed by the %s provider", s.Captcha.Provider)
	}
	num("throttle.max", s.Throttle.Max)
	dur("throttle.window", s.Throttle.Window)
	dur("lock.duration", s.Lock.Duration)
	oneOf("lock.scope", s.Lock.Scope, config.LockScopeIP, config.LockScopeIPAccount, config.LockScopeAccount)
	num("nist_cap", s.NISTCap)
	num("twofa_limits.totp_per_day", s.TwoFA.TOTPPerDay)
	num("twofa_limits.passkey_path_per_hour", s.TwoFA.PasskeyPathPerHour)
	// single sign-on: both or neither of the issuer and the client id, and an https issuer
	o := s.OIDC
	switch {
	case o.Issuer == "" && o.ClientID == "":
	case o.Issuer == "":
		bad("oidc.issuer", FieldIssuerNeeded, nil, "is required with a client id")
	case o.ClientID == "":
		bad("oidc.client_id", FieldClientIDNeeded, nil, "is required with an issuer")
	default:
		if err := s.OIDCConfig().Check(); err != nil {
			bad("oidc.issuer", FieldIssuerNotHTTPS, nil, "%s", strings.TrimPrefix(err.Error(), "auth.oidc.issuer "))
		}
	}
	oneOf("oidc.identity", o.Identity, config.IdentityClaim, config.IdentitySubject)
	if len(o.Label) > 120 {
		bad("oidc.label", FieldLabelTooLong, map[string]any{"max": 120}, "is longer than 120 characters")
	}
	return errs
}

// entry is one key of the settings: where it lives in rackbook.yml, which area it belongs to and its value (a string, an
// int, a bool or a []string).
type entry struct {
	Path, Area string
	Value      any
}

func (s Settings) entries() []entry {
	e := func(path, area string, v any) entry { return entry{Path: path, Area: area, Value: v} }
	return []entry{
		e("login.mode", AreaSecurity, s.Login.Mode),
		e("login.sso_only", AreaSecurity, s.Login.SSOOnly),
		e("local.passwordless", AreaSecurity, s.Local.Passwordless),
		e("local.password_min_length", AreaSecurity, s.Local.PasswordMinLength),
		e("local.invite_ttl", AreaSecurity, s.Local.InviteTTL),
		e("local.reset_ttl", AreaSecurity, s.Local.ResetTTL),
		e("local.reauth_window", AreaSecurity, s.Local.ReauthWindow),
		e("captcha.enabled", AreaCaptcha, s.Captcha.Enabled),
		e("captcha.provider", AreaCaptcha, s.Captcha.Provider),
		e("captcha.site_key", AreaCaptcha, s.Captcha.SiteKey),
		e("captcha.login", AreaCaptcha, s.Captcha.Login),
		e("captcha.links", AreaCaptcha, s.Captcha.Links),
		e("captcha.trigger", AreaCaptcha, s.Captcha.Trigger),
		e("captcha.threshold", AreaCaptcha, s.Captcha.Threshold),
		e("throttle.max", AreaSecurity, s.Throttle.Max),
		e("throttle.window", AreaSecurity, s.Throttle.Window),
		e("lock.enabled", AreaLockout, s.Lock.Enabled),
		e("lock.duration", AreaLockout, s.Lock.Duration),
		e("lock.scope", AreaLockout, s.Lock.Scope),
		e("nist_cap", AreaSecurity, s.NISTCap),
		e("twofa_limits.totp_per_day", AreaSecurity, s.TwoFA.TOTPPerDay),
		e("twofa_limits.passkey_path_per_hour", AreaSecurity, s.TwoFA.PasskeyPathPerHour),
		e("oidc.issuer", AreaSSO, s.OIDC.Issuer),
		e("oidc.client_id", AreaSSO, s.OIDC.ClientID),
		e("oidc.scopes", AreaSSO, s.OIDC.Scopes),
		e("oidc.identity_claim", AreaSSO, s.OIDC.IdentityClaim),
		e("oidc.identity", AreaSSO, s.OIDC.Identity),
		e("oidc.name_claim", AreaSSO, s.OIDC.NameClaim),
		e("oidc.label", AreaSSO, s.OIDC.Label),
		e("oidc.allowed_tenants", AreaSSO, s.OIDC.AllowedTenants),
		e(pathAdminsDirect, AreaMCP, s.MCP.AdminsDirect),
	}
}

// Change is one key that differs between two settings. From and To are the values as text (a list is joined with
// commas); none of the keys holds a secret.
type Change struct {
	Path string `json:"path"`
	Area string `json:"area"`
	From string `json:"from"`
	To   string `json:"to"`

	value any
}

func show(v any) string {
	switch x := v.(type) {
	case []string:
		return strings.Join(x, ",")
	case string:
		return x
	}
	return fmt.Sprint(v)
}

// Diff lists the keys whose value differs between a and b, in the page's order. Both are taken as normalized.
func Diff(a, b Settings) []Change {
	var out []Change
	ea, eb := a.Normalized().entries(), b.Normalized().entries()
	for i := range ea {
		if sameValue(ea[i].Value, eb[i].Value) {
			continue
		}
		out = append(out, Change{Path: eb[i].Path, Area: eb[i].Area, From: show(ea[i].Value), To: show(eb[i].Value), value: eb[i].Value})
	}
	return out
}

func sameValue(a, b any) bool {
	if x, ok := a.([]string); ok {
		y, _ := b.([]string)
		return slices.Equal(x, y)
	}
	return a == b
}

// Areas lists the areas the changes fall in, each once, in a fixed order.
func Areas(ch []Change) []string {
	var out []string
	for _, a := range []string{AreaSecurity, AreaCaptcha, AreaLockout, AreaSSO, AreaMCP} {
		for _, c := range ch {
			if c.Area == a {
				out = append(out, a)
				break
			}
		}
	}
	return out
}

// Has says one of the changes is the key path.
func Has(ch []Change, paths ...string) bool {
	for _, c := range ch {
		if slices.Contains(paths, c.Path) {
			return true
		}
	}
	return false
}
