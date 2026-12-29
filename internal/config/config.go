// Package config loads and checks rackbook.yml.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/kazuhahub/rackbook/internal/locale"
	"github.com/kazuhahub/rackbook/internal/roles"
	"github.com/kazuhahub/rackbook/internal/secretscan"
	"github.com/kazuhahub/rackbook/modsettings"
)

// FileName is the default config file name.
const FileName = "rackbook.yml"

// StateDir is the directory in the data repository that holds Rackbook's own
// state (.rackbook/passkeys.yml, .rackbook/tokens.yml). It is never a ledger
// collection, note or export source.
const StateDir = ".rackbook"

// InfraDir is the directory of the data repository that holds the hosts'
// infrastructure (docs/design-infra-roles.md). It is never a ledger data file:
// only the infra editors write there.
const InfraDir = "infra"

// Config is a parsed rackbook.yml.
type Config struct {
	Title       string `yaml:"title"`
	Description string `yaml:"description"`

	Collections []*Collection `yaml:"-"` // in file order
	Notes       []Note        `yaml:"notes"`
	Rules       []Rule        `yaml:"rules"`
	Write       Write         `yaml:"write"`
	Auth        Auth          `yaml:"auth"`
	// Audit configures what Rackbook adds to the audit log kept in --state-dir.
	Audit Audit `yaml:"audit"`
	Types Types `yaml:"types"`
	// Modules is the allow list of write modules (docs/modules.md), by name.
	Modules  map[string]*Module `yaml:"modules"`
	Branding Branding           `yaml:"branding"`
	// I18n sets the console's language for people who have not chosen one.
	I18n I18n `yaml:"i18n"`
	// SecretScan configures the built-in scan for secrets on every write. It is
	// on unless secret_scan.enabled is false.
	SecretScan secretscan.Config `yaml:"secret_scan"`

	// Path is the absolute path of the config file; Dir its directory.
	Path string `yaml:"-"`
	Dir  string `yaml:"-"`
	// Warnings are things in the file that are accepted but do nothing (an ignored
	// or removed key). `rackbook check` prints them; the server logs them at start.
	Warnings []string `yaml:"-"`
	// Reserved are directories, besides InfraDir, that no path of this file may
	// name or lead into (the server's --infra-dir). Set by ReserveDirs.
	Reserved []string `yaml:"-"`
	// ExactInfraLists says /infra lives in the data repository (the server's --infra-dir), so the
	// admin list of auth.roles and auth.auditors name the infra administrators and auditors and must
	// hold exact entries only. Set by RequireExactInfraLists.
	ExactInfraLists bool `yaml:"-"`

	scanner       *secretscan.Scanner
	logo, favicon *Asset // branding images, read at load (branding.go)
}

// DefaultLocale is i18n.default, or zh-CN when it is not set. It is safe on a
// nil Config.
func (c *Config) DefaultLocale() string {
	if c == nil || c.I18n.Default == "" {
		return locale.Default
	}
	return c.I18n.Default
}

// SecretScanner is the compiled secret_scan block. It is never nil, and a
// config that was not built by Parse still scans with every built-in rule.
func (c *Config) SecretScanner() *secretscan.Scanner {
	if c == nil || c.scanner == nil {
		return secretscan.Default()
	}
	return c.scanner
}

// Module is one entry of the modules block: a token that may only create and
// update records of one collection, tagged with the module's name as source.
// A module that only reads (rackbook-notify) has neither collection nor
// fields. Settings are the values an administrator edits in the console.
type Module struct {
	// Type says which settings the module has: entra, notify or certs. Load fills it
	// in for a module named like a type; any other module without one has no
	// settings.
	Type       string         `yaml:"type"`
	Token      string         `yaml:"token"`
	Collection string         `yaml:"collection"`
	Fields     []string       `yaml:"fields"`
	DirectPush bool           `yaml:"direct_push"`
	Settings   map[string]any `yaml:"settings"`

	name     string
	settings modsettings.Settings
}

// ReadOnly reports a module that may not write records (no collection).
func (m *Module) ReadOnly() bool { return m.Collection == "" }

// ParsedSettings returns the settings as checked at load, or nil for a module
// without a type. The result is shared; do not change it.
func (m *Module) ParsedSettings() modsettings.Settings { return m.settings }

// ModuleForToken returns the module that uses the named API token, if any.
func (c *Config) ModuleForToken(token string) (string, *Module) {
	if c == nil || token == "" {
		return "", nil
	}
	for name, m := range c.Modules {
		if m != nil && m.Token == token {
			return name, m
		}
	}
	return "", nil
}

func (c *Config) checkModules() error {
	tokens := map[string]string{}
	for name, m := range c.Modules {
		if !aliasRe.MatchString(name) || name == "manual" {
			return fmt.Errorf("modules.%s: the name must be 1-32 characters of a-z 0-9 . _ - and not \"manual\"", name)
		}
		if m == nil || m.Token == "" {
			return fmt.Errorf("modules.%s.token is required", name)
		}
		m.name = name
		if other, dup := tokens[m.Token]; dup {
			return fmt.Errorf("modules.%s.token %q is also used by modules.%s", name, m.Token, other)
		}
		tokens[m.Token] = name
		if err := c.checkModuleWrites(name, m); err != nil {
			return err
		}
		if err := c.checkModuleSettings(name, m); err != nil {
			return err
		}
	}
	return nil
}

// checkModuleWrites checks collection and fields: both or neither.
func (c *Config) checkModuleWrites(name string, m *Module) error {
	if m.Collection == "" && len(m.Fields) == 0 {
		return nil // a module that only reads
	}
	if m.Collection == "" {
		return fmt.Errorf("modules.%s.fields needs modules.%s.collection (give both, or neither for a module that only reads)", name, name)
	}
	if c.Collection(m.Collection) == nil {
		return fmt.Errorf("modules.%s.collection %q is not a known collection", name, m.Collection)
	}
	if len(m.Fields) == 0 {
		return fmt.Errorf("modules.%s.fields must list the fields the module may write (modules.%s.collection is set)", name, name)
	}
	for _, f := range m.Fields {
		if f == "source" {
			return fmt.Errorf("modules.%s.fields must not list source: it is always the module's name", name)
		}
	}
	return nil
}

func (c *Config) checkModuleSettings(name string, m *Module) error {
	if m.Type == "" && (name == modsettings.TypeEntra || name == modsettings.TypeNotify) {
		m.Type = name // an entry written before types existed
	}
	if m.Type == "" {
		if len(m.Settings) > 0 {
			return fmt.Errorf("modules.%s.settings needs modules.%s.type (%s)", name, name, strings.Join(modsettings.Types(), " or "))
		}
		return nil
	}
	if _, err := modsettings.New(m.Type); err != nil {
		return fmt.Errorf("modules.%s.type: %v", name, err)
	}
	if m.Type == modsettings.TypeEntra && m.ReadOnly() {
		return fmt.Errorf("modules.%s: an entra module writes records, so it needs collection and fields", name)
	}
	if m.Type == modsettings.TypeCerts && (m.ReadOnly() || !slices.Contains(m.Fields, "expires")) {
		return fmt.Errorf("modules.%s: a certs module writes records, so it needs collection, and fields with expires among them", name)
	}
	s, err := modsettings.DecodeAndValidate(m.Type, m.Settings, func(col string) bool { return c.Collection(col) != nil })
	if err != nil {
		return fmt.Errorf("modules.%s.settings: %v", name, err)
	}
	m.settings = s
	return nil
}

// Types holds where the console puts the files of a new data type.
type Types struct {
	DataDir   string `yaml:"data_dir"`   // default docs/ledger
	SchemaDir string `yaml:"schema_dir"` // default schemas
}

// Collection is a list of records inside one YAML file.
type Collection struct {
	Name        string   `yaml:"-"`
	Title       string   `yaml:"title"`
	Description string   `yaml:"description"`
	Group       string   `yaml:"group"`
	Icon        string   `yaml:"icon"` // optional lucide icon name for the console
	File        string   `yaml:"file"`
	Path        string   `yaml:"path"` // dotted path of the list inside the file; "" = top level
	Schema      string   `yaml:"schema"`
	Key         []string `yaml:"key"`
	Label       string   `yaml:"label"`
	List        []string `yaml:"list"`
	Facets      []Facet  `yaml:"facets"`
	// I18n holds title, description and group in the other languages.
	I18n Texts `yaml:"i18n"`
}

// Facet is a filter hint for the console.
type Facet struct {
	Field  string   `yaml:"field" json:"field"`
	Match  string   `yaml:"match" json:"match"` // exact | contains | prefix
	Values []string `yaml:"values" json:"values"`
}

// UnmarshalYAML accepts the string shorthand and both spellings of the tag form
// ({match: contains, values: [...]} and {contains: [...]}).
func (f *Facet) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*f = Facet{Field: n.Value, Match: "exact"}
		return nil
	}
	var raw struct {
		Field    string   `yaml:"field"`
		Match    string   `yaml:"match"`
		Values   []string `yaml:"values"`
		Contains []string `yaml:"contains"`
		Prefix   []string `yaml:"prefix"`
	}
	if err := n.Decode(&raw); err != nil {
		return err
	}
	*f = Facet{Field: raw.Field, Match: raw.Match, Values: raw.Values}
	switch {
	case len(raw.Contains) > 0:
		f.Match, f.Values = "contains", raw.Contains
	case len(raw.Prefix) > 0:
		f.Match, f.Values = "prefix", raw.Prefix
	}
	if f.Match == "" {
		f.Match = "exact"
	}
	return nil
}

// Note is free text (not a record) shown next to a collection.
type Note struct {
	Title      string `yaml:"title"`
	File       string `yaml:"file"`
	Path       string `yaml:"path"`
	Collection string `yaml:"collection"`
	// I18n holds the title in the other languages. The text itself comes from
	// the data file and is content, so it is not translated.
	I18n Texts `yaml:"i18n"`
}

// Rule is one cross-collection check; exactly one field is set.
type Rule struct {
	Ref     *RefRule     `yaml:"ref"`
	SameSet *SameSetRule `yaml:"same_set"`
	Unique  *UniqueRule  `yaml:"unique"`
}

// RefRule: every value of From ("collection.field") must exist as To ("collection.field").
type RefRule struct {
	From    string   `yaml:"from"`
	To      string   `yaml:"to"`
	Allow   []string `yaml:"allow"`
	Many    bool     `yaml:"many"`
	Message string   `yaml:"message"`
	// BackrefTitle and BackrefColumns shape the section that lists, on the
	// target's detail page, the records pointing at it.
	BackrefTitle   string   `yaml:"backref_title"`
	BackrefColumns []string `yaml:"backref_columns"`
	// I18n holds message and backref_title in the other languages.
	I18n Texts `yaml:"i18n"`
}

// SameSetRule: the set of values of a collection field equals a key set in another file.
type SameSetRule struct {
	Left    SameSetLeft  `yaml:"left"`
	Right   SameSetRight `yaml:"right"`
	Message string       `yaml:"message"`
	// I18n holds message in the other languages.
	I18n Texts `yaml:"i18n"`
}

type SameSetLeft struct {
	Collection string         `yaml:"collection"`
	Field      string         `yaml:"field"`
	Where      map[string]any `yaml:"where"`
}

type SameSetRight struct {
	File string `yaml:"file"`
	Path string `yaml:"path"`
	Take string `yaml:"take"` // keys | values
}

// UniqueRule: the combination of Fields must be unique in Collection.
type UniqueRule struct {
	Collection string   `yaml:"collection"`
	Fields     []string `yaml:"fields"`
}

// Write configures the write path.
type Write struct {
	Mode   string `yaml:"mode"` // push | pr
	Branch string `yaml:"branch"`
}

// Audit is the audit block. The log itself, its retention and the client
// address it keeps are server flags (docs/design-audit.md, 3.1): this file lives
// in the data repository, so a key here could not weaken them.
type Audit struct {
	// Anchor is "daily" to commit the audit log's head to .rackbook/audit-anchors
	// once a day; "" and "off" (the default) do not.
	Anchor string `yaml:"anchor"`
}

// AuditAnchorDaily says audit.anchor is daily.
func (c *Config) AuditAnchorDaily() bool { return c.Audit.Anchor == "daily" }

// Auth holds the access policy. Roles is nil when rackbook.yml has no
// auth.roles block (every authenticated identity may then edit). Editors is
// the v0.1 allow-list; it is read as extra editor entries.
type Auth struct {
	Login   `yaml:",inline"` // mode, oidc, passkeys, session (login.go)
	Editors []string         `yaml:"editors"`
	Roles   *roles.Spec      `yaml:"roles"`
	// Auditors is the auditor capability (docs/design-audit.md, 3.4): entries
	// in the syntax of a role list. It is not a role and not an admin list.
	Auditors []string `yaml:"auditors"`
	MCP      AuthMCP  `yaml:"mcp"`

	// The sign-in settings of local accounts and single sign-on together (signin.go).
	SignIn      SignIn          `yaml:"login"`
	Local       LocalSettings   `yaml:"local"`
	Captcha     CaptchaSettings `yaml:"captcha"`
	Throttle    Throttle        `yaml:"throttle"`
	Lock        Lock            `yaml:"lock"`
	NISTCap     int             `yaml:"nist_cap"`
	TwoFALimits TwoFALimits     `yaml:"twofa_limits"`
}

// AuthMCP is the auth.mcp block (MCP over MCPHub tokens).
type AuthMCP struct {
	// MatchEmail lets exact and *@domain role entries match an MCPHub user
	// whose username is an e-mail address. Default false: MCPHub users match
	// only mcphub:<username> entries.
	MatchEmail bool `yaml:"match_email"`

	// Resource is the public URL of /mcp, the OAuth protected resource
	// (RFC 9728). Required with trusted_issuers.
	Resource string `yaml:"resource"`
	// Name is the name offered to MCP clients (the MCP server title
	// and resource_name in the protected resource metadata). Optional; the
	// default is branding.name plus " MCP", or "Rackbook MCP" (never the title).
	Name string `yaml:"name"`
	// TrustedIssuers are the authorization servers (MCPHub) whose RFC 9068
	// access tokens /mcp accepts.
	TrustedIssuers []TrustedIssuer `yaml:"trusted_issuers"`
	// Scopes maps OAuth scopes to what they allow.
	Scopes MCPScopes `yaml:"scopes"`
	// DirectPush lists who may push create and update from MCP straight to the
	// tracked branch. Everything else an MCPHub user or token does through
	// MCP becomes a pull request; deletes always do.
	DirectPush []DirectPush `yaml:"direct_push"`
	// BuiltinIssuer turns on Rackbook's own OAuth authorization server, so MCP
	// clients can connect without an external issuer (docs/oauth-server.md).
	BuiltinIssuer BuiltinIssuer `yaml:"builtin_issuer"`
}

// BuiltinIssuerAlias names the built-in authorization server in the
// Edited-via trailer and in direct_push entries (oauth:rackbook:<user>). No
// trusted issuer may use it.
const BuiltinIssuerAlias = "rackbook"

// Defaults of the built-in authorization server.
const (
	DefaultGrantIdleExpiry   = 90 * 24 * time.Hour
	DefaultRefreshReuseGrace = 60 * time.Second
	maxRefreshReuseGrace     = 5 * time.Minute
)

// BuiltinIssuer is auth.mcp.builtin_issuer. It needs auth.mcp.resource and, on
// the command line, --state-dir and --base-url.
type BuiltinIssuer struct {
	Enabled bool `yaml:"enabled"`
	// SigningKeyFile is a PEM file with the ES256 (P-256) private key that signs
	// access tokens. Without it the key comes from RACKBOOK_OAUTH_SIGNING_KEY,
	// then from a systemd credential named oauth-signing-key, and otherwise it is
	// generated on first start at <state-dir>/oauth-signing-key.pem.
	SigningKeyFile string `yaml:"signing_key_file"`
	// IdleExpiry ends a grant that has not been refreshed for this long
	// (default 90d, measured from the last refresh; there is no absolute limit).
	IdleExpiry Duration `yaml:"idle_expiry"`
	// DynamicRegistration serves RFC 7591 registration (default true).
	DynamicRegistration *bool `yaml:"dynamic_registration"`
	// RefreshReuseGrace is how long the previous refresh token still works after
	// a rotation (default 60s), for a response that never arrived.
	RefreshReuseGrace Duration `yaml:"refresh_reuse_grace"`
	// AllowedClients restricts Client ID Metadata Document clients to these
	// client_id URLs (default: any https client_id). When it is set, only these
	// clients may authorize and dynamic registration is off.
	AllowedClients []string `yaml:"allowed_clients"`
}

// IdleExpiryOrDefault is IdleExpiry or 90 days.
func (b BuiltinIssuer) IdleExpiryOrDefault() time.Duration {
	if b.IdleExpiry > 0 {
		return time.Duration(b.IdleExpiry)
	}
	return DefaultGrantIdleExpiry
}

// RefreshReuseGraceOrDefault is RefreshReuseGrace or 60 seconds.
func (b BuiltinIssuer) RefreshReuseGraceOrDefault() time.Duration {
	if b.RefreshReuseGrace > 0 {
		return time.Duration(b.RefreshReuseGrace)
	}
	return DefaultRefreshReuseGrace
}

// Registration reports whether dynamic client registration is on.
func (b BuiltinIssuer) Registration() bool {
	return b.DynamicRegistration == nil || *b.DynamicRegistration
}

func (b BuiltinIssuer) validate() error {
	if b.IdleExpiry < 0 || b.RefreshReuseGrace < 0 {
		return errors.New("auth.mcp.builtin_issuer: durations must be positive")
	}
	if time.Duration(b.RefreshReuseGrace) > maxRefreshReuseGrace {
		return fmt.Errorf("auth.mcp.builtin_issuer.refresh_reuse_grace must not exceed %s", maxRefreshReuseGrace)
	}
	for i, c := range b.AllowedClients {
		u, err := url.Parse(c)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.Path == "" || u.Path == "/" || u.User != nil || u.Fragment != "" {
			return fmt.Errorf("auth.mcp.builtin_issuer.allowed_clients[%d]: %q must be an https client_id URL with a path", i, c)
		}
	}
	return nil
}

// Issuer kinds.
const (
	KindOAuth  = "oauth"  // any OAuth 2.0 / OIDC authorization server (default)
	KindMCPHub = "mcphub" // MCPHub: identities match mcphub:<user> role entries
)

// DefaultAlgorithms are the signing algorithms accepted when an issuer does not
// list its own.
var DefaultAlgorithms = []string{"ES256", "RS256", "PS256", "EdDSA"}

// AllowedAlgorithms is every algorithm an issuer may list. HS* (shared
// secrets) and none are never accepted, whatever the config says.
var AllowedAlgorithms = map[string]bool{
	"ES256": true, "ES384": true, "ES512": true, "RS256": true, "RS384": true, "RS512": true,
	"PS256": true, "PS384": true, "PS512": true, "EdDSA": true,
}

// TrustedIssuer is one authorization server /mcp trusts.
type TrustedIssuer struct {
	Issuer string `yaml:"issuer"`
	// Alias names the issuer in role entries (oauth:<alias>:<user>) and in the
	// Edited-via trailer. Required for kind oauth; default "mcphub" for kind
	// mcphub.
	Alias string `yaml:"alias"`
	// Kind is oauth (default) or mcphub.
	Kind string `yaml:"kind"`
	// Audience the token must carry; default Resource. It need not be a URL
	// (Entra uses api://<client-id> or the client id).
	Audience string `yaml:"audience"`
	// JWKSURL overrides jwks_uri from the issuer metadata (then the metadata
	// is not fetched).
	JWKSURL string `yaml:"jwks_url"`
	// Algorithms the issuer signs with; default DefaultAlgorithms.
	Algorithms []string `yaml:"algorithms"`
	// RequireTypATJWT demands typ at+jwt (RFC 9068). Default true. When false,
	// typ JWT or no typ is accepted too, with extra checks against ID tokens.
	RequireTypATJWT *bool `yaml:"require_typ_at_jwt"`
	// UsernameClaim is the claim that names the user; default sub.
	UsernameClaim string `yaml:"username_claim"`
	// ScopeClaim names the claim that carries the scopes. Default: scope, then
	// scp (a space-separated string or an array).
	ScopeClaim string `yaml:"scope_claim"`
	// EmailsVerified says the issuer only puts e-mail addresses it has verified
	// in the email claim, so they may be trusted without email_verified: true.
	EmailsVerified bool `yaml:"emails_verified"`
	// Introspection enables RFC 7662 for opaque (non-JWT) tokens.
	Introspection *Introspection `yaml:"introspection"`
}

// Introspection configures RFC 7662 token introspection for one issuer.
type Introspection struct {
	// Endpoint overrides introspection_endpoint from the issuer metadata.
	Endpoint string `yaml:"endpoint"`
	ClientID string `yaml:"client_id"`
	// ClientSecretEnv names the environment variable that holds the client
	// secret (never the secret itself).
	ClientSecretEnv string `yaml:"client_secret_env"`
	// TokenPrefix selects this issuer for opaque tokens that start with it. It is
	// required for every introspecting issuer when more than one introspects: a
	// token is only ever sent to one issuer.
	TokenPrefix string `yaml:"token_prefix"`
}

// NeedTypATJWT reports whether typ at+jwt is required.
func (t TrustedIssuer) NeedTypATJWT() bool { return t.RequireTypATJWT == nil || *t.RequireTypATJWT }

// AlgorithmList is Algorithms or the default.
func (t TrustedIssuer) AlgorithmList() []string {
	if len(t.Algorithms) == 0 {
		return DefaultAlgorithms
	}
	return t.Algorithms
}

// Name is the issuer's alias.
func (t TrustedIssuer) Name() string {
	if t.Alias != "" {
		return t.Alias
	}
	if t.Kind == KindMCPHub {
		return "mcphub"
	}
	return ""
}

// MCPScopes names the OAuth scopes that Rackbook checks. A nil pointer means
// the default; an empty string means "no scope needed".
type MCPScopes struct {
	Read  *string `yaml:"read"`  // default: no scope needed
	Write *string `yaml:"write"` // default: DefaultWriteScope
}

// DefaultWriteScope is required for MCPHub tokens to write unless
// auth.mcp.scopes.write says otherwise.
const DefaultWriteScope = "rackbook:write"

// ReadScope is the scope a token needs to read ("" = none).
func (s MCPScopes) ReadScope() string {
	if s.Read == nil {
		return ""
	}
	return strings.TrimSpace(*s.Read)
}

// WriteScope is the scope a token needs to write ("" = none).
func (s MCPScopes) WriteScope() string {
	if s.Write == nil {
		return DefaultWriteScope
	}
	return strings.TrimSpace(*s.Write)
}

// DirectPush allows create and update to the tracked branch for the listed
// users or roles, on the listed collections ("*" = all).
type DirectPush struct {
	Users       []string `yaml:"users"`
	Roles       []string `yaml:"roles"`
	Collections []string `yaml:"collections"`
}

// Audience returns the audience required of tokens from t.
func (m AuthMCP) Audience(t TrustedIssuer) string {
	if t.Audience != "" {
		return t.Audience
	}
	return m.Resource
}

// Enabled reports whether /mcp accepts OAuth access tokens (trusted issuers or the built-in server).
func (m AuthMCP) Enabled() bool { return len(m.TrustedIssuers) > 0 || m.BuiltinIssuer.Enabled }

// ValidURL checks an issuer, resource or JWKS URL: absolute, https (http only
// for localhost, 127.0.0.1 and [::1]), no credentials, query or fragment.
func ValidURL(raw string, allowQuery bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return fmt.Errorf("%q is not an absolute URL", raw)
	}
	if u.User != nil || u.Fragment != "" || (!allowQuery && u.RawQuery != "") {
		return fmt.Errorf("%q must not carry credentials, a fragment or a query", raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		switch u.Hostname() {
		case "localhost", "127.0.0.1", "::1":
		default:
			return fmt.Errorf("%q: http is only allowed for localhost, use https", raw)
		}
	default:
		return fmt.Errorf("%q: the scheme must be https", raw)
	}
	return nil
}

var aliasRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)

// maxMCPName is the longest MCP display name, in characters.
const maxMCPName = 100

// defaultMCPName is the display name when nothing better is configured.
const defaultMCPName = "Rackbook MCP"

// checkMCPName trims a display name and rejects an empty one, one over
// maxMCPName characters, and one with control, format (zero-width space, bidi
// override; ZWNJ and ZWJ are allowed) or line and paragraph separator characters.
func checkMCPName(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("must not be empty")
	}
	if utf8.RuneCountInString(s) > maxMCPName {
		return "", fmt.Errorf("must not exceed %d characters", maxMCPName)
	}
	for _, r := range s {
		// ZWNJ and ZWJ are format characters that Persian spelling, Indic scripts and emoji sequences need
		if r == '\u200c' || r == '\u200d' {
			continue
		}
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return "", errors.New("must not contain control, invisible or line-separator characters")
		}
	}
	return s, nil
}

// MCPDisplayName is the name offered to MCP clients: auth.mcp.name, else
// branding.name plus " MCP" (the name the sign-in page shows), else
// "Rackbook MCP". The site title is never used by default, because this name is
// published before login. A default that is not a valid name falls back to
// "Rackbook MCP".
func (c *Config) MCPDisplayName() string {
	if c == nil {
		return defaultMCPName
	}
	if strings.TrimSpace(c.Auth.MCP.Name) != "" {
		if n, err := checkMCPName(c.Auth.MCP.Name); err == nil {
			return n
		}
		return defaultMCPName
	}
	if strings.TrimSpace(c.Branding.Name) != "" {
		if n, err := checkMCPName(c.Branding.Name + " MCP"); err == nil {
			return n
		}
	}
	return defaultMCPName
}

func (m AuthMCP) validate() error {
	if m.Name != "" {
		if _, err := checkMCPName(m.Name); err != nil {
			return fmt.Errorf("auth.mcp.name %w", err)
		}
	}
	if m.Resource != "" {
		if err := ValidURL(m.Resource, false); err != nil {
			return fmt.Errorf("auth.mcp.resource: %w", err)
		}
	}
	if len(m.TrustedIssuers) > 0 && m.Resource == "" {
		return errors.New("auth.mcp.resource is required with trusted_issuers (the public URL of /mcp)")
	}
	if m.BuiltinIssuer.Enabled && m.Resource == "" {
		return errors.New("auth.mcp.resource is required with builtin_issuer (the public URL of /mcp)")
	}
	if err := m.BuiltinIssuer.validate(); err != nil {
		return err
	}
	seen := map[string]bool{}
	aliases := map[string]bool{}
	introspecting, prefixes := 0, map[string]bool{}
	for _, t := range m.TrustedIssuers {
		if t.Introspection != nil {
			introspecting++
		}
	}
	for i, t := range m.TrustedIssuers {
		if err := ValidURL(t.Issuer, false); err != nil {
			return fmt.Errorf("auth.mcp.trusted_issuers[%d].issuer: %w", i, err)
		}
		if seen[t.Issuer] {
			return fmt.Errorf("auth.mcp.trusted_issuers: %q listed twice", t.Issuer)
		}
		seen[t.Issuer] = true
		at := fmt.Sprintf("auth.mcp.trusted_issuers[%d]", i)
		switch t.Kind {
		case "", KindOAuth, KindMCPHub:
		default:
			return fmt.Errorf("%s.kind must be oauth or mcphub, got %q", at, t.Kind)
		}
		name := t.Name()
		if name == "" || !aliasRe.MatchString(name) {
			return fmt.Errorf("%s.alias is required (1-32 characters of a-z 0-9 . _ -), it names the issuer in role entries oauth:<alias>:<user>", at)
		}
		if aliases[name] {
			return fmt.Errorf("%s.alias %q is used twice", at, name)
		}
		if m.BuiltinIssuer.Enabled && name == BuiltinIssuerAlias {
			return fmt.Errorf("%s.alias %q is reserved for the built-in authorization server", at, name)
		}
		aliases[name] = true
		for _, a := range t.Algorithms {
			if !AllowedAlgorithms[a] {
				return fmt.Errorf("%s.algorithms: %q is not allowed (use ES*, RS*, PS* or EdDSA; HS* and none are never accepted)", at, a)
			}
		}
		if in := t.Introspection; in != nil {
			if in.Endpoint != "" {
				if err := ValidURL(in.Endpoint, false); err != nil {
					return fmt.Errorf("%s.introspection.endpoint: %w", at, err)
				}
			}
			if p := in.TokenPrefix; p != "" {
				if prefixes[p] {
					return fmt.Errorf("%s.introspection.token_prefix %q is used twice", at, p)
				}
				prefixes[p] = true
			} else if introspecting > 1 {
				return fmt.Errorf("%s.introspection.token_prefix is required when several issuers introspect: an opaque token is only sent to the issuer whose prefix it carries", at)
			}
			if in.ClientID == "" || in.ClientSecretEnv == "" {
				return fmt.Errorf("%s.introspection needs client_id and client_secret_env (the name of the environment variable that holds the secret)", at)
			}
		}
		if t.Audience == "" && m.Resource == "" {
			return fmt.Errorf("%s needs an audience or auth.mcp.resource", at)
		}
		if t.JWKSURL != "" {
			if err := ValidURL(t.JWKSURL, true); err != nil {
				return fmt.Errorf("auth.mcp.trusted_issuers[%d].jwks_url: %w", i, err)
			}
		}
	}
	for i, d := range m.DirectPush {
		if len(d.Users) == 0 && len(d.Roles) == 0 {
			return fmt.Errorf("auth.mcp.direct_push[%d]: list users or roles", i)
		}
		if len(d.Collections) == 0 {
			return fmt.Errorf("auth.mcp.direct_push[%d]: list collections (or \"*\")", i)
		}
		for _, u := range d.Users {
			u = roles.FoldASCII(strings.TrimSpace(u))
			switch {
			case strings.HasPrefix(u, "mcphub:") && len(u) > len("mcphub:"):
			case strings.HasPrefix(u, "oauth:") && strings.Count(u, ":") >= 2:
			case strings.Contains(u, "@") && m.MatchEmail:
			default:
				return fmt.Errorf("auth.mcp.direct_push[%d]: user %q must be mcphub:<user>, oauth:<alias>:<user>, or an e-mail address with auth.mcp.match_email", i, u)
			}
		}
		for _, r := range d.Roles {
			if r != "admin" && r != "editor" {
				return fmt.Errorf("auth.mcp.direct_push[%d]: role %q must be admin or editor", i, r)
			}
		}
	}
	return nil
}

// IsStatePath reports whether a config-relative path is inside StateDir.
func IsStatePath(rel string) bool {
	p := filepath.ToSlash(filepath.Clean(rel))
	return p == StateDir || strings.HasPrefix(p, StateDir+"/")
}

// IsInfraPath reports whether a config-relative path is InfraDir or inside it,
// ignoring case.
func IsInfraPath(rel string) bool {
	p := strings.ToLower(strings.TrimPrefix(filepath.ToSlash(filepath.Clean(rel)), "./"))
	return p == InfraDir || strings.HasPrefix(p, InfraDir+"/")
}

// inInfra reports whether a config-relative path is in InfraDir or in one of
// c.Reserved, ignoring case.
func (c *Config) inInfra(rel string) bool {
	if IsInfraPath(rel) {
		return true
	}
	p := strings.ToLower(strings.TrimPrefix(filepath.ToSlash(filepath.Clean(rel)), "./"))
	for _, d := range c.Reserved {
		d = strings.ToLower(strings.Trim(filepath.ToSlash(filepath.Clean(d)), "/"))
		if d != "" && d != "." && (p == d || strings.HasPrefix(p, d+"/")) {
			return true
		}
	}
	return false
}

// ReserveDirs makes dirs (relative to the config directory, like --infra-dir)
// off limits to every path in the file, as InfraDir is, and checks the paths
// the file names again: collections, notes, same_set, types directories and
// branding images. Resolve refuses them from then on too.
func (c *Config) ReserveDirs(dirs ...string) error {
	c.Reserved = append([]string(nil), dirs...)
	for _, col := range c.Collections {
		for _, p := range []string{col.File, col.Schema} {
			if _, err := c.Resolve(p); err != nil {
				return fmt.Errorf("collection %q: %w", col.Name, err)
			}
		}
	}
	for _, n := range c.Notes {
		if _, err := c.Resolve(n.File); err != nil {
			return fmt.Errorf("note %q: %w", n.Title, err)
		}
	}
	for _, ru := range c.Rules {
		if ru.SameSet == nil || ru.SameSet.Right.File == "" {
			continue
		}
		if _, err := c.Resolve(ru.SameSet.Right.File); err != nil {
			return fmt.Errorf("same_set: %w", err)
		}
	}
	for _, d := range []string{c.Types.DataDir, c.Types.SchemaDir, c.Branding.Logo, c.Branding.Favicon} {
		if d == "" {
			continue
		}
		if _, err := c.Resolve(d); err != nil {
			return err
		}
	}
	return nil
}

// RequireExactInfraLists is the check of a server that runs with --infra-dir (and of `rackbook
// check --infra-dir`): /infra administrators are the admin list of auth.roles and /infra auditors
// are auth.auditors, so both lists must name one identity per entry (roles.CheckExact: no wildcards, no app roles,
// a group only by its GUID and only when auth.oidc.issuer is Microsoft Entra). Editor and
// viewer lists keep their wildcards. It also marks the configuration (ExactInfraLists), so the role
// editor refuses what this check would refuse.
func (c *Config) RequireExactInfraLists() error {
	c.ExactInfraLists = true
	entra := IsEntraIssuer(c.Auth.Login.OIDC.Issuer)
	if c.Auth.Roles != nil {
		if err := roles.CheckExact("auth.roles.admin", c.Auth.Roles.Admin, entra); err != nil {
			return err
		}
	}
	return roles.CheckExact("auth.auditors", c.Auth.Auditors, entra)
}

// checkLiteral refuses a path that Git would read as a pathspec: wildcards, or
// a leading colon (a pathspec magic prefix such as ":(top)").
func checkLiteral(p string) error {
	if strings.ContainsAny(p, "*?[") || strings.HasPrefix(p, ":") {
		return fmt.Errorf("path %q has a wildcard (* ? [) or a leading colon, which Git would read as a pattern", p)
	}
	return nil
}

// Collection returns the collection with the given name, or nil.
func (c *Config) Collection(name string) *Collection {
	for _, col := range c.Collections {
		if col.Name == name {
			return col
		}
	}
	return nil
}

// Resolve turns a config-relative path into an absolute path and refuses
// anything that would leave the config directory.
func (c *Config) Resolve(rel string) (string, error) {
	if rel == "" {
		return "", errors.New("empty path")
	}
	if filepath.IsAbs(rel) || (runtime.GOOS == "windows" && windowsNonRelative(rel)) {
		return "", fmt.Errorf("path %q must be relative to the config directory", rel)
	}
	abs := filepath.Join(c.Dir, rel)
	if !within(c.Dir, abs) {
		return "", fmt.Errorf("path %q escapes the config directory", rel)
	}
	if r, err := filepath.Rel(c.Dir, abs); err == nil && strings.EqualFold(strings.SplitN(filepath.ToSlash(r), "/", 2)[0], StateDir) {
		return "", fmt.Errorf("path %q is inside %s/, which belongs to Rackbook (passkeys, tokens) and is not part of the ledger", rel, StateDir)
	}
	if r, err := filepath.Rel(c.Dir, abs); err == nil && strings.EqualFold(strings.SplitN(filepath.ToSlash(r), "/", 2)[0], ".git") {
		return "", fmt.Errorf("path %q is inside .git/, which is not part of the ledger", rel)
	}
	if c.inInfra(rel) {
		return "", fmt.Errorf("path %q is in the infrastructure directory, which only the infra editors write", rel)
	}
	// Symlinks must not lead out either: resolve the longest existing prefix.
	root, err := filepath.EvalSymlinks(c.Dir)
	if err != nil {
		return abs, nil // the config directory itself is unreadable; reading will fail anyway
	}
	for cur := abs; ; cur = filepath.Dir(cur) {
		if real, err := filepath.EvalSymlinks(cur); err == nil {
			if !within(root, real) {
				return "", fmt.Errorf("path %q resolves outside the config directory", rel)
			}
			if r, err := filepath.Rel(root, real); err == nil && c.inInfra(r) {
				return "", fmt.Errorf("path %q leads into the infrastructure directory, which only the infra editors write", rel)
			}
			break
		}
		if cur == filepath.Dir(cur) {
			break
		}
	}
	return abs, nil
}

// windowsNonRelative reports whether rel is, on Windows, anything but a plain
// relative path: a drive ("C:\x", "C:x"), a UNC or device path ("\\host\share",
// "\\?\C:\x"), a path rooted on the current drive ("\x", "/x"), or a name with
// a colon (an NTFS alternate data stream, "a.yml:stream"). filepath.IsAbs misses
// the rooted and drive-relative forms, and filepath.Join would glue them onto
// the config directory. It is plain string logic so it can be tested anywhere.
func windowsNonRelative(rel string) bool {
	return strings.HasPrefix(rel, `\`) || strings.HasPrefix(rel, "/") || strings.Contains(rel, ":")
}

func within(root, p string) bool {
	r, err := filepath.Rel(root, p)
	return err == nil && r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator))
}

// Find searches for rackbook.yml in dir and each of its parents.
func Find(dir string) (string, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	for {
		p := filepath.Join(dir, FileName)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("%s not found in the current directory or any parent", FileName)
		}
		dir = parent
	}
}

// Load reads and checks the config at path.
func Load(path string) (*Config, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return nil, err
	}
	return Parse(data, abs)
}

// Parse parses config bytes; path is the (absolute) location used to resolve relative paths.
func Parse(data []byte, path string) (*Config, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	cfg := &Config{Path: path, Dir: filepath.Dir(path)}
	if root.Kind == 0 {
		return nil, fmt.Errorf("%s: empty config", path)
	}
	if err := checkI18nShapes(root.Content[0]); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := root.Decode(cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	// Collections are decoded by hand to keep the file order.
	top := root.Content[0]
	for i := 0; i+1 < len(top.Content); i += 2 {
		if top.Content[i].Value != "collections" {
			continue
		}
		m := top.Content[i+1]
		for j := 0; j+1 < len(m.Content); j += 2 {
			col := &Collection{Name: m.Content[j].Value}
			if err := m.Content[j+1].Decode(col); err != nil {
				return nil, fmt.Errorf("%s: collection %q: %w", path, col.Name, err)
			}
			cfg.Collections = append(cfg.Collections, col)
		}
	}
	if err := cfg.finish(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	cfg.Warnings = append(cfg.Warnings, cfg.Auth.Login.warnings(top)...)
	return cfg, nil
}

func (c *Config) finish() error {
	if c.Write.Mode == "" {
		c.Write.Mode = "push"
	}
	if c.Write.Mode != "push" && c.Write.Mode != "pr" {
		return fmt.Errorf("write.mode must be push or pr, got %q", c.Write.Mode)
	}
	switch c.Audit.Anchor {
	case "", "off":
		c.Audit.Anchor = ""
	case "daily":
		// An anchor is a commit of its own, every day: in pull request mode it would
		// open a pull request each time and nothing would be anchored until a person merged it.
		if c.Write.Mode == "pr" {
			return errors.New("audit.anchor: daily needs write.mode: push (in pr mode it would open a pull request every day)")
		}
	default:
		return fmt.Errorf("audit.anchor must be daily or off, got %q", c.Audit.Anchor)
	}
	if c.I18n.Default == "" {
		c.I18n.Default = locale.Default
	} else if l, ok := locale.Normalize(c.I18n.Default); !ok {
		return fmt.Errorf("i18n.default must be one of %s, got %q", strings.Join(locale.Supported, ", "), c.I18n.Default)
	} else {
		c.I18n.Default = l
	}
	if err := c.I18n.check("i18n", "title", "description"); err != nil {
		return err
	}
	if _, err := roles.CompileAuditors(c.Auth.Roles, c.Auth.Auditors, roles.Options{MCPMatchEmail: c.Auth.MCP.MatchEmail}, c.Auth.Editors...); err != nil {
		return err
	}
	if err := c.Auth.Login.check(); err != nil {
		return err
	}
	if err := c.Auth.checkSignIn(); err != nil {
		return err
	}
	if err := c.Auth.MCP.validate(); err != nil {
		return err
	}
	sc, err := secretscan.New(c.SecretScan)
	if err != nil {
		return err
	}
	c.scanner = sc
	if c.Types.DataDir == "" {
		c.Types.DataDir = "docs/ledger"
	}
	if c.Types.SchemaDir == "" {
		c.Types.SchemaDir = "schemas"
	}
	for _, d := range []string{c.Types.DataDir, c.Types.SchemaDir} {
		if _, err := c.Resolve(d); err != nil {
			return fmt.Errorf("types: %w", err)
		}
		if err := checkLiteral(d); err != nil {
			return fmt.Errorf("types: %w", err)
		}
	}
	if err := c.loadBranding(); err != nil {
		return err
	}
	if len(c.Collections) == 0 {
		return errors.New("no collections defined")
	}
	seen := map[string]bool{}
	for _, col := range c.Collections {
		if seen[col.Name] {
			return fmt.Errorf("duplicate collection %q", col.Name)
		}
		seen[col.Name] = true
		if col.Title == "" {
			col.Title = col.Name
		}
		if col.File == "" || col.Schema == "" {
			return fmt.Errorf("collection %q needs file and schema", col.Name)
		}
		for _, p := range []string{col.File, col.Schema} {
			abs, err := c.Resolve(p)
			if err != nil {
				return fmt.Errorf("collection %q: %w", col.Name, err)
			}
			if c.Path != "" && strings.EqualFold(filepath.Clean(abs), filepath.Clean(c.Path)) {
				return fmt.Errorf("collection %q: %s is the config file itself, not a data or schema file", col.Name, p)
			}
			if err := checkLiteral(p); err != nil {
				return fmt.Errorf("collection %q: %w", col.Name, err)
			}
			if IsStatePath(p) {
				return fmt.Errorf("collection %q: %s is Rackbook's own state (.rackbook/), not a data file", col.Name, p)
			}
			if IsInfraPath(p) {
				return fmt.Errorf("collection %q: %s is in %s/, which holds the hosts' infrastructure and is written only by the infra editors", col.Name, p, InfraDir)
			}
		}
		if err := col.I18n.check("collections."+col.Name+".i18n", "title", "description", "group"); err != nil {
			return err
		}
		for i := range col.Facets {
			if col.Facets[i].Field == "" {
				return fmt.Errorf("collection %q: facet without field", col.Name)
			}
			switch col.Facets[i].Match {
			case "exact", "contains", "prefix":
			default:
				return fmt.Errorf("collection %q: facet %q: unknown match %q", col.Name, col.Facets[i].Field, col.Facets[i].Match)
			}
		}
	}
	for _, n := range c.Notes {
		if n.File == "" || n.Path == "" {
			return fmt.Errorf("note %q needs file and path", n.Title)
		}
		if _, err := c.Resolve(n.File); err != nil {
			return fmt.Errorf("note %q: %w", n.Title, err)
		}
		if n.Collection != "" && !seen[n.Collection] {
			return fmt.Errorf("note %q: unknown collection %q", n.Title, n.Collection)
		}
		if err := n.I18n.check("note "+strconv.Quote(n.Title)+": i18n", "title"); err != nil {
			return err
		}
	}
	for i, r := range c.Rules {
		if err := c.checkRule(r, seen); err != nil {
			return fmt.Errorf("rules[%d]: %w", i, err)
		}
	}
	return c.checkModules()
}

// SplitRef splits "collection.field".
func SplitRef(s string) (collection, field string, ok bool) {
	i := strings.LastIndex(s, ".")
	if i <= 0 || i == len(s)-1 {
		return "", "", false
	}
	return s[:i], s[i+1:], true
}

func (c *Config) checkRule(r Rule, cols map[string]bool) error {
	n := 0
	if r.Ref != nil {
		n++
		for _, s := range []string{r.Ref.From, r.Ref.To} {
			col, _, ok := SplitRef(s)
			if !ok || !cols[col] {
				return fmt.Errorf("ref: %q must be <collection>.<field> of a known collection", s)
			}
		}
		if err := r.Ref.I18n.check("ref.i18n", "message", "backref_title"); err != nil {
			return err
		}
	}
	if r.SameSet != nil {
		n++
		s := r.SameSet
		if err := s.I18n.check("same_set.i18n", "message"); err != nil {
			return err
		}
		if !cols[s.Left.Collection] || s.Left.Field == "" {
			return fmt.Errorf("same_set: left needs a known collection and field")
		}
		if s.Right.File == "" || s.Right.Path == "" {
			return fmt.Errorf("same_set: right needs file and path")
		}
		if _, err := c.Resolve(s.Right.File); err != nil {
			return fmt.Errorf("same_set: %w", err)
		}
		switch s.Right.Take {
		case "", "keys", "values":
		default:
			return fmt.Errorf("same_set: take must be keys or values")
		}
	}
	if r.Unique != nil {
		n++
		if !cols[r.Unique.Collection] || len(r.Unique.Fields) == 0 {
			return fmt.Errorf("unique: needs a known collection and fields")
		}
	}
	if n != 1 {
		return errors.New("each rule must have exactly one of ref, same_set, unique")
	}
	return nil
}
