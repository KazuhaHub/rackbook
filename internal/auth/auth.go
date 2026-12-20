// Package auth identifies the caller and decides what the caller may do. In
// "none" mode every request is accepted (writes are attributed to a configured
// editor); in "cloudflare-access" mode every request must carry a valid
// Cloudflare Access JWT. Either way the result is an Identity in the request
// context, whose Role comes from auth.roles (package roles) evaluated against
// the current config on every request.
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/roles"
)

// Modes.
const (
	ModeNone             = "none"
	ModeCloudflareAccess = "cloudflare-access"
	// ModeOIDC is the built-in login. --auth login is the name the deployment flag gives it
	// (docs/design-local-accounts.md, 2.3) and --auth oidc stays as an alias; both are this mode.
	ModeOIDC = "oidc"
	// ModeLogin is the flag spelling of ModeOIDC; ParseMode turns it into ModeOIDC.
	ModeLogin = "login"
)

// ParseMode turns the value of --auth into a mode: login is the built-in login and oidc is its
// alias. Other values are returned as they are, for New to refuse.
func ParseMode(v string) string {
	if v == ModeLogin {
		return ModeOIDC
	}
	return v
}

// LocalAccounts is what the authenticator asks of the store of local accounts: whether the
// account can hold a session, a token or a grant now. Without one no local identity has a role.
type LocalAccounts interface {
	// LocalActive says whether username is an account that is active, restricted or passkey_only.
	// Disabled, removed, invited and reset_pending accounts are not (design 6).
	LocalActive(username string) bool
}

// SessionAuth supplies identities from login sessions (oidc mode); the
// internal/login package implements it.
type SessionAuth interface {
	// Identify returns the identity of the session cookie of r, without a
	// role. It may set a refreshed cookie on w (w may be nil). A failure wraps
	// ErrUnauthenticated.
	Identify(w http.ResponseWriter, r *http.Request) (*Identity, error)
	// Public reports requests that need no session (login pages, console
	// assets, the login endpoints).
	Public(r *http.Request) bool
	// Reject answers a request without a valid session: 401 login_required
	// for API clients, a redirect to the login page for the console.
	Reject(w http.ResponseWriter, r *http.Request, err error)
	// NoRole answers a request whose identity has no role.
	NoRole(w http.ResponseWriter, r *http.Request, id *Identity)
}

// CanonicalPath returns the decoded request path and whether it is canonical:
// it contains no encoded dots, slashes or backslashes, and path.Clean leaves it
// unchanged (no "..", "." or empty segments). Decisions that exempt a path from
// authentication must use it and treat a non-canonical path as not exempt.
func CanonicalPath(r *http.Request) (string, bool) {
	raw := strings.ToLower(r.URL.EscapedPath())
	if strings.Contains(raw, "%2e") || strings.Contains(raw, "%2f") || strings.Contains(raw, "%5c") {
		return r.URL.Path, false
	}
	p := r.URL.Path
	if strings.Contains(p, `\`) {
		return p, false
	}
	c := path.Clean(p)
	if c != p && c+"/" != p {
		return p, false
	}
	return p, true
}

// Config selects and configures the authentication mode.
type Config struct {
	Mode     string
	Team     string   // cloudflare-access: team name (<team>.cloudflareaccess.com)
	Audience string   // cloudflare-access: Application Audience (AUD) tag
	Editor   string   // none: attribute writes to "Name <email>"
	Editors  []string // extra editor entries (--editors); auth.editors from the config is added

	// Config returns the current config. It is called on every request, so a
	// reload shows up at once. Nil = no auth.roles (v0.1 behaviour), with
	// Editors as the only allow-list.
	Config func() *config.Config

	// Degraded reports that the latest config failed to load. Roles then come
	// from the last good config, but nobody may do more than read: writes and
	// admin actions fail closed until the config loads again.
	Degraded func() bool

	// InfraState, in the one-list form of /infra (--infra-dir), is one consistent look at the
	// configuration for InfraVia: the config in force, why the latest rackbook.yml does not load ("" =
	// it loads) and, while it does not, what auth.roles.admin and auth.auditors of the file on disk say
	// (read on their own). All three come from one reload. When nil, InfraVia uses Config and
	// Degraded, and a degraded configuration admits nobody.
	InfraState func() (cfg *config.Config, problem string, lists *config.FileInfraLists)

	// Sessions is required in oidc mode.
	Sessions SessionAuth

	// Local is the store of local accounts, nil when there are none (no state key). A local identity
	// has a role only while it says the account is active.
	Local LocalAccounts

	// JWKSURL and Issuer override the values derived from Team. They exist
	// for tests and self-hosted setups.
	JWKSURL string
	Issuer  string
}

// Authenticator verifies requests and evaluates roles.
type Authenticator struct {
	cfg      Config
	verifier *oidc.IDTokenVerifier
	fixed    *Identity // none mode with an editor
	cached   atomic.Pointer[cachedPolicy]
	bearer   atomic.Pointer[bearerHolder]
}

type bearerHolder struct{ b BearerAuthenticator }

// BearerAuthenticator authenticates "Authorization: Bearer" credentials that
// the built-in modes do not know: Rackbook API tokens and MCPHub access tokens.
// It is consulted before the mode's own authentication, in every mode.
type BearerAuthenticator interface {
	// AuthenticateBearer returns (nil, nil) when the request carries no
	// credential it handles on this path (the mode's own authentication then
	// applies), an identity whose Role it has set with Evaluate or EvaluateSubject, or a
	// *RequestError when a credential was presented and is wrong.
	AuthenticateBearer(r *http.Request) (*Identity, error)
	// Challenge is the WWW-Authenticate value to send with a 401 on this
	// request, or "".
	Challenge(r *http.Request) string
}

// SetBearer installs the bearer authenticator.
func (a *Authenticator) SetBearer(b BearerAuthenticator) { a.bearer.Store(&bearerHolder{b}) }

func (a *Authenticator) bearerAuth() BearerAuthenticator {
	if h := a.bearer.Load(); h != nil {
		return h.b
	}
	return nil
}

// RequestError is an authentication failure with its own HTTP answer.
type RequestError struct {
	Status     int    // 401 when zero
	Code       string // JSON error code; "unauthorized" when empty
	Msg        string
	Challenge  string // WWW-Authenticate value
	RetryAfter int    // seconds, for 429
}

func (e *RequestError) Error() string { return e.Msg }

type cachedPolicy struct {
	cfg    *config.Config
	policy *roles.Policy
}

// New validates cfg and prepares verification. ctx bounds the lifetime of the
// background JWKS refresh.
func New(ctx context.Context, cfg Config) (*Authenticator, error) {
	if cfg.Mode == "" {
		cfg.Mode = ModeNone
	}
	cfg.Mode = ParseMode(cfg.Mode)
	a := &Authenticator{cfg: cfg}
	if _, err := roles.Compile(nil, roles.Options{}, cfg.Editors...); err != nil {
		return nil, err
	}
	switch cfg.Mode {
	case ModeNone:
		if cfg.Editor != "" {
			addr, err := mail.ParseAddress(cfg.Editor)
			if err != nil {
				return nil, fmt.Errorf("--editor %q: want \"Name <email>\": %w", cfg.Editor, err)
			}
			name := addr.Name
			if name == "" {
				name = strings.SplitN(addr.Address, "@", 2)[0]
			}
			a.fixed = &Identity{ID: roles.FoldASCII(addr.Address), Email: addr.Address, Name: name, Method: MethodNone}
		}
	case ModeCloudflareAccess:
		issuer, jwks := cfg.Issuer, cfg.JWKSURL
		if issuer == "" || jwks == "" {
			if cfg.Team == "" {
				return nil, errors.New("--auth cloudflare-access needs --cf-team")
			}
			issuer = "https://" + cfg.Team + ".cloudflareaccess.com"
			jwks = issuer + "/cdn-cgi/access/certs"
		}
		if cfg.Audience == "" {
			return nil, errors.New("--auth cloudflare-access needs --cf-aud")
		}
		keys := oidc.NewRemoteKeySet(ctx, jwks)
		a.verifier = oidc.NewVerifier(issuer, keys, &oidc.Config{ClientID: cfg.Audience, SupportedSigningAlgs: []string{"RS256"}})
	case ModeOIDC:
		if cfg.Sessions == nil {
			return nil, errors.New("--auth oidc needs a session provider")
		}
	default:
		return nil, fmt.Errorf("unknown auth mode %q (want none, cloudflare-access or login)", cfg.Mode)
	}
	return a, nil
}

// Policy returns the role policy for the current config. It is recompiled
// only when the config object changes (after a reload).
func (a *Authenticator) Policy() *roles.Policy {
	var cur *config.Config
	if a.cfg.Config != nil {
		cur = a.cfg.Config()
	}
	return a.policyOf(cur)
}

// policyOf is the policy of the config cur (cached by the config's identity).
func (a *Authenticator) policyOf(cur *config.Config) *roles.Policy {
	if c := a.cached.Load(); c != nil && c.cfg == cur {
		return c.policy
	}
	var spec *roles.Spec
	var auditors []string
	if cur != nil {
		spec, auditors = cur.Auth.Roles, cur.Auth.Auditors
	}
	p, err := a.compile(cur, spec, auditors)
	if err != nil { // config.Load validates, so this is a defensive fallback: deny
		p, _ = roles.Compile(&roles.Spec{}, roles.Options{})
	}
	a.cached.Store(&cachedPolicy{cfg: cur, policy: p})
	return p
}

// compile builds a policy from spec and auditors with everything else of the
// current config (the legacy editors lists and the matching options), so the
// policy the server runs and one it is asked about are made the same way.
func (a *Authenticator) compile(cur *config.Config, spec *roles.Spec, auditors []string) (*roles.Policy, error) {
	editors := append([]string{}, a.cfg.Editors...)
	var opt roles.Options
	if cur != nil {
		editors = append(editors, cur.Auth.Editors...)
		opt.MCPMatchEmail = cur.Auth.MCP.MatchEmail
	}
	return roles.CompileAuditors(spec, auditors, opt, editors...)
}

// Capabilities is what one subject has under a role policy.
type Capabilities struct {
	Role    roles.Role
	Auditor bool
	// RoleFrom and AuditorFrom say which kinds of entry grant them (roles.SourceIdentity and so on).
	RoleFrom, AuditorFrom []string
	// ByIdentity is the role and the auditor capability that remain when only
	// entries that name the identity count: what an API token of the subject, a
	// session past auth.session.claims_absolute and a built-in OAuth grant past it
	// are evaluated by.
	ByIdentity     roles.Role
	AuditorByIdent bool
}

// CapabilitiesUnder evaluates s as if auth.roles were spec and auth.auditors were
// auditors, everything else being as cur has it (the config the caller is working
// with: the authenticator's own config is not read, because the caller may hold the
// store's lock, which reading it takes). It changes nothing. The viewer floor of an auditor applies, as in Evaluate. It is how the
// role editor tells an administrator what they would be after a change.
func (a *Authenticator) CapabilitiesUnder(cur *config.Config, spec *roles.Spec, auditors []string, s roles.Subject) (Capabilities, error) {
	p, err := a.compile(cur, spec, auditors)
	if err != nil {
		return Capabilities{}, err
	}
	eval := func(s roles.Subject) (roles.Role, bool) {
		s.ID = roles.FoldASCII(s.ID)
		r, aud := a.policyRole(p, s)
		if aud && r < roles.Viewer {
			r = roles.Viewer
		}
		return r, aud
	}
	var c Capabilities
	c.Role, c.Auditor = eval(s)
	c.ByIdentity, c.AuditorByIdent = eval(s.WithoutClaims())
	c.RoleFrom, c.AuditorFrom = a.policySources(p, s)
	return c, nil
}

// Evaluate sets id.Role from the current auth.roles. An anonymous identity
// (auth none without --editor: there is nobody to authenticate) never ends up
// below viewer, so a local server stays readable.
func (a *Authenticator) Evaluate(id *Identity) *Identity {
	return a.EvaluateSubject(id, id.Subject())
}

// RoleFor is the role auth.roles grants to a plain identity string (an e-mail
// or UPN), as it is now. It is how an API token's creator is evaluated.
func (a *Authenticator) RoleFor(identity string) roles.Role {
	return a.RoleForVia(identity, MethodNone)
}

// RoleForVia is RoleFor for an identity that logged in with method (so a
// subject identity oidc:<sub> finds its role entry). It includes the viewer
// floor of an auditor, as the identity's own evaluation does.
func (a *Authenticator) RoleForVia(identity, method string) roles.Role {
	r, _ := a.CapabilitiesForVia(identity, method)
	return r
}

// CapabilitiesForVia is the role and the auditor capability that an identity
// string has now, evaluated like RoleForVia. It is how a token's creator is
// evaluated, so a token carries the capability only while its creator is on
// auth.auditors.
func (a *Authenticator) CapabilitiesForVia(identity, method string) (roles.Role, bool) {
	id := roles.FoldASCII(identity)
	// No groups and no app roles: a creator is evaluated by identity alone.
	return a.evaluate(roles.Subject{ID: id, Email: emailOf(id), Method: method})
}

func emailOf(id string) string {
	if strings.Contains(id, "@") {
		return id
	}
	return ""
}

// evaluate is the one place that computes the role and the auditor capability
// of a subject. An auditor never ends up below viewer (the viewer floor); one
// who has a role keeps it. A degraded config (the latest one failed to load)
// limits the role to viewer, so nothing here can write.
func (a *Authenticator) evaluate(s roles.Subject) (roles.Role, bool) {
	r, auditor := a.policyRole(a.Policy(), s)
	if auditor && r < roles.Viewer {
		r = roles.Viewer
	}
	if a.cfg.Degraded != nil && a.cfg.Degraded() {
		r = roles.Lower(r, roles.Viewer)
	}
	return r, auditor
}

// policyRole is the one check of every path (sessions, API tokens, OAuth grants and access
// tokens, the role editor): p.Evaluate and p.IsAuditor of s, except that a local identity has
// nothing unless it is one. For any subject whose ID starts with local: the role is none and the
// auditor capability is absent, unless the method is local and the store says the account is
// active, restricted or passkey_only. A look-alike from another method (an OIDC user called
// local:alice, an OAuth subject, a token whose creator was recorded under another method)
// matches no local: entry anyway and is stopped here for the entries that match everyone.
// A subject of method local whose ID is not local:<username> is stopped too.
func (a *Authenticator) policyRole(p *roles.Policy, s roles.Subject) (roles.Role, bool) {
	s.ID = roles.FoldASCII(s.ID)
	if strings.HasPrefix(s.ID, roles.LocalPrefix) || s.Method == MethodLocal {
		name, ok := roles.LocalUsername(s.ID)
		if !ok || s.Method != MethodLocal || a.cfg.Local == nil || !a.cfg.Local.LocalActive(name) {
			return roles.None, false
		}
	}
	return p.Evaluate(s), p.IsAuditor(s)
}

// policySources is p.Sources(s) behind the same live gate as policyRole: a local identity that has no
// role because its account is not live shows no source either.
func (a *Authenticator) policySources(p *roles.Policy, s roles.Subject) (role, auditor []string) {
	if r, aud := a.policyRole(p, s); r == roles.None && !aud && (strings.HasPrefix(roles.FoldASCII(s.ID), roles.LocalPrefix) || s.Method == MethodLocal) {
		return nil, nil
	}
	return p.Sources(s)
}

// InfraVia is how id is an infra administrator and how an infra auditor when /infra is open to the
// admin role of auth.roles and to auth.auditors (the one-list form of InfraAccess), as the
// configuration says it now: it evaluates the person afresh on every call, so once the configuration reloads (a pull, or the next request on a server without Git) a person taken
// out of the list has no access. Only a person's own session counts (single
// sign-on, passkey, local account); an API token, an MCP or OAuth grant, MCPHub and a Cloudflare
// Access identity never do, whatever role they have. The value says which kind of entry grants it:
// InfraViaIdentity, InfraViaGroup or InfraViaAppRole. While the configuration does not
// load, a person counts only if both the last good lists and the lists of the file now name them (infraCaps).
func (a *Authenticator) InfraVia(id *Identity) (admin, auditor string) {
	if !infraPerson(id) {
		return "", ""
	}
	s := id.Subject()
	if id.Method == MethodLocal && id.NoSecondFactor {
		// a local account with no second factor is not an infra administrator or auditor at all
		return "", ""
	}
	role, aud, roleFrom, audFrom := a.infraCaps(s)
	if role >= roles.Admin {
		admin = infraViaOf(roleFrom)
	}
	if aud {
		auditor = infraViaOf(audFrom)
	}
	return admin, auditor
}

// infraCaps is the role and the auditor capability of s for /infra, with the kinds of entry that grant
// them. Normally that is the policy in force. While the latest rackbook.yml does not load (the policy
// is then the last good one) a person counts only if the last good lists AND the lists of the file as
// it is now both name them (the intersection): a person taken out of the broken file is out at once, and
// one put into it who was not in the last good config gets nothing. The current lists are read on their
// own (config.ReadInfraLists, kept by the store at each reload); an entry that is not exact
// (roles.CheckExact) matches nobody, and a list that cannot be read at all leaves nobody. Reading /infra
// and the console is what this allows; the writes stay off while the config does not load.
func (a *Authenticator) infraCaps(s roles.Subject) (role roles.Role, aud bool, roleFrom, audFrom []string) {
	var cur *config.Config
	var degraded bool
	var fl *config.FileInfraLists
	if a.cfg.InfraState != nil {
		var problem string
		cur, problem, fl = a.cfg.InfraState() // one reload, one look
		degraded = problem != ""
	} else {
		if a.cfg.Config != nil {
			cur = a.cfg.Config()
		}
		degraded = a.cfg.Degraded != nil && a.cfg.Degraded()
	}
	p := a.policyOf(cur)
	role, aud = a.policyRole(p, s)
	roleFrom, audFrom = a.policySources(p, s)
	if !degraded {
		return role, aud, roleFrom, audFrom
	}
	if fl == nil || cur == nil {
		return roles.None, false, nil, nil
	}
	entra := config.IsEntraIssuer(cur.Auth.Login.OIDC.Issuer)
	exact := func(where string, in []string) []string {
		var out []string
		for _, e := range in {
			if roles.CheckExact(where, []string{e}, entra) == nil {
				out = append(out, e)
			}
		}
		return out
	}
	var spec roles.Spec
	var auditors []string
	if fl.AdminOK {
		spec.Admin = exact("auth.roles.admin", fl.Admin)
	}
	if fl.AuditorsOK {
		auditors = exact("auth.auditors", fl.Auditors)
	}
	now, err := roles.CompileAuditors(&spec, auditors, roles.Options{MCPMatchEmail: cur.Auth.MCP.MatchEmail})
	if err != nil {
		return roles.None, false, nil, nil
	}
	nowRole, nowAud := a.policyRole(now, s)
	nowRoleFrom, nowAudFrom := a.policySources(now, s)
	if !fl.AdminOK || nowRole < roles.Admin {
		role, roleFrom = roles.None, nil
	} else {
		roleFrom = weakerSources(roleFrom, nowRoleFrom)
	}
	if !fl.AuditorsOK || !nowAud {
		aud, audFrom = false, nil
	} else {
		audFrom = weakerSources(audFrom, nowAudFrom)
	}
	return role, aud, roleFrom, audFrom
}

// weakerSources is the kinds of entry both lists have for the person: only a kind present in both
// is how they are admitted while the file does not load (so the recorded way is one the current file also
// names). When no kind is shared, the current file's kinds are used.
func weakerSources(last, current []string) []string {
	var both []string
	for _, k := range last {
		if slices.Contains(current, k) {
			both = append(both, k)
		}
	}
	if len(both) > 0 {
		return both
	}
	return current
}

// infraPerson says id is a person's own session: single sign-on, passkey or local account, never a credential.
func infraPerson(id *Identity) bool {
	if id == nil || id.ID == "" || id.Token != "" || id.Via != "" {
		return false
	}
	switch id.Method {
	case MethodOIDC, MethodPasskey, MethodLocal:
		return true
	}
	return false
}

// InfraNoSecondFactor says id is a local account without a second factor that the admin list or auth.auditors would
// otherwise make an infra administrator or auditor (see InfraVia): the console tells the person why they are refused.
func (a *Authenticator) InfraNoSecondFactor(id *Identity) bool {
	if !infraPerson(id) || id.Method != MethodLocal || !id.NoSecondFactor {
		return false
	}
	role, aud, _, _ := a.infraCaps(id.Subject())
	return role >= roles.Admin || aud
}

// InfraGroupEntries says the admin list of auth.roles or auth.auditors holds a group: entry, so that a sign-in whose
// group list was cut off may have lost a membership that mattered.
func (a *Authenticator) InfraGroupEntries() bool {
	if a.cfg.Config == nil {
		return false
	}
	c := a.cfg.Config()
	if c == nil {
		return false
	}
	lists := [][]string{c.Auth.Auditors}
	if c.Auth.Roles != nil {
		lists = append(lists, c.Auth.Roles.Admin)
	}
	for _, l := range lists {
		for _, e := range l {
			if info, err := roles.Describe(e); err == nil && info.Kind == roles.KindGroup {
				return true
			}
		}
	}
	return false
}

// infraViaOf names the kind of entry that grants a capability: a named identity outranks a group,
// which outranks an app role.
func infraViaOf(sources []string) string {
	switch {
	case slices.Contains(sources, roles.SourceIdentity):
		return InfraViaIdentity
	case slices.Contains(sources, roles.SourceGroup):
		return InfraViaGroup
	case slices.Contains(sources, roles.SourceAppRole):
		return InfraViaAppRole
	}
	return ""
}

// fromClaims says the role or the auditor capability of s, as evaluated, depends
// on its groups or app roles: evaluated by identity alone, the role would be lower
// or the capability would be absent. A role an identity entry also grants is not
// from claims, even when a group entry matches too.
func (a *Authenticator) fromClaims(s roles.Subject, role roles.Role, auditor bool) bool {
	if len(s.Groups) == 0 && len(s.AppRoles) == 0 {
		return false
	}
	r, aud := a.evaluate(s.WithoutClaims())
	return role > r || (auditor && !aud)
}

// Sources says which kinds of role entry (roles.SourceIdentity, SourceGroup,
// SourceAppRole) grant id its role and its auditor capability now. The account
// page shows it as "Role from".
func (a *Authenticator) Sources(id *Identity) (role, auditor []string) {
	return a.policySources(a.Policy(), id.Subject())
}

// Generation identifies the role policy now in force. It changes when a config
// reload brings a new auth block (even an equal one), so a caller that has
// already looked at a person for one generation need not do it again.
func (a *Authenticator) Generation() any { return a.Policy() }

// Mode is how the server authenticates (ModeNone, ModeOIDC, and so on).
func (a *Authenticator) Mode() string { return a.cfg.Mode }

// Degraded reports that the latest rackbook.yml failed to load: roles then come
// from the last good config, capped at viewer.
func (a *Authenticator) Degraded() bool { return a.cfg.Degraded != nil && a.cfg.Degraded() }

// EvaluateSubject is Evaluate with the role and the auditor capability looked
// up for s instead of for the identity itself (a token takes its creator's).
func (a *Authenticator) EvaluateSubject(id *Identity, s roles.Subject) *Identity {
	id.Role, id.Auditor = a.evaluate(s)
	id.FromClaims = a.fromClaims(s, id.Role, id.Auditor)
	if id.Anonymous() && id.Method == MethodNone && id.Role == roles.None {
		id.Role = roles.Viewer
	}
	return id
}

// ErrUnauthenticated is returned when no valid credential is present.
var ErrUnauthenticated = errors.New("authentication required")

// Authenticate identifies the caller of r and evaluates its role. In none
// mode it returns the configured editor, or an anonymous identity.
func (a *Authenticator) Authenticate(r *http.Request) (*Identity, error) {
	return a.authenticate(nil, r)
}

func (a *Authenticator) authenticate(w http.ResponseWriter, r *http.Request) (*Identity, error) {
	if b := a.bearerAuth(); b != nil {
		id, err := b.AuthenticateBearer(r)
		if err != nil {
			return nil, err
		}
		if id != nil {
			return id, nil
		}
	}
	if a.cfg.Mode == ModeOIDC {
		id, err := a.cfg.Sessions.Identify(w, r)
		if err != nil {
			return nil, err
		}
		return a.Evaluate(id), nil
	}
	if a.cfg.Mode == ModeNone {
		id := &Identity{Method: MethodNone}
		if a.fixed != nil {
			c := *a.fixed
			id = &c
		}
		return a.Evaluate(id), nil
	}
	raw := r.Header.Get("Cf-Access-Jwt-Assertion")
	if raw == "" {
		if c, err := r.Cookie("CF_Authorization"); err == nil {
			raw = c.Value
		}
	}
	if raw == "" {
		return nil, fmt.Errorf("%w: missing Cloudflare Access token", ErrUnauthenticated)
	}
	tok, err := a.verifier.Verify(r.Context(), raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnauthenticated, err)
	}
	var claims struct {
		Email      string `json:"email"`
		CommonName string `json:"common_name"`
		Name       string `json:"name"`
	}
	if err := tok.Claims(&claims); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnauthenticated, err)
	}
	identity := claims.Email
	if identity == "" {
		identity = claims.CommonName // Access service token
	}
	if identity == "" {
		return nil, fmt.Errorf("%w: token has neither email nor common_name", ErrUnauthenticated)
	}
	name := claims.Name
	if name == "" {
		name = strings.SplitN(identity, "@", 2)[0]
	}
	id := &Identity{ID: roles.FoldASCII(identity), Name: name, Email: claims.Email, Method: MethodCloudflareAccess}
	return a.Evaluate(id), nil
}

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "message": msg})
}

// Middleware rejects unauthenticated requests with 401, identities without a
// role with 403 "no_role", and stores the Identity in the context otherwise.
func (a *Authenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.cfg.Sessions != nil && a.cfg.Sessions.Public(r) {
			next.ServeHTTP(w, r)
			return
		}
		id, err := a.authenticate(w, r)
		if err != nil {
			var re *RequestError
			status, code := http.StatusUnauthorized, "unauthorized"
			challenge := ""
			if b := a.bearerAuth(); b != nil {
				challenge = b.Challenge(r)
			}
			if errors.As(err, &re) {
				if re.Status != 0 {
					status = re.Status
				}
				if re.Code != "" {
					code = re.Code
				}
				if re.Challenge != "" {
					challenge = re.Challenge
				}
				if re.RetryAfter > 0 {
					w.Header().Set("Retry-After", strconv.Itoa(re.RetryAfter))
				}
			} else if a.cfg.Sessions != nil && challenge == "" {
				// A missing or bad session: the login flow answers (a redirect for
				// the console, 401 login_required for API clients). Paths that
				// carry an OAuth challenge (/mcp) are answered with it instead,
				// never with a redirect.
				a.cfg.Sessions.Reject(w, r, err)
				return
			}
			if challenge != "" && status == http.StatusUnauthorized {
				w.Header().Set("WWW-Authenticate", challenge)
			}
			writeJSONError(w, status, code, err.Error())
			return
		}
		if id.EffectiveRole() == roles.None {
			if id.Method == MethodMCPHub || id.Method == MethodOAuth || id.Method == MethodToken {
				// A valid credential that grants nothing here: RFC 6750 insufficient_scope.
				w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_scope"`)
			} else if a.cfg.Sessions != nil {
				a.cfg.Sessions.NoRole(w, r, id)
				return
			}
			writeJSONError(w, http.StatusForbidden, "no_role", "you are not allowed to use this ledger")
			return
		}
		next.ServeHTTP(w, r.WithContext(WithIdentity(r.Context(), id)))
	})
}
