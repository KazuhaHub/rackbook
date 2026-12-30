package auth

import (
	"context"
	"time"

	"github.com/kazuhahub/rackbook/internal/roles"
)

// Authentication methods, as reported in Identity.Method and /api/meta
// user.authMethod.
const (
	MethodNone             = "none"
	MethodCloudflareAccess = "cloudflare-access"
	MethodOIDC             = "oidc"
	MethodPasskey          = "passkey"
	// MethodLocal is a local account (docs/design-local-accounts.md). Its identity is local:<username>.
	MethodLocal  = roles.MethodLocal
	MethodMCPHub = "mcphub"
	MethodOAuth  = "oauth" // access token of another trusted OAuth issuer
	MethodToken  = "token"
	// MethodCLI marks commits made by the rackbook command line.
	MethodCLI = "cli"
	// MethodSystem marks what Rackbook does by itself, with no person behind it: the daily
	// audit anchor's commit. No sign-in produces it.
	MethodSystem = "system"
)

// AnchorIdentity is the ID of that commit's identity. No sign-in may produce it: the OIDC and
// MCP paths refuse it as an identity.
const AnchorIdentity = "rackbook-audit-anchor"

// ModulePrefix starts the ID of a module's host credential (module:<name>). No
// sign-in may produce such an ID: the OIDC and MCP paths refuse it.
const ModulePrefix = "module:"

// Identity is an authenticated caller. Authenticators build one per request
// and finish it with Authenticator.Evaluate, which sets Role from the config
// as it is now (a config reload on pull takes effect on the next request).
type Identity struct {
	ID     string // lowercased identity string: e-mail, UPN, MCPHub username, token name
	Name   string // display name
	Email  string // may be empty (MCPHub usernames, tokens)
	Method string // one of the Method constants
	Client string // e.g. the MCPHub OAuth client_id
	Issuer string // method oauth: alias of the trusted issuer
	// Groups and AppRoles are the ID token's groups and roles claims of an OIDC
	// login, bounded as the session cookie keeps them. They feed the group: and
	// app-role: entries of auth.roles and auth.auditors.
	Groups   []string
	AppRoles []string
	// FromClaims says the role or the auditor capability this identity has now
	// depends on those claims: it would be lower, or absent, if only entries
	// that name the identity matched. Set by Authenticator.Evaluate.
	FromClaims bool

	// Grant is the built-in OAuth grant this request used; empty for everything else.
	Grant string

	// OIDC sessions only: the issuer and client ID the login was made under
	// (the values of the running server at that moment) and when the person
	// last signed in. /infra checks them against its own pinned values.
	OIDCIssuer string
	OIDCClient string
	// OIDCClaim is the claim the identity was taken from ("sub" for a subject
	// identity) and OIDCTenant the ID token's tid, as the login established them.
	OIDCClaim  string
	OIDCTenant string
	OIDCAt     time.Time
	// FreshAt is when the person last proved who they are anew, whatever the method, for FreshSignIn: for single sign-on the
	// provider's auth_time (of a sign-in forced to ask again, or of an ordinary one when the ID token carries a sane auth_time;
	// zero when it does not), for a passkey session the last assertion with user verification, for a local account the last
	// password and second factor.
	FreshAt time.Time
	// NoSecondFactor says this is a local account that has no second factor (no authenticator and no passkey). Such an
	// account is never fresh, so it cannot do what needs a fresh sign-in. Set by the session service.
	NoSecondFactor bool

	// InfraVia is how this person is an infra administrator (InfraVia* constants), set
	// by the infra gates on the copy of the identity they hand to an edit, so that the
	// audit trail of the edit says it. Empty everywhere else.
	InfraVia string

	// Scopes are the OAuth scopes (or token scopes) the credential carries;
	// ScopeLimited says the credential can be narrower than the user's role,
	// in which case Narrow decides how.
	Scopes       []string
	ScopeLimited bool

	// Role is the role granted by auth.roles. Do not use it for access
	// decisions; use EffectiveRole, Can or the package-level Can.
	Role roles.Role

	// Auditor is the auditor capability (auth.auditors), evaluated for the same
	// subject as Role. It is not a role. Do not use it for access decisions;
	// use IsAuditor, which also honours scope narrowing.
	Auditor bool

	// Narrow lowers the role for this credential. It receives Role and
	// returns the role the credential may use; a result higher than the
	// input is ignored, so a scope can never widen a role.
	Narrow func(roles.Role) roles.Role

	// Via names the channel in the Edited-via trailer instead of the product
	// name ("mcp" for requests to /mcp). Empty = the product name.
	Via string
	// Token is the name of the Rackbook API token the request used ("" =
	// none). The identity is then the token's creator.
	Token string
	// Module is the module whose host credential made the request; empty for
	// everything else.
	Module string
	// Allow narrows writes to certain collections and actions (an API token's
	// collections/actions). action is create, update or delete. Nil = no
	// narrowing beyond the role.
	Allow func(action, collection string) bool
	// DirectPush says the credential may push create and update straight to the
	// tracked branch (a token granted write_mode push by a current admin).
	DirectPush bool
}

// Write actions as passed to Permits.
const (
	ActCreate = "create"
	ActUpdate = "update"
	ActDelete = "delete"
)

// Permits reports whether the credential's own narrowing (not the role) lets
// it perform action on collection.
func (i *Identity) Permits(action, collection string) bool {
	return i != nil && (i.Allow == nil || i.Allow(action, collection))
}

// EffectiveRole is Role after scope narrowing.
func (i *Identity) EffectiveRole() roles.Role {
	if i == nil {
		return roles.None
	}
	r := i.Role
	if i.Narrow != nil {
		r = roles.Lower(r, i.Narrow(r))
	}
	return r
}

// Can reports whether the identity may perform a. A nil identity may not.
func (i *Identity) Can(a roles.Action) bool { return i.EffectiveRole().Allows(a) }

// IsAuditor reports whether the credential carries the auditor capability: the
// subject is on auth.auditors and the credential may read at all (a scope that
// narrows the role to nothing takes the capability with it). An admin is an
// auditor only when listed. The capability adds reading the audit areas; it
// never allows a write.
func (i *Identity) IsAuditor() bool {
	return i != nil && i.Auditor && i.EffectiveRole() >= roles.Viewer
}

// IDOrEmpty is the identity's ID, or "" for a nil identity.
func (i *Identity) IDOrEmpty() string {
	if i == nil {
		return ""
	}
	return i.ID
}

// Anonymous reports an identity without an ID (auth none, no --editor).
func (i *Identity) Anonymous() bool { return i == nil || i.ID == "" }

// Subject is the view of the identity that roles are matched against.
func (i *Identity) Subject() roles.Subject {
	return roles.Subject{ID: roles.FoldASCII(i.ID), Email: i.Email, Method: i.Method, Issuer: i.Issuer, Groups: i.Groups, AppRoles: i.AppRoles}
}

type ctxKey struct{}

// WithIdentity stores id in ctx.
func WithIdentity(ctx context.Context, id *Identity) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

// FromContext returns the identity stored by the middleware, or nil.
func FromContext(ctx context.Context) *Identity {
	id, _ := ctx.Value(ctxKey{}).(*Identity)
	return id
}

// Can reports whether the identity in ctx may perform a. Without an identity
// in the context nothing is allowed.
func Can(ctx context.Context, a roles.Action) bool { return FromContext(ctx).Can(a) }

// IsAuditor reports whether the identity in ctx carries the auditor capability.
func IsAuditor(ctx context.Context) bool { return FromContext(ctx).IsAuditor() }
