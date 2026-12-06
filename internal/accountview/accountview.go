// Package accountview holds the shapes the console's account screens exchange between the HTTP layer (internal/api) and the
// sign-in of local accounts (internal/localauth), which sees the account store: My account and the Users administration
// (docs/design-local-accounts.md, 5 and 12). Nothing here holds a secret: no hash, no TOTP seed, no passkey key, no link
// token. The only link there ever is, is the one an operation returns to the administrator who made it (Link), once.
package accountview

import (
	"encoding/json"
	"fmt"
	"time"
)

// Actor is the administrator on the console who makes a change: the identity as the session says it, whatever the method
// (local or oidc), and the client address the audit event keeps.
type Actor struct {
	Identity string
	Name     string
	Method   string
	Addr     string
}

// Error is a refusal with the stable code the console words in the person's language. Message is for logs and API clients,
// never for the page.
type Error struct {
	Status  int
	Code    string
	Message string
	// Extra is added to the answer (a rule of the password, a minimum length).
	Extra map[string]any
}

func (e *Error) Error() string { return fmt.Sprintf("%s: %s", e.Code, e.Message) }

// Seen is a time and an address.
type Seen struct {
	Time time.Time `json:"time"`
	Addr string    `json:"addr,omitempty"`
}

// Passkey is a passkey as the holder sees it: its id (for rename and remove), name and age. Never its key.
type Passkey struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Added          time.Time `json:"added"`
	BackupEligible bool      `json:"backupEligible"`
}

// Revocations are the API tokens (by name) and OAuth grants (by id) of an account that are still to be revoked. All says
// that "everything the account owns when it is applied" is pending (the marker of 5.11), beyond the names and ids listed.
type Revocations struct {
	Tokens []string `json:"tokens"`
	Grants []string `json:"grants"`
	All    bool     `json:"all,omitempty"`
}

// Empty says nothing is pending.
func (r Revocations) Empty() bool { return len(r.Tokens) == 0 && len(r.Grants) == 0 && !r.All }

// Pending is the invite or reset waiting for its link. The token is not here.
type Pending struct {
	Kind    string    `json:"kind"` // invite | reset
	Scope   string    `json:"scope,omitempty"`
	Expires time.Time `json:"expires"`
	// Expired says the link's time has passed.
	Expired bool `json:"expired"`
	// Issued says a link exists: a reset made by the offline command line has none until recover issues one.
	Issued bool `json:"issued"`
	// Held says the link is open in a browser now (5.2).
	Held      bool      `json:"held"`
	HeldUntil time.Time `json:"heldUntil,omitzero"`
	By        string    `json:"by,omitempty"`
}

// Row is one local account in the Users list.
type Row struct {
	Username string `json:"username"`
	Name     string `json:"name,omitempty"`
	// State is the account's state (invited, active, restricted, passkey_only, reset_pending, disabled, removed).
	State string `json:"state"`
	// Role is what auth.roles gives local:<username> by name or local:*, whatever the state ("" = none): admin, editor, viewer.
	Role string `json:"role"`
	// RoleEntry says the role comes from an entry that names this account (local:<username>), not only from local:*.
	RoleEntry bool      `json:"roleEntry"`
	Created   time.Time `json:"created"`
	CreatedBy string    `json:"createdBy,omitempty"`
	LastLogin *Seen     `json:"lastLogin,omitempty"`
	// HasPassword, TOTP and Passkeys say which second factors exist: never their secrets.
	HasPassword bool `json:"hasPassword"`
	TOTP        bool `json:"totp"`
	Passkeys    int  `json:"passkeys"`
	// Locked says a lock of scope account is running; TOTPLocked that the day's limit of wrong codes is spent.
	Locked      bool        `json:"locked"`
	LockedUntil time.Time   `json:"lockedUntil,omitzero"`
	TOTPLocked  bool        `json:"totpLocked"`
	Pending     *Pending    `json:"pending,omitempty"`
	Revocations Revocations `json:"revocations"`
	Notices     int         `json:"notices"`
	Self        bool        `json:"self"`
}

// List is the Users screen's local accounts.
type List struct {
	Accounts []Row `json:"accounts"`
	// Evidence are the files a start set aside as evidence (4.3 step 7).
	Evidence []string `json:"evidence"`
	// SSO says single sign-on is configured; SSOOnly that sso_only is in force.
	SSO     bool `json:"sso"`
	SSOOnly bool `json:"ssoOnly"`
	// Roles are the roles an invite can give, and whether the role can be saved now.
	CanAssignRole bool `json:"canAssignRole"`
	// InviteTTL and ResetTTL are what the next link will be good for, in seconds.
	InviteTTL int64 `json:"inviteTtl"`
	ResetTTL  int64 `json:"resetTtl"`
	// MinLength is auth.local.password_min_length.
	MinLength int `json:"minLength"`
	// Revoker says tokens and grants can be listed and revoked now (the server is running with its registry).
	Revoker bool `json:"revoker"`
}

// Link is a link shown once, to the administrator who made it. It is in the answer of the operation and nowhere else: not in
// the list, not in the audit log, not in the logs.
type Link struct {
	Username string    `json:"username"`
	Kind     string    `json:"kind"`
	Scope    string    `json:"scope,omitempty"`
	URL      string    `json:"url"`
	Expires  time.Time `json:"expires"`
}

// Op is an operation on one local account: invite, reset, unlock, disable, enable, remove, end-sessions or revocations.
type Op struct {
	Cmd      string
	Username string
	Name     string // invite
	Scope    string // reset
}

// Result is what an operation did.
type Result struct {
	OK    bool   `json:"ok"`
	Code  string `json:"code,omitempty"`
	Error string `json:"-"`
	// Link is shown once (invite, reset).
	Link *Link `json:"link,omitempty"`
	// Revoked and Pending describe the API tokens and OAuth grants of a disable, remove or reset: how many were revoked now, and
	// whether some are still pending (retried every minute, and by the Retry action).
	Revoked *Revoked `json:"revoked,omitempty"`
	// Account is the row after the operation.
	Account *Row `json:"account,omitempty"`
}

// Revoked is the outcome of a revocation.
type Revoked struct {
	Tokens  int  `json:"tokens"`
	Grants  int  `json:"grants"`
	Pending bool `json:"pending"`
}

// Notice is an administrator's action on the account that the holder has not been shown yet.
type Notice struct {
	Time time.Time `json:"time"`
	// Kind is reset:password, reset:second_factor, reset:all, disabled, enabled or unlocked.
	Kind string `json:"kind"`
	// By says who did it: an identity, or "command line".
	By string `json:"by,omitempty"`
}

// Mine is My account of a local account.
type Mine struct {
	Username    string    `json:"username"`
	Name        string    `json:"name,omitempty"`
	State       string    `json:"state"`
	Created     time.Time `json:"created"`
	HasPassword bool      `json:"hasPassword"`
	// TOTP is when the authenticator was added; absent when there is none.
	TOTP     *time.Time `json:"totp,omitempty"`
	Passkeys []Passkey  `json:"passkeys"`
	// MaxPasskeys is how many an account can hold.
	MaxPasskeys int   `json:"maxPasskeys"`
	MinLength   int   `json:"minLength"`
	LastLogin   *Seen `json:"lastLogin,omitempty"`
	// LastSecondFactorFailure is the last time a second factor was wrong for this account (a warning when it is after the last sign-in).
	LastSecondFactorFailure *Seen   `json:"lastSecondFactorFailure,omitempty"`
	Session                 Session `json:"session"`
	// Warnings are codes the page words: second_factor_failed, restricted, passkey_only, one_factor.
	Warnings []string `json:"warnings"`
	Notices  []Notice `json:"notices"`
	// Tokens and Grants are what "sign out everywhere" can also revoke: the API tokens created by this account (names) and the OAuth
	// grants it approved (ids).
	Tokens []string `json:"tokens"`
	Grants []string `json:"grants"`
	// Revocations are the ones already pending.
	Revocations Revocations `json:"revocations"`
	// SignOutLocksOut says that signing out everywhere from this network would leave only a passkey or an administrator's Unlock to sign the
	// account in (it is restricted or passkey_only, has no passkey, and this network is not known): the page warns before it is confirmed.
	SignOutLocksOut bool `json:"signOutLocksOut"`
}

// Session is what the signed-in session says of itself. Sessions are stateless cookies, so there is no list of the account's other
// sessions: "sign out everywhere" ends them all at once.
type Session struct {
	Issued time.Time `json:"issued"`
	// AuthAt is when the person last fully authenticated (sign-in or re-authentication).
	AuthAt time.Time `json:"authAt"`
	Factor string    `json:"factor"`
	// Recent says AuthAt is within the re-authentication window now; WindowSeconds is that window.
	Recent        bool  `json:"recent"`
	WindowSeconds int64 `json:"windowSeconds"`
}

// TOTPEnrol starts an authenticator enrolment: the sealed token the page sends back with a code, the base32 secret to type in and
// the otpauth URI. The secret is shown once, here.
type TOTPEnrol struct {
	Enrol  string `json:"enrol"`
	Secret string `json:"secret"`
	URI    string `json:"uri"`
}

// PasskeyBegin starts a passkey registration.
type PasskeyBegin struct {
	Ceremony string          `json:"ceremony"`
	Options  json.RawMessage `json:"options"`
}

// Ended is the outcome of "sign out everywhere".
type Ended struct {
	OK      bool     `json:"ok"`
	Revoked *Revoked `json:"revoked,omitempty"`
}
