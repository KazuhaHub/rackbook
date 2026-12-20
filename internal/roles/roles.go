// Package roles maps an identity to one of three roles (admin, editor,
// viewer) from the auth.roles block of rackbook.yml.
//
//	auth:
//	  roles:
//	    admin:  [owner@example.com]
//	    editor: ["*@example.com", "mcphub:alice"]
//	    viewer: ["*"]
//
// Entries are matched case-insensitively, folding ASCII letters only: a
// look-alike such as the Kelvin sign (U+212A) is not a "k". The one exception
// is app-role:<value>, which is exact and case-sensitive, because app role
// values are (Entra, Keycloak and Authentik treat "Rackbook.Admin" and
// "rackbook.admin" as two roles); the "app-role:" prefix itself is not.
//
//	user@example.com   exact identity (or e-mail)
//	*@example.com      any identity or e-mail in that domain
//	mcphub:<username>  an MCPHub user (only for Method "mcphub")
//	mcphub:*           any MCPHub user
//	oauth:<alias>:<user>  a user of the OAuth issuer auth.mcp.trusted_issuers[].alias
//	oauth:<alias>:*    any user of that issuer
//	group:<id>         a group the identity carries (Subject.Groups)
//	app-role:<value>   an app role the identity carries (Subject.AppRoles)
//	local:<username>   a local account (only for Method "local")
//	local:*            any local account
//	*                  anyone authenticated
//
// Which entries can match depends on how the identity was authenticated.
// A browser login named by its subject (auth.oidc.identity: subject) has the
// identity oidc:<sub> and matches only oidc:<sub> entries.
//
// Identities from oidc, passkey, cloudflare-access, none and cli match every
// kind except mcphub: and local:. A local identity (Method "local", ID
// local:<username>) matches local: entries only: not *, not *@domain, not an
// exact entry; and no other method matches a local: entry, so an OIDC identity
// that happens to be called local:x matches none (docs/design-local-accounts.md,
// section 7). Whether the account exists and may sign in is the authenticator's
// question (auth.policyRole), not the matcher's. MCPHub identities match only mcphub: entries, and the
// exact and *@domain entries as well when the token carries a verified e-mail
// address (email_verified, or an issuer with emails_verified) and
// Options.MCPMatchEmail (auth.mcp.match_email) is on. Identities
// from another OAuth issuer (method "oauth") match only oauth:<alias>:<user>
// entries, and the same e-mail entries under the same option. Token
// identities match nothing: they take their creator's role.
//
// The highest matching role wins. Without a roles block every identity is an
// editor (v0.1 behaviour); the v0.1 auth.editors list then makes the listed
// identities editors and everyone else a viewer. With a roles block, an
// identity that matches nothing has RoleNone and is refused.
//
// The auth.auditors list uses the same entries but grants a capability, not a
// role (Policy.IsAuditor). The role scale and the capability are independent:
// the viewer floor that gives an auditor read access is applied by the auth
// package, which evaluates both.
package roles

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Role is a permission level. The zero value grants nothing.
type Role int

// Roles in increasing order of power.
const (
	None Role = iota
	Viewer
	Editor
	Admin
)

func (r Role) String() string {
	switch r {
	case Viewer:
		return "viewer"
	case Editor:
		return "editor"
	case Admin:
		return "admin"
	}
	return "none"
}

// Action is something a caller wants to do.
type Action string

// Actions. Read covers every GET; Write is create and update; Delete removes
// records; Admin is for data types, accepting a rewritten remote and similar.
const (
	Read   Action = "read"
	Write  Action = "write"
	Delete Action = "delete"
	Manage Action = "admin"
)

// Allows reports whether the role may perform a.
func (r Role) Allows(a Action) bool {
	switch a {
	case Read:
		return r >= Viewer
	case Write, Delete:
		return r >= Editor
	case Manage:
		return r >= Admin
	}
	return false
}

// Lower returns the smaller of two roles.
func Lower(a, b Role) Role {
	if b < a {
		return b
	}
	return a
}

// Spec is the auth.roles block of rackbook.yml.
type Spec struct {
	Admin  []string `yaml:"admin"`
	Editor []string `yaml:"editor"`
	Viewer []string `yaml:"viewer"`
}

// FoldASCII lower-cases ASCII letters and leaves every other byte alone. Use
// it, not strings.ToLower, for identities and role entries, so that Unicode
// look-alikes never fold onto ASCII names.
func FoldASCII(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

// verifiedEmail is the subject's e-mail address for e-mail entries. For MCPHub
// and OAuth identities the caller sets Email only when the issuer vouches for
// it (email_verified or emails_verified), so a username that merely looks like
// an address never matches.
func verifiedEmail(s Subject) string { return FoldASCII(strings.TrimSpace(s.Email)) }

// Options tunes how entries match.
type Options struct {
	// MCPMatchEmail lets exact and *@domain entries match MCPHub identities
	// whose username is an e-mail address (auth.mcp.match_email).
	MCPMatchEmail bool
}

// Subject is what roles are evaluated for.
type Subject struct {
	ID     string // identity string folded with FoldASCII (e-mail, username, ...)
	Email  string
	Method string // how the identity was authenticated; see the package comment
	Issuer string // method oauth: the alias of the trusted issuer
	// Groups and AppRoles are the claims of an OIDC login (the ID token's
	// groups and roles). Only entries of the kinds group: and app-role: look at
	// them. They are nil for a token's creator, which is evaluated by identity.
	Groups   []string
	AppRoles []string
}

// WithoutClaims returns s without the groups and app roles, which is the view
// a token creator is evaluated by: only entries that name the identity match.
func (s Subject) WithoutClaims() Subject {
	s.Groups, s.AppRoles = nil, nil
	return s
}

type entry struct {
	kind  int
	value string // exact: the identity; domain: "@example.com"; group/mcphub: the id
	alias string // oauth: the issuer alias
}

const (
	kExact = iota
	kDomain
	kMCPHub
	kOAuth
	kGroup
	kAny
	kOIDC
	kAppRole
	kLocal
)

// LocalPrefix starts the identity of a local account and the role entries that name one.
const LocalPrefix = "local:"

// MethodLocal is the authentication method of local accounts, as Subject.Method says it.
const MethodLocal = "local"

var localNameRe = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,31}$`)

// ValidLocalUsername says whether name is a possible username of a local account. It is the same
// rule as accounts.ValidUsername (a test holds the two together): the name is lower case, so a
// local: entry and a local identity are compared after FoldASCII.
func ValidLocalUsername(name string) bool { return localNameRe.MatchString(name) }

// LocalUsername returns the username of a local identity ("local:alice" is "alice"), and whether
// id is one.
func LocalUsername(id string) (string, bool) {
	id = FoldASCII(id)
	n, ok := strings.CutPrefix(id, LocalPrefix)
	return n, ok && ValidLocalUsername(n)
}

// appRolePrefix starts an app-role entry. The value after it is kept as
// written.
const appRolePrefix = "app-role:"

func parseEntry(s string) (entry, error) {
	s = strings.TrimSpace(s)
	// An app role value is case-sensitive, so it is read before the entry is folded.
	if len(s) >= len(appRolePrefix) && strings.EqualFold(s[:len(appRolePrefix)], appRolePrefix) {
		v := strings.TrimSpace(s[len(appRolePrefix):])
		switch {
		case v == "":
			return entry{}, fmt.Errorf("%q: app role value is empty", s)
		case strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f || r == '*' }):
			return entry{}, fmt.Errorf("%q: an app role value has no control characters or wildcards", s)
		}
		return entry{kind: kAppRole, value: v}, nil
	}
	s = FoldASCII(s)
	switch {
	case s == "":
		return entry{}, fmt.Errorf("empty entry")
	case s == "*":
		return entry{kind: kAny}, nil
	case strings.HasPrefix(s, "group:"):
		if v := strings.TrimSpace(s[len("group:"):]); v != "" {
			return entry{kind: kGroup, value: v}, nil
		}
		return entry{}, fmt.Errorf("%q: group id is empty", s)
	case strings.HasPrefix(s, "oauth:"):
		alias, user, ok := strings.Cut(s[len("oauth:"):], ":")
		alias, user = strings.TrimSpace(alias), strings.TrimSpace(user)
		if !ok || alias == "" || user == "" {
			return entry{}, fmt.Errorf("%q: want oauth:<issuer-alias>:<user>", s)
		}
		return entry{kind: kOAuth, alias: alias, value: user}, nil
	case strings.HasPrefix(s, "oidc:"):
		if v := strings.TrimSpace(s[len("oidc:"):]); v != "" {
			return entry{kind: kOIDC, value: v}, nil
		}
		return entry{}, fmt.Errorf("%q: want oidc:<sub>", s)
	case strings.HasPrefix(s, LocalPrefix):
		v := strings.TrimSpace(s[len(LocalPrefix):])
		if v == "*" || ValidLocalUsername(v) {
			return entry{kind: kLocal, value: v}, nil
		}
		return entry{}, fmt.Errorf("%q: want local:<username> (a lower-case name of 1 to 32 characters: letters, digits, . _ -, starting with a letter) or local:*", s)
	case s == "mcphub:*":
		return entry{kind: kMCPHub, value: "*"}, nil
	case strings.HasPrefix(s, "mcphub:"):
		if v := strings.TrimSpace(s[len("mcphub:"):]); v != "" {
			return entry{kind: kMCPHub, value: v}, nil
		}
		return entry{}, fmt.Errorf("%q: MCPHub username is empty", s)
	case strings.HasPrefix(s, "*@"):
		if d := s[2:]; d != "" && !strings.ContainsAny(d, "*@ ") {
			return entry{kind: kDomain, value: "@" + d}, nil
		}
		return entry{}, fmt.Errorf("%q: want *@domain", s)
	case strings.Contains(s, "*"):
		return entry{}, fmt.Errorf("%q: wildcards are only supported as * and *@domain", s)
	}
	return entry{kind: kExact, value: s}, nil
}

// parseList parses one list of entries; where names the config key for errors
// (auth.roles.admin, auth.auditors).
func parseList(where string, in []string) ([]entry, error) {
	out := make([]entry, 0, len(in))
	for _, s := range in {
		e, err := parseEntry(s)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", where, err)
		}
		out = append(out, e)
	}
	return out, nil
}

// Entry kinds reported by Describe, which the role editor shows next to each entry.
const (
	KindIdentity = "identity" // an exact identity or e-mail
	KindDomain   = "domain"   // *@domain
	KindAny      = "any"      // *
	KindGroup    = "group"    // group:<id>
	KindAppRole  = "app-role" // app-role:<value>
	KindOAuth    = "oauth"    // oauth:<alias>:<user>
	KindMCPHub   = "mcphub"   // mcphub:<username>
	KindOIDC     = "oidc"     // oidc:<sub>
	// KindLocal is local:<username> or local:*, an entry for local accounts
	// (docs/design-local-accounts.md, section 7).
	KindLocal = "local" // local:<username> and local:*
)

// EntryInfo is what Describe says about one entry.
type EntryInfo struct {
	Kind string
	// Key is the entry in the form the matcher compares: folded to lower case
	// (ASCII only), except an app role value, which keeps its case. Two entries
	// with the same Key in one list are repeats.
	Key string
	// Value is the part after the kind's prefix ("" for *).
	Value string
}

// Describe parses one entry with the parser that rackbook check and the server
// use, and says what kind it is. The error is the parser's own message.
func Describe(s string) (EntryInfo, error) {
	e, err := parseEntry(s)
	if err != nil {
		return EntryInfo{}, err
	}
	s = strings.TrimSpace(s)
	switch e.kind {
	case kAny:
		return EntryInfo{Kind: KindAny, Key: "*"}, nil
	case kDomain:
		return EntryInfo{Kind: KindDomain, Key: "*" + e.value, Value: e.value[1:]}, nil
	case kGroup:
		return EntryInfo{Kind: KindGroup, Key: "group:" + e.value, Value: e.value}, nil
	case kAppRole:
		return EntryInfo{Kind: KindAppRole, Key: appRolePrefix + e.value, Value: e.value}, nil
	case kOAuth:
		return EntryInfo{Kind: KindOAuth, Key: "oauth:" + e.alias + ":" + e.value, Value: e.alias + ":" + e.value}, nil
	case kMCPHub:
		return EntryInfo{Kind: KindMCPHub, Key: "mcphub:" + e.value, Value: e.value}, nil
	case kOIDC:
		return EntryInfo{Kind: KindOIDC, Key: "oidc:" + e.value, Value: e.value}, nil
	case kLocal:
		return EntryInfo{Kind: KindLocal, Key: LocalPrefix + e.value, Value: e.value}, nil
	}
	key := FoldASCII(s)
	return EntryInfo{Kind: KindIdentity, Key: key, Value: key}, nil
}

// plainMethods are the authentication methods whose identities match exact,
// domain, group and * entries.
var plainMethods = map[string]bool{"oidc": true, "passkey": true, "cloudflare-access": true, "none": true, "cli": true}

func (e entry) matches(s Subject, opt Options) bool {
	if s.Method == "mcphub" {
		switch e.kind {
		case kMCPHub:
			return e.value == "*" || s.ID == e.value
		case kExact:
			return opt.MCPMatchEmail && verifiedEmail(s) != "" && verifiedEmail(s) == e.value
		case kDomain:
			return opt.MCPMatchEmail && verifiedEmail(s) != "" && strings.HasSuffix(verifiedEmail(s), e.value)
		}
		return false
	}
	if s.Method == "oauth" {
		switch e.kind {
		case kOAuth:
			return e.alias == FoldASCII(s.Issuer) && (e.value == "*" || s.ID == e.value)
		case kExact:
			return opt.MCPMatchEmail && verifiedEmail(s) != "" && verifiedEmail(s) == e.value
		case kDomain:
			return opt.MCPMatchEmail && verifiedEmail(s) != "" && strings.HasSuffix(verifiedEmail(s), e.value)
		}
		return false
	}
	if s.Method == MethodLocal {
		// a local identity is matched by local: entries alone, so * and *@domain never reach it
		return e.kind == kLocal && s.ID != "" && (e.value == "*" && strings.HasPrefix(s.ID, LocalPrefix) || s.ID == LocalPrefix+e.value)
	}
	if e.kind == kLocal { // no other method has a local: entry
		return false
	}
	if !plainMethods[s.Method] { // tokens, unknown methods: no direct role
		return false
	}
	// A login named by its subject (auth.oidc.identity: subject) matches
	// oidc:<sub> entries only, and those match nothing else.
	if strings.HasPrefix(s.ID, "oidc:") {
		return s.Method == "oidc" && e.kind == kOIDC && s.ID == "oidc:"+e.value
	}
	if e.kind == kOIDC {
		return false
	}
	switch e.kind {
	case kAny:
		return true
	case kGroup:
		for _, g := range s.Groups {
			if FoldASCII(strings.TrimSpace(g)) == e.value {
				return true
			}
		}
	case kAppRole:
		// exact and case-sensitive, like the values Entra, Keycloak and Authentik issue
		return slices.Contains(s.AppRoles, e.value)
	case kDomain:
		return strings.HasSuffix(s.ID, e.value) || strings.HasSuffix(FoldASCII(s.Email), e.value)
	case kExact:
		return s.ID == e.value || FoldASCII(s.Email) == e.value
	}
	return false
}

// Policy is a compiled auth.roles block and auth.auditors list. It is immutable and safe for
// concurrent use.
type Policy struct {
	opt                 Options
	explicit            bool // a roles block exists
	admin, editor, view []entry
	auditors            []entry // auth.auditors: a capability, not a role
	editorsOnly         bool    // no roles block, but an editors list: others are viewers
}

// Compile validates spec (nil = no roles block) and adds legacy to the editor
// entries (v0.1 auth.editors and --editors).
func Compile(spec *Spec, opt Options, legacyEditors ...string) (*Policy, error) {
	return CompileAuditors(spec, nil, opt, legacyEditors...)
}

// CompileAuditors is Compile with the auth.auditors list. The entries use the
// syntax and the validation of a role list in auth.roles.
func CompileAuditors(spec *Spec, auditors []string, opt Options, legacyEditors ...string) (*Policy, error) {
	p := &Policy{explicit: spec != nil, opt: opt}
	var err error
	if p.auditors, err = parseList("auth.auditors", auditors); err != nil {
		return nil, err
	}
	if spec != nil {
		if p.admin, err = parseList("auth.roles.admin", spec.Admin); err != nil {
			return nil, err
		}
		if p.editor, err = parseList("auth.roles.editor", spec.Editor); err != nil {
			return nil, err
		}
		if p.view, err = parseList("auth.roles.viewer", spec.Viewer); err != nil {
			return nil, err
		}
	}
	for _, s := range legacyEditors {
		if strings.TrimSpace(s) == "" {
			continue
		}
		e, err := parseEntry(s)
		if err != nil {
			return nil, fmt.Errorf("auth.editors: %w", err)
		}
		p.editor = append(p.editor, e)
		if spec == nil {
			p.editorsOnly = true
		}
	}
	return p, nil
}

// Explicit reports whether the policy has a roles block.
func (p *Policy) Explicit() bool { return p.explicit }

// Evaluate returns the highest role s has. It folds s.ID itself (ASCII only).
func (p *Policy) Evaluate(s Subject) Role {
	s.ID = FoldASCII(s.ID)
	for _, c := range []struct {
		r Role
		l []entry
	}{{Admin, p.admin}, {Editor, p.editor}, {Viewer, p.view}} {
		for _, e := range c.l {
			if e.matches(s, p.opt) {
				return c.r
			}
		}
	}
	switch {
	case p.explicit:
		return None
	case s.Method == MethodLocal:
		// the defaults of a file without a roles block are for people the file does not know; a local
		// account has a role only through a local: entry
		return None
	case p.editorsOnly:
		return Viewer
	}
	return Editor
}

// IsAuditor reports whether s is on the auth.auditors list. The auditor
// capability is separate from the role scale: it does not depend on, and does
// not change, the role Evaluate returns. An admin is an auditor only when the
// list names them. Like Evaluate it folds s.ID itself (ASCII only).
func (p *Policy) IsAuditor(s Subject) bool {
	s.ID = FoldASCII(s.ID)
	for _, e := range p.auditors {
		if e.matches(s, p.opt) {
			return true
		}
	}
	return false
}

// Source kinds reported by Sources.
const (
	SourceIdentity = "identity" // an exact entry, *@domain, oidc:, *, mcphub: or oauth:
	SourceGroup    = "group"
	SourceAppRole  = "app-role"
)

func (e entry) source() string {
	switch e.kind {
	case kGroup:
		return SourceGroup
	case kAppRole:
		return SourceAppRole
	}
	return SourceIdentity
}

// Sources says which kinds of entry grant s the role Evaluate returns and the
// auditor capability IsAuditor returns: the kinds of the entries that match in
// the list of the highest role, and in auth.auditors. Both are sorted and
// have no repeats; a role from the v0.1 editors list or from the default (no
// roles block) is "identity". An auditor with no role of their own has the viewer
// floor, which comes from the same entries as the capability.
func (p *Policy) Sources(s Subject) (role, auditor []string) {
	s.ID = FoldASCII(s.ID)
	kinds := func(list []entry) []string {
		var out []string
		for _, e := range list {
			if e.matches(s, p.opt) && !slices.Contains(out, e.source()) {
				out = append(out, e.source())
			}
		}
		slices.Sort(out)
		return out
	}
	for _, l := range [][]entry{p.admin, p.editor, p.view} {
		if k := kinds(l); len(k) > 0 {
			role = k
			break
		}
	}
	auditor = kinds(p.auditors)
	if len(role) == 0 {
		switch {
		case len(auditor) > 0:
			role = auditor // the viewer floor of an auditor
		case !p.explicit && s.Method != MethodLocal:
			role = []string{SourceIdentity} // everyone is an editor, or the editors list's viewers
		}
	}
	return role, auditor
}

var guidEntry = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// CheckExact is the check of a list that names people who can become root on every host (the admin
// list of auth.roles and auth.auditors when /infra lives in the data repository): every entry must
// name one identity, or one group by its object ID. It refuses a wildcard of any kind (*, *@domain,
// local:*, mcphub:*, oauth:<alias>:*, any glob character), an app-role: entry (an app role names a
// class of people the identity provider assigns), and a group that is not named by a GUID. A group is
// allowed at all only when groupOK says the issuer is Microsoft Entra, where a group ID is unique and
// a display name is not. An entry that does not parse is refused too (with the parser's own message).
// where names the list in the message (auth.roles.admin, auth.auditors).
func CheckExact(where string, in []string, groupOK bool) error {
	for _, s := range in {
		info, err := Describe(s)
		if err != nil {
			return fmt.Errorf("%s: %w", where, err)
		}
		s = strings.TrimSpace(s)
		switch info.Kind {
		case KindAny, KindDomain:
			return fmt.Errorf("%s: %q is a wildcard: with /infra in the data repository this list makes people root on every host, so each entry must name one person (an exact e-mail or account name, oidc:<sub>, or on Microsoft Entra a group by its GUID)", where, s)
		case KindGroup:
			switch {
			case !guidEntry.MatchString(info.Value):
				return fmt.Errorf("%s: %q names a group by its display name: names are not unique and people can often create a group with any name; use the group's object ID (group:<guid>, Microsoft Entra only)", where, s)
			case !groupOK:
				return fmt.Errorf("%s: %q: a group is allowed here only when auth.oidc.issuer is Microsoft Entra, where a group ID is unique; name the people one by one instead", where, s)
			}
		case KindAppRole:
			return fmt.Errorf("%s: %q is an app role: app roles are not allowed in this list, because the identity provider's administrators decide who has one; name the people (or an Entra group by its GUID)", where, s)
		default:
			if strings.ContainsAny(info.Value, "*?[ \t") || (info.Kind == KindLocal && info.Value == "*") {
				return fmt.Errorf("%s: %q is not one exact identity (no wildcards, no glob characters)", where, s)
			}
		}
	}
	return nil
}
