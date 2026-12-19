package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/accountview"
	"github.com/kazuhahub/rackbook/internal/api"
)

// The console's endpoints for local accounts (docs/design-local-accounts.md, 5.12 and 12): Users administration and My account. The
// backend is a fake that records what it is asked; the account store behind the real one is tested where it lives (internal/localauth,
// and cmd/rackbook for the whole server).

// accountsYML gives alice (a local account) the admin role, vera the viewer role, and keeps the usual people.
const accountsYML = `
auth:
  roles:
    admin: [boss@example.com, "local:alice"]
    editor: ["*@team.example.com"]
    viewer: [guest@example.com, "local:vera"]
  auditors: [audie@example.com]
`

type fakeAccounts struct {
	mu    sync.Mutex
	calls []string
	res   map[string]accountview.Result // by command
	err   error                         // returned by every self call
}

func (f *fakeAccounts) note(s string, a ...any) {
	f.mu.Lock()
	f.calls = append(f.calls, fmt.Sprintf(s, a...))
	f.mu.Unlock()
}

func (f *fakeAccounts) took() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func (f *fakeAccounts) AccountList(self string) accountview.List {
	f.note("list self=%s", self)
	return accountview.List{Accounts: []accountview.Row{{Username: "erin", State: "active"}, {Username: "dana", State: "active", Revocations: accountview.Revocations{Tokens: []string{}, Grants: []string{}}}}, Evidence: []string{}}
}

func (f *fakeAccounts) AccountDo(a accountview.Actor, op accountview.Op) accountview.Result {
	f.note("do %s %s by=%s method=%s scope=%s", op.Cmd, op.Username, a.Identity, a.Method, op.Scope)
	f.mu.Lock()
	defer f.mu.Unlock()
	if r, ok := f.res[op.Cmd]; ok {
		return r
	}
	r := accountview.Result{OK: true, Account: &accountview.Row{Username: op.Username, State: "active"}}
	if op.Cmd == "invite" || op.Cmd == "reset" {
		r.Link = &accountview.Link{Username: op.Username, Kind: op.Cmd, URL: "https://ledger.example.com/auth/local/setup#LINKTOKEN", Expires: time.Now().Add(time.Hour)}
	}
	return r
}

func (f *fakeAccounts) self(what, user string) error {
	f.note("%s user=%s", what, user)
	return f.err
}

func (f *fakeAccounts) Mine(r *http.Request, u string) (accountview.Mine, error) {
	return accountview.Mine{Username: u, Passkeys: []accountview.Passkey{}}, f.self("mine", u)
}
func (f *fakeAccounts) ChangePassword(w http.ResponseWriter, r *http.Request, u, pw string) error {
	return f.self("password", u)
}
func (f *fakeAccounts) BeginTOTP(r *http.Request, u string) (accountview.TOTPEnrol, error) {
	return accountview.TOTPEnrol{Enrol: "e", Secret: "S"}, f.self("totp-begin", u)
}
func (f *fakeAccounts) FinishTOTP(w http.ResponseWriter, r *http.Request, u, enrol, code string) error {
	return f.self("totp-finish", u)
}
func (f *fakeAccounts) RemoveTOTP(w http.ResponseWriter, r *http.Request, u string) error {
	return f.self("totp-remove", u)
}
func (f *fakeAccounts) BeginPasskey(r *http.Request, u string) (accountview.PasskeyBegin, error) {
	return accountview.PasskeyBegin{Ceremony: "c", Options: json.RawMessage(`{}`)}, f.self("passkey-begin", u)
}
func (f *fakeAccounts) FinishPasskey(r *http.Request, u, c string, cred json.RawMessage, name string) error {
	return f.self("passkey-finish", u)
}
func (f *fakeAccounts) RenamePasskey(r *http.Request, u, id, name string) error {
	return f.self("passkey-rename "+id, u)
}
func (f *fakeAccounts) RemovePasskey(w http.ResponseWriter, r *http.Request, u, id string) error {
	return f.self("passkey-remove "+id, u)
}
func (f *fakeAccounts) EndMySessions(w http.ResponseWriter, r *http.Request, u string, revoke bool) (accountview.Ended, error) {
	return accountview.Ended{OK: true}, f.self(fmt.Sprintf("sessions-end revoke=%v", revoke), u)
}
func (f *fakeAccounts) NoticesSeen(r *http.Request, u string, upTo time.Time) error {
	return f.self("notices-seen", u)
}

type activeLocal map[string]bool

func (a activeLocal) LocalActive(u string) bool { return a[u] }

type accountsEnv struct {
	*rolesEnv
	fake   *fakeAccounts
	recent *atomic.Bool
}

func newAccountsEnv(t *testing.T, o rolesOpts) *accountsEnv {
	t.Helper()
	e := &accountsEnv{fake: &fakeAccounts{res: map[string]accountview.Result{}}, recent: &atomic.Bool{}}
	e.recent.Store(true)
	o.accounts, o.recent, o.local = e.fake, e.recent, activeLocal{"alice": true, "vera": true}
	if o.yml == "" {
		o.yml = accountsYML
	}
	e.rolesEnv = newRolesEnv(t, o)
	return e
}

// a local account's session, as the test session layer shows it
func local(name string) map[string]string {
	return map[string]string{"X-User": "local:" + name, "X-Method": "local"}
}

type route struct{ method, path string }

var adminRoutes = []route{
	{"GET", "/api/admin/accounts"},
	{"POST", "/api/admin/accounts"},
	{"POST", "/api/admin/accounts/dana/reset"},
	{"POST", "/api/admin/accounts/dana/unlock"},
	{"POST", "/api/admin/accounts/dana/disable"},
	{"POST", "/api/admin/accounts/dana/enable"},
	{"POST", "/api/admin/accounts/dana/remove"},
	{"POST", "/api/admin/accounts/dana/end-sessions"},
	{"POST", "/api/admin/accounts/dana/revocations"},
	{"POST", "/api/admin/accounts/dana/role"},
}

var selfRoutes = []route{
	{"GET", "/api/account/local"},
	{"POST", "/api/account/local/password"},
	{"POST", "/api/account/local/totp/begin"},
	{"POST", "/api/account/local/totp/finish"},
	{"DELETE", "/api/account/local/totp"},
	{"POST", "/api/account/local/passkeys/begin"},
	{"POST", "/api/account/local/passkeys/finish"},
	{"PUT", "/api/account/local/passkeys/abc"},
	{"DELETE", "/api/account/local/passkeys/abc"},
	{"POST", "/api/account/local/sessions/end"},
	{"POST", "/api/account/local/notices/seen"},
}

func bodyFor(r route) any {
	if r.method == "GET" || r.method == "DELETE" {
		return nil
	}
	switch r.path {
	case "/api/admin/accounts":
		return map[string]any{"username": "dana", "name": "Dana"}
	case "/api/admin/accounts/dana/reset":
		return map[string]any{"scope": "password"}
	case "/api/admin/accounts/dana/role":
		return map[string]any{"role": "viewer"}
	case "/api/account/local/password":
		return map[string]any{"password": "a long passphrase for the test 1"}
	case "/api/account/local/totp/finish":
		return map[string]any{"enrol": "e", "code": "123456"}
	case "/api/account/local/passkeys/finish":
		return map[string]any{"ceremony": "c", "credential": map[string]any{}, "name": "k"}
	case "/api/account/local/passkeys/abc":
		return map[string]any{"name": "new"}
	}
	return map[string]any{}
}

func TestAccountsRoutesAreRegistered(t *testing.T) {
	t.Parallel()
	e := newAccountsEnv(t, rolesOpts{})
	pats := api.RoutePatterns(e.opts)
	for _, r := range append(slices.Clone(adminRoutes), selfRoutes...) {
		p := r.method + " " + r.path
		p = strings.NewReplacer("/dana/reset", "/{username}/{action}", "/dana/unlock", "/{username}/{action}", "/dana/disable", "/{username}/{action}", "/dana/enable", "/{username}/{action}",
			"/dana/remove", "/{username}/{action}", "/dana/end-sessions", "/{username}/{action}", "/dana/revocations", "/{username}/{action}", "/dana/role", "/{username}/{action}", "/abc", "/{id}").Replace(p)
		if !slices.Contains(pats, p) {
			t.Errorf("%s is not a route", p)
		}
	}
}

// Users: administrators only, on a person's session. Never a viewer, an editor, an auditor, a person with no role, an API token, an
// OAuth access token or an MCPHub access token. The backend is never asked.
func TestAccountsAdministrationIsForAdministratorsOnAPersonsSession(t *testing.T) {
	t.Parallel()
	e := newAccountsEnv(t, rolesOpts{})
	people := map[string]map[string]string{
		"viewer": as(viewerU), "editor": as(editorU), "auditor": as(auditU), "a local viewer": local("vera"),
		"API token": {"Authorization": "Bearer token"}, "OAuth access token": {"Authorization": "Bearer oauth"}, "MCPHub access token": {"Authorization": "Bearer mcphub"},
	}
	for name, hdr := range people {
		for _, r := range adminRoutes {
			code, m, _ := e.do(t, r.method, r.path, bodyFor(r), hdr)
			if code != 403 || m["error"] != "forbidden" {
				t.Errorf("%s %s %s: %d %v (want 403 forbidden)", name, r.method, r.path, code, m)
			}
		}
	}
	if got := e.fake.took(); len(got) != 0 {
		t.Fatalf("the backend was asked on behalf of somebody who may not: %v", got)
	}
	// an administrator, local or from single sign-on, may
	for name, hdr := range map[string]map[string]string{"oidc admin": as(adminU), "local admin": local("alice")} {
		if code, m, _ := e.do(t, "GET", "/api/admin/accounts", nil, hdr); code != 200 || m["available"] != true {
			t.Errorf("%s: %d %v", name, code, m)
		}
	}
}

// My account: the signed-in local account's, nobody else's. A person from single sign-on, and every credential, are refused; the
// account is the one the session names, and nothing in the request can name another.
func TestMyAccountIsForTheSignedInLocalAccountOnly(t *testing.T) {
	t.Parallel()
	e := newAccountsEnv(t, rolesOpts{})
	for name, hdr := range map[string]map[string]string{
		"an SSO administrator": as(adminU), "an SSO viewer": as(viewerU),
		"API token": {"Authorization": "Bearer token"}, "OAuth access token": {"Authorization": "Bearer oauth"}, "MCPHub access token": {"Authorization": "Bearer mcphub"},
	} {
		for _, r := range selfRoutes {
			code, m, _ := e.do(t, r.method, r.path, bodyFor(r), hdr)
			if code != 403 {
				t.Errorf("%s %s %s: %d %v (want 403)", name, r.method, r.path, code, m)
			}
		}
	}
	if got := e.fake.took(); len(got) != 0 {
		t.Fatalf("the backend was asked: %v", got)
	}
	// vera, a viewer, may use it: it is hers
	for _, r := range selfRoutes {
		if code, m, _ := e.do(t, r.method, r.path, bodyFor(r), local("vera")); code != 200 {
			t.Errorf("%s %s: %d %v", r.method, r.path, code, m)
		}
	}
	for _, c := range e.fake.took() {
		if !strings.HasSuffix(c, "user=vera") {
			t.Errorf("the backend was asked about another account: %s", c)
		}
	}
	// the request cannot name another account: not in the query, not in the body
	e.fake.mu.Lock()
	e.fake.calls = nil
	e.fake.mu.Unlock()
	if code, _, _ := e.do(t, "GET", "/api/account/local?username=alice", nil, local("vera")); code != 200 {
		t.Fatal("a query broke the request")
	}
	if code, m, _ := e.do(t, "POST", "/api/account/local/password", map[string]any{"password": "a long passphrase for the test 1", "username": "alice"}, local("vera")); code != 400 {
		t.Fatalf("a body that names an account was accepted: %d %v", code, m)
	}
	for _, c := range e.fake.took() {
		if !strings.HasSuffix(c, "user=vera") {
			t.Errorf("%s", c)
		}
	}
}

// hdrPlus is a copy of h with more headers.
func hdrPlus(h map[string]string, kv ...string) map[string]string {
	out := map[string]string{}
	for k, v := range h {
		out[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i]] = kv[i+1]
	}
	return out
}

// freshOnly are the routes of a local account's own page that need a fresh sign-in (adding a passkey); the others of its page need
// the recent authentication of the account's window.
var freshOnly = []string{"/api/account/local/passkeys/begin", "/api/account/local/passkeys/finish"}

// Every change of the users, whatever the sign-in method, needs a fresh sign-in: a person from single sign-on, and a local account,
// each told how to renew it. Adding a passkey to one's own account needs it too. Reading is free, and so is acknowledging the
// notices. The backend is not asked.
func TestEveryAccountChangeNeedsAFreshSignIn(t *testing.T) {
	t.Parallel()
	e := newAccountsEnv(t, rolesOpts{})
	// the recent authentication holds: it is the fresh sign-in that is missing
	e.recent.Store(true)
	check := func(who map[string]string, rs []route, method, signin string, only ...string) {
		for _, r := range rs {
			code, m, _ := e.do(t, r.method, r.path, bodyFor(r), who)
			needs := r.method != "GET" && r.path != "/api/account/local/notices/seen" && (len(only) == 0 || slices.Contains(only, r.path))
			switch {
			case !needs:
				if code != 200 {
					t.Errorf("%s %s should not need a fresh sign-in: %d %v", r.method, r.path, code, m)
				}
			case code != 403 || m["error"] != "fresh_signin_required" || m["method"] != method || !strings.HasPrefix(fmt.Sprint(m["signin"]), signin) || m["maxAgeSeconds"] != float64(43200):
				t.Errorf("%s %s: %d %v (want fresh_signin_required, %s via %s)", r.method, r.path, code, m, method, signin)
			}
		}
	}
	check(hdrPlus(as(adminU), "X-Fresh-Age", "none"), adminRoutes, "sso", "/auth/oidc/start")
	check(hdrPlus(local("alice"), "X-Fresh-Age", "none"), adminRoutes, "local", "/auth/local/reauth")
	check(hdrPlus(local("alice"), "X-Fresh-Age", "43201"), adminRoutes, "local", "/auth/local/reauth") // just past twelve hours: too old
	check(hdrPlus(local("vera"), "X-Fresh-Age", "none"), selfRoutes, "local", "/auth/local/reauth", freshOnly...)
	for _, c := range e.fake.took() {
		if strings.HasPrefix(c, "do ") || strings.Contains(c, "passkey-begin") || strings.Contains(c, "passkey-finish") {
			t.Errorf("a change was made without a fresh sign-in: %s", c)
		}
	}
	// a local account with no second factor is never fresh, however recently it signed in, and is not sent round in circles
	for _, r := range adminRoutes[1:] {
		code, m, _ := e.do(t, r.method, r.path, bodyFor(r), hdrPlus(local("alice"), "X-No-Second-Factor", "1"))
		if code != 403 || m["error"] != "fresh_signin_unavailable" || m["reason"] != "no_second_factor" || m["signin"] != nil {
			t.Errorf("no second factor, %s %s: %d %v", r.method, r.path, code, m)
		}
	}
	// a token, a grant and MCPHub are never fresh: they are refused before, as not a person's session
	for _, bearer := range []string{"token", "oauth", "mcphub"} {
		if code, _, _ := e.do(t, "POST", "/api/admin/accounts", bodyFor(route{"POST", "/api/admin/accounts"}), map[string]string{"Authorization": "Bearer " + bearer}); code != 403 {
			t.Errorf("%s: %d", bearer, code)
		}
	}
	// with a fresh sign-in the same requests go through, with the administrator as the actor
	e.fake.mu.Lock()
	e.fake.calls = nil
	e.fake.mu.Unlock()
	for _, r := range adminRoutes {
		if r.path == "/api/admin/accounts/dana/role" {
			continue // saved to rackbook.yml: tested apart
		}
		if code, m, _ := e.do(t, r.method, r.path, bodyFor(r), hdrPlus(as(adminU), "X-Fresh-Age", "840")); code != 200 && code != 201 {
			t.Errorf("%s %s: %d %v", r.method, r.path, code, m)
		}
	}
	did := strings.Join(e.fake.took(), "\n")
	for _, want := range []string{"do invite dana by=boss@example.com method=oidc", "do reset dana by=boss@example.com method=oidc scope=password", "do disable dana by=boss@example.com", "do end-sessions dana", "do revocations dana", "do unlock dana", "do enable dana", "do remove dana"} {
		if !strings.Contains(did, want) {
			t.Errorf("missing %q in\n%s", want, did)
		}
	}
	// a passkey session is fresh by its assertion, and is told to renew it that way
	if code, m, _ := e.do(t, "POST", "/api/admin/accounts", bodyFor(route{"POST", "/api/admin/accounts"}), hdrPlus(as(adminU), "X-Method", "passkey", "X-Fresh-Age", "none")); code != 403 || m["method"] != "passkey" || m["signin"] != "/auth/passkey/fresh" {
		t.Errorf("a passkey session: %d %v", code, m)
	}
}

// The changes of one's own page that are not adding a passkey keep the recent authentication of the account's window: a local
// account is sent to the re-authentication page. A fresh sign-in is not what they ask, and an administrator's changes of other
// accounts no longer use this check (see above).
func TestOwnAccountChangesKeepTheRecentAuthentication(t *testing.T) {
	t.Parallel()
	e := newAccountsEnv(t, rolesOpts{})
	e.recent.Store(false)
	for _, r := range selfRoutes {
		code, m, _ := e.do(t, r.method, r.path, bodyFor(r), local("vera"))
		switch {
		case r.method == "GET" || r.path == "/api/account/local/notices/seen" || slices.Contains(freshOnly, r.path):
			if code != 200 {
				t.Errorf("%s %s: %d %v (the window is not asked here)", r.method, r.path, code, m)
			}
		case code != 403 || m["error"] != "reauth_required" || !strings.HasPrefix(fmt.Sprint(m["reauth"]), "/auth/local/reauth"):
			t.Errorf("%s %s: %d %v (want reauth_required)", r.method, r.path, code, m)
		}
	}
	for _, c := range e.fake.took() {
		if strings.Contains(c, "password") || strings.Contains(c, "remove") || strings.Contains(c, "totp") || strings.Contains(c, "sessions-end") || strings.Contains(c, "rename") {
			t.Errorf("a change was made without a recent authentication: %s", c)
		}
	}
}

// An account with no second factor can never be fresh, and its first authenticator or passkey is how it becomes able to: for it,
// adding a passkey keeps the recent authentication of the other changes of its own account, and nothing is asked that it cannot give.
func TestFirstPasskeyOfAnAccountWithNoSecondFactor(t *testing.T) {
	t.Parallel()
	e := newAccountsEnv(t, rolesOpts{})
	none := hdrPlus(local("vera"), "X-No-Second-Factor", "1")
	for _, r := range selfRoutes {
		if !slices.Contains(freshOnly, r.path) {
			continue
		}
		if code, m, _ := e.do(t, r.method, r.path, bodyFor(r), none); code != 200 {
			t.Errorf("%s %s with no second factor: %d %v", r.method, r.path, code, m)
		}
	}
	// the window of the recent authentication still applies to it
	e.recent.Store(false)
	for _, r := range selfRoutes {
		if !slices.Contains(freshOnly, r.path) {
			continue
		}
		if code, m, _ := e.do(t, r.method, r.path, bodyFor(r), none); code != 403 || m["error"] != "reauth_required" {
			t.Errorf("%s %s with no second factor, not recent: %d %v", r.method, r.path, code, m)
		}
	}
}

func TestAccountsRequestsAreSameOriginJSON(t *testing.T) {
	t.Parallel()
	e := newAccountsEnv(t, rolesOpts{})
	for _, r := range append(slices.Clone(adminRoutes), selfRoutes...) {
		if r.method == "GET" {
			continue
		}
		who := as(adminU)
		if strings.HasPrefix(r.path, "/api/account/") {
			who = local("vera")
		}
		cross := map[string]string{"Sec-Fetch-Site": "cross-site"}
		for k, v := range who {
			cross[k] = v
		}
		if code, m, _ := e.do(t, r.method, r.path, bodyFor(r), cross); code != 403 || m["error"] != "cross_site" {
			t.Errorf("%s %s cross-site: %d %v", r.method, r.path, code, m)
		}
	}
	// not JSON
	req, _ := http.NewRequest("POST", e.ts.URL+"/api/admin/accounts", strings.NewReader(`username=x`))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-User", adminU)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 415 {
		t.Fatalf("a form post: %d", res.StatusCode)
	}
	if got := e.fake.took(); len(got) != 0 {
		t.Fatalf("the backend was asked: %v", got)
	}
}

func TestAccountsRefusalsKeepTheirCodes(t *testing.T) {
	t.Parallel()
	e := newAccountsEnv(t, rolesOpts{})
	for code, status := range map[string]int{
		"not_yourself": 409, "last_local_admin": 409, "audit_unavailable": 503, "no_such_account": 404, "username_used": 409,
		"revocations_pending": 409, "bad_state": 409, "bad_scope": 400, "no_revoker": 409, "revocations_failed": 503,
	} {
		e.fake.res["disable"] = accountview.Result{Code: code, Error: "words for the log"}
		got, m, _ := e.do(t, "POST", "/api/admin/accounts/dana/disable", map[string]any{}, as(adminU))
		if got != status || m["error"] != code {
			t.Errorf("%s: %d %v (want %d)", code, got, m, status)
		}
	}
	// a username that cannot be one never reaches the backend
	if code, m, _ := e.do(t, "POST", "/api/admin/accounts", map[string]any{"username": "Bad Name"}, as(adminU)); code != 400 || m["error"] != "bad_username" {
		t.Fatalf("%d %v", code, m)
	}
	if code, m, _ := e.do(t, "POST", "/api/admin/accounts/dana/reset", map[string]any{"scope": "everything"}, as(adminU)); code != 400 || m["error"] != "bad_scope" {
		t.Fatalf("%d %v", code, m)
	}
	if code, m, _ := e.do(t, "POST", "/api/admin/accounts/dana/explode", map[string]any{}, as(adminU)); code != 404 {
		t.Fatalf("%d %v", code, m)
	}
	// the refusals of My account carry theirs
	e.fake.err = &accountview.Error{Status: 409, Code: "last_factor", Message: "x"}
	if code, m, _ := e.do(t, "DELETE", "/api/account/local/totp", nil, local("vera")); code != 409 || m["error"] != "last_factor" {
		t.Fatalf("%d %v", code, m)
	}
	e.fake.err = &accountview.Error{Status: 422, Code: "password_rules", Message: "x", Extra: map[string]any{"rule": "weak", "min": 12}}
	if code, m, _ := e.do(t, "POST", "/api/account/local/password", bodyFor(route{"POST", "/api/account/local/password"}), local("vera")); code != 422 || m["error"] != "password_rules" || m["rule"] != "weak" {
		t.Fatalf("%d %v", code, m)
	}
}

func TestAccountsLinkIsInTheAnswerOfTheOperationOnly(t *testing.T) {
	t.Parallel()
	e := newAccountsEnv(t, rolesOpts{})
	code, m, h := e.do(t, "POST", "/api/admin/accounts", map[string]any{"username": "dana"}, as(adminU))
	if code != 201 || m["link"] == nil || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %v %v", code, m, h)
	}
	code, m, _ = e.do(t, "POST", "/api/admin/accounts/dana/reset", map[string]any{"scope": "all"}, as(adminU))
	if code != 200 || m["link"] == nil {
		t.Fatalf("%d %v", code, m)
	}
	_, _, raw := e.rawGet(t, "/api/admin/accounts", as(adminU))
	if strings.Contains(raw, "LINKTOKEN") || strings.Contains(raw, "#") {
		t.Fatalf("the list holds a link: %s", raw)
	}
}

func (e *accountsEnv) rawGet(t *testing.T, path string, hdr map[string]string) (int, http.Header, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", e.ts.URL+path, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b := new(strings.Builder)
	buf := make([]byte, 4096)
	for {
		n, err := res.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return res.StatusCode, res.Header, b.String()
}

// An invite can name a role: it is saved as local:<username> through the role editor's write path. If that fails the invite stands,
// and the answer says why (5.1).
func TestInviteWithARoleSavesItThroughTheRoleEditor(t *testing.T) {
	t.Parallel()
	e := newAccountsEnv(t, rolesOpts{})
	code, m, _ := e.do(t, "POST", "/api/admin/accounts", map[string]any{"username": "dana", "name": "Dana", "role": "editor"}, as(adminU))
	if code != 201 || m["link"] == nil || m["role"].(map[string]any)["assigned"] != true {
		t.Fatalf("%d %v", code, m)
	}
	yml := e.serverFile(t)
	if !strings.Contains(yml, `local:dana`) {
		t.Fatalf("the role was not committed:\n%s", yml)
	}
	subject := sh(t, e.server, "log", "-1", "--format=%s")
	if !strings.Contains(subject, "local:dana") {
		t.Fatalf("%q", subject)
	}
	// the same entry again: the editor owns changes of an account that has one
	code, m, _ = e.do(t, "POST", "/api/admin/accounts/dana/role", map[string]any{"role": "viewer"}, as(adminU))
	if code != 409 || m["error"] != "has_role" {
		t.Fatalf("%d %v", code, m)
	}
	// Assign gives an account without an entry its role
	// a name that is no account gets nothing
	if code, m, _ = e.do(t, "POST", "/api/admin/accounts/nobody/role", map[string]any{"role": "viewer"}, as(adminU)); code != 404 || m["error"] != "no_such_account" {
		t.Fatalf("%d %v", code, m)
	}
	if strings.Contains(e.serverFile(t), `local:nobody`) {
		t.Fatal("a role was saved for no account")
	}
	code, m, _ = e.do(t, "POST", "/api/admin/accounts/erin/role", map[string]any{"role": "viewer"}, as(adminU))
	if code != 200 || m["role"] != "viewer" {
		t.Fatalf("%d %v", code, m)
	}
	if !strings.Contains(e.serverFile(t), `local:erin`) {
		t.Fatal("not committed")
	}
	// a role that is not one
	if code, m, _ = e.do(t, "POST", "/api/admin/accounts", map[string]any{"username": "frank", "role": "owner"}, as(adminU)); code != 400 || m["error"] != "bad_role" {
		t.Fatalf("%d %v", code, m)
	}
	if code, m, _ = e.do(t, "POST", "/api/admin/accounts/erin/role", map[string]any{"role": "owner"}, as(adminU)); code != 400 {
		t.Fatalf("%d %v", code, m)
	}
}

func TestInviteStandsWhenTheRoleCannotBeSaved(t *testing.T) {
	t.Parallel()
	// read-only: nothing can be committed
	e := newAccountsEnv(t, rolesOpts{readOnly: true})
	code, m, _ := e.do(t, "POST", "/api/admin/accounts", map[string]any{"username": "dana", "role": "viewer"}, as(adminU))
	if code != 201 || m["link"] == nil {
		t.Fatalf("%d %v", code, m)
	}
	if ro := m["role"].(map[string]any); ro["assigned"] != false || ro["error"] != "read_only" {
		t.Fatalf("%v", ro)
	}
	if strings.Contains(e.serverFile(t), "local:dana") {
		t.Fatal("a read-only server committed")
	}
}

// Design 6: starting a test sign-in and creating an API token need a recent sign-in of a person from single sign-on too (the only
// exception is approving an MCP client, internal/oauthserver). Saving the roles and the sign-in settings need more: a fresh sign-in.
func TestSensitiveActionsAskSingleSignOnAdministratorsToSignInAgain(t *testing.T) {
	t.Parallel()
	e := newAccountsEnv(t, rolesOpts{})
	e.recent.Store(false)
	head := sh(t, e.server, "rev-parse", "HEAD")
	for _, r := range []route{{"POST", "/api/admin/signin/sso/test"}, {"POST", "/api/admin/tokens"}} {
		code, m, _ := e.do(t, r.method, r.path, map[string]any{"name": "ci", "scope": "read"}, as(adminU))
		if code != 403 || m["error"] != "reauth_required" || !strings.HasPrefix(fmt.Sprint(m["reauth"]), "/auth/oidc/start") {
			t.Errorf("%s %s: %d %v", r.method, r.path, code, m)
		}
	}
	for _, r := range []route{{"POST", "/api/admin/roles"}, {"POST", "/api/admin/signin"}} {
		code, m, _ := e.do(t, r.method, r.path, map[string]any{}, hdrPlus(as(adminU), "X-Fresh-Age", "none"))
		if code != 403 || m["error"] != "fresh_signin_required" || m["method"] != "sso" || !strings.HasPrefix(fmt.Sprint(m["signin"]), "/auth/oidc/start?fresh=1") {
			t.Errorf("%s %s: %d %v", r.method, r.path, code, m)
		}
	}
	if sh(t, e.server, "rev-parse", "HEAD") != head {
		t.Fatal("a change was committed without a recent sign-in")
	}
}

// A change that was made but whose session could not continue is a success that says the person is signed out, never a failure.
func TestAChangeThatSignsYouOutIsNotAFailure(t *testing.T) {
	t.Parallel()
	e := newAccountsEnv(t, rolesOpts{})
	e.fake.err = &accountview.Error{Status: 200, Code: "changed_signed_out", Message: "x"}
	code, m, _ := e.do(t, "POST", "/api/account/local/password", bodyFor(route{"POST", "/api/account/local/password"}), local("vera"))
	if code != 200 || m["ok"] != true || m["signed_out"] != true || m["error"] != nil {
		t.Fatalf("%d %v", code, m)
	}
}
