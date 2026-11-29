package login

import (
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/config"
)

// Single sign-on is read from the current rackbook.yml and from the secrets on every use (design-local-accounts.md, 9.3):
// a change takes effect at once, and a secret is used only for the issuer and client id it was entered for.

// fakeSecrets stands in for secrets.enc: one client secret bound to an issuer and a client id.
type fakeSecrets struct {
	mu                     sync.Mutex
	issuer, client, secret string
	set                    bool
}

func (f *fakeSecrets) OIDCClientSecret(issuer, clientID string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.set || f.issuer != issuer || f.client != clientID {
		return "", false
	}
	return f.secret, true
}

func (f *fakeSecrets) OIDCBinding() (string, string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.issuer, f.client, f.set
}

func (f *fakeSecrets) put(issuer, client, secret string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.issuer, f.client, f.secret, f.set = issuer, client, secret, true
}

// consoleSecretEnv is an env whose client secret is the console's (stored, bound), not the environment's.
func consoleSecretEnv(t *testing.T, o options) (*env, *fakeSecrets) {
	t.Helper()
	o.nogit = true
	e := newEnv(t, o)
	fs := &fakeSecrets{}
	fs.put(e.idpS.URL, clientID, clientSecret)
	e.svc.o.ClientSecret, e.svc.o.Secrets = "", fs
	return e, fs
}

// setOIDC rewrites one line of auth.oidc in the data repository's rackbook.yml.
func (e *env) setOIDC(old, new string) {
	e.t.Helper()
	p := filepath.Join(e.dir, "rackbook.yml")
	b, _ := os.ReadFile(p)
	if !strings.Contains(string(b), old) {
		e.t.Fatalf("%q is not in rackbook.yml", old)
	}
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), old, new, 1)), 0o644); err != nil {
		e.t.Fatal(err)
	}
}

func TestSSOUsesTheSecretOfTheConsoleAndThenTheEnvironmentWins(t *testing.T) {
	t.Parallel()
	e, fs := consoleSecretEnv(t, options{})
	if v := e.svc.SSO(); !v.Active || v.Source != SourceConsole || v.Problem != "" {
		t.Fatalf("%+v", v)
	}
	b := e.browser()
	if r := b.login("admin", ""); r.Loc() != "/" {
		t.Fatalf("a sign-in with the stored secret: %q", r.Loc())
	}
	// the secret of the console changes: the provider is built again, and a wrong one fails at the exchange
	fs.put(e.idpS.URL, clientID, "not-the-secret")
	if r := e.browser().login("admin", ""); !strings.Contains(r.Loc(), "error=idp_error") {
		t.Fatalf("a wrong secret: %q", r.Loc())
	}
	fs.put(e.idpS.URL, clientID, clientSecret)
	if r := e.browser().login("admin", ""); r.Loc() != "/" {
		t.Fatalf("the right one again: %q", r.Loc())
	}
	// the environment's secret wins over the stored one
	e.svc.o.ClientSecret = clientSecret
	fs.put(e.idpS.URL, clientID, "not-the-secret")
	if v := e.svc.SSO(); v.Source != SourceEnv || !v.Active {
		t.Fatalf("%+v", v)
	}
	if r := e.browser().login("admin", ""); r.Loc() != "/" {
		t.Fatalf("the environment secret: %q", r.Loc())
	}
}

func TestSSOStopsWhenTheSecretBelongsToAnotherProviderAndSessionsEnd(t *testing.T) {
	t.Parallel()
	e, fs := consoleSecretEnv(t, options{})
	b := e.browser()
	b.login("admin", "")
	if code, _ := b.meta(); code != 200 {
		t.Fatalf("signed in: %d", code)
	}
	// a pushed rackbook.yml names another client: the stored secret is for the old one and is not used
	e.setOIDC("client_id: "+clientID, "client_id: another-client")
	v := e.svc.SSO()
	if v.Active || !v.Configured || v.Problem != ProblemSecretBinding {
		t.Fatalf("%+v", v)
	}
	if r := e.browser().get("/auth/oidc/start"); r.StatusCode != 404 || !strings.Contains(r.Body, "sso_off") {
		t.Fatalf("start: %d %s", r.StatusCode, r.Body)
	}
	if r := e.browser().get("/auth/config"); !strings.Contains(r.Body, `"oidc":false`) {
		t.Fatalf("%s", r.Body)
	}
	// the sessions of the old client end with the settings generation
	if code, _ := b.meta(); code != 401 {
		t.Fatalf("a session of the old client still works: %d", code)
	}
	// no token request was ever made with the stored secret for the new client: the IdP saw nothing of it
	// the secret entered again for the new client brings it back (the IdP of the test knows the old client id only, so it is not signed in here)
	fs.put(e.idpS.URL, "another-client", clientSecret)
	if v := e.svc.SSO(); !v.Active || v.Problem != "" {
		t.Fatalf("%+v", v)
	}
	// without any secret it is "missing", not "bound"
	fs.mu.Lock()
	fs.set = false
	fs.mu.Unlock()
	if v := e.svc.SSO(); v.Active || v.Problem != ProblemSecretMissing {
		t.Fatalf("%+v", v)
	}
}

func TestSSOPinsMustMatchTheFile(t *testing.T) {
	t.Parallel()
	e := newEnv(t, options{nogit: true})
	e.svc.o.Pins = Pins{Issuer: e.idpS.URL, ClientID: clientID}
	if v := e.svc.SSO(); !v.Active || v.Source != SourceEnv {
		t.Fatalf("%+v", v)
	}
	e.setOIDC("client_id: "+clientID, "client_id: other")
	if v := e.svc.SSO(); v.Active || v.Problem != ProblemPinMismatch {
		t.Fatalf("%+v", v)
	}
	if r := e.browser().get("/auth/oidc/start"); r.StatusCode != 404 {
		t.Fatalf("start: %d", r.StatusCode)
	}
}

func TestSettingsProblemIsWrittenOnceAndAgainWhenItChanges(t *testing.T) {
	t.Parallel()
	e, _ := consoleSecretEnv(t, options{})
	count := func(code string) int {
		n := 0
		for _, ev := range e.events() {
			if ev.Event == "settings_problem" && ev.Code == code {
				n++
			}
		}
		return n
	}
	e.svc.PollSSO()
	if count(ProblemSecretBinding) != 0 {
		t.Fatal("an event without a problem")
	}
	e.setOIDC("client_id: "+clientID, "client_id: another-client")
	for range 3 {
		e.svc.PollSSO()
	}
	if count(ProblemSecretBinding) != 1 {
		t.Fatalf("%d events: %+v", count(ProblemSecretBinding), e.events())
	}
	// resolved, then again
	e.setOIDC("client_id: another-client", "client_id: "+clientID)
	e.svc.PollSSO()
	e.setOIDC("client_id: "+clientID, "client_id: third")
	e.svc.PollSSO()
	if count(ProblemSecretBinding) != 2 {
		t.Fatalf("%d", count(ProblemSecretBinding))
	}
	for _, ev := range e.events() {
		if ev.Event == "settings_problem" && (ev.Area != "sso" || ev.Identity != "") {
			t.Fatalf("%+v", ev)
		}
	}
}

func TestACookieOfAnotherIdentityClaimEndsToo(t *testing.T) {
	t.Parallel()
	e := newEnv(t, options{nogit: true})
	b := e.browser()
	b.login("admin", "")
	if code, _ := b.meta(); code != 200 {
		t.Fatalf("%d", code)
	}
	e.setOIDC("client_id: "+clientID, "client_id: "+clientID+"\n    identity_claim: email")
	if code, _ := b.meta(); code != 401 {
		t.Fatalf("a session issued under another identity claim works: %d", code)
	}
}

// ---- the test sign-in

func (e *env) adminIdentity() *auth.Identity {
	return &auth.Identity{ID: "kazuha@kazuha.org", Name: "Kazuha M", Method: auth.MethodOIDC}
}

// runTrial starts a test sign-in for by with oc, then drives the browser b through the provider as user and returns the
// final response (the redirect of the callback).
func (e *env) runTrial(b *browser, by *auth.Identity, oc config.OIDC, secret, user string) (Trial, resp) {
	e.t.Helper()
	tr, err := e.svc.StartTrial(by, oc, secret)
	if err != nil {
		e.t.Fatal(err)
	}
	r1 := b.get(TrialStartPath(tr.ID))
	if r1.StatusCode != 302 {
		return tr, r1
	}
	az, _ := url.Parse(r1.Loc())
	if az.Host == "" || strings.HasPrefix(r1.Loc(), "/") {
		return tr, r1 // went back to the console
	}
	q := az.Query()
	q.Set("user", user)
	az.RawQuery = q.Encode()
	r2 := b.get(az.String())
	if r2.StatusCode != 302 {
		e.t.Fatalf("authorize: %d %s", r2.StatusCode, r2.Body)
	}
	return tr, b.get(r2.Loc())
}

func TestTrialSucceedsEndsInAResultAndChangesNothing(t *testing.T) {
	t.Parallel()
	e, _ := consoleSecretEnv(t, options{})
	b := e.browser()
	b.login("admin", "")
	session := b.cookie(SessionCookie).Value
	live := e.svc.SSO()
	before, _ := os.ReadFile(filepath.Join(e.dir, "rackbook.yml"))
	nEvents := len(e.events())
	// the settings under test: the same provider and client, a tenant list that still holds the administrator's tenant, a label
	oc := e.svc.oidcSettings()
	oc.Label = "Test label"
	tr, r := e.runTrial(b, e.adminIdentity(), oc, "", "admin")
	if r.StatusCode != 303 || r.Loc() != "/admin/signin/sso?sso_test="+tr.ID {
		t.Fatalf("%d %q", r.StatusCode, r.Loc())
	}
	got, ok := e.svc.TrialResult(tr.ID, e.adminIdentity())
	if !ok || got.State != TrialOK || got.Identity != "kazuha@kazuha.org" || got.Role != "admin" || !got.Admin || got.Fingerprint != oc.Fingerprint() {
		t.Fatalf("%+v %v", got, ok)
	}
	if !e.svc.TrialPassed(oc.Fingerprint(), e.adminIdentity()) || e.svc.TrialPassed("another", e.adminIdentity()) || e.svc.TrialPassed(oc.Fingerprint(), &auth.Identity{ID: "ed@kazuha.org"}) {
		t.Fatal("TrialPassed")
	}
	// someone else cannot read it
	if _, ok := e.svc.TrialResult(tr.ID, &auth.Identity{ID: "ed@kazuha.org"}); ok {
		t.Fatal("another person read the result")
	}
	// nothing live changed: the same session, the same settings, the same file, no sign-in event
	if b.cookie(SessionCookie).Value != session {
		t.Fatal("the session cookie changed")
	}
	if code, _ := b.meta(); code != 200 {
		t.Fatalf("the session ended: %d", code)
	}
	if !reflect.DeepEqual(e.svc.SSO(), live) {
		t.Fatalf("%+v became %+v", live, e.svc.SSO())
	}
	after, _ := os.ReadFile(filepath.Join(e.dir, "rackbook.yml"))
	if string(before) != string(after) {
		t.Fatal("the file changed")
	}
	for _, ev := range e.events()[nEvents:] {
		if ev.Event == "login" || ev.Event == "login_refused" {
			t.Fatalf("a test wrote %+v", ev)
		}
	}
	// the test's provider is forgotten, and its secret with it
	e.svc.tests.mu.Lock()
	if e.svc.tests.m[tr.ID].prov != nil {
		t.Error("the provider of a finished test is kept")
	}
	e.svc.tests.mu.Unlock()
}

func TestTrialFailsWithoutTouchingTheLiveSettings(t *testing.T) {
	t.Parallel()
	e, _ := consoleSecretEnv(t, options{})
	b := e.browser()
	b.login("admin", "")
	session := b.cookie(SessionCookie).Value
	live := e.svc.SSO()
	check := func(name, reason string, tr Trial) {
		t.Helper()
		got, ok := e.svc.TrialResult(tr.ID, e.adminIdentity())
		if !ok || got.State != TrialFailed || got.Reason != reason || got.Admin {
			t.Errorf("%s: %+v", name, got)
		}
		if e.svc.TrialPassed(got.Fingerprint, e.adminIdentity()) {
			t.Errorf("%s: a failed test counts as passed", name)
		}
	}
	good := e.svc.oidcSettings()
	// a client secret the provider does not accept
	tr, r := e.runTrial(b, e.adminIdentity(), good, "not-the-secret", "admin")
	if r.StatusCode != 303 {
		t.Fatalf("%d %q", r.StatusCode, r.Loc())
	}
	check("wrong secret", "idp_error", tr)
	// a tenant that is not the administrator's
	bad := good
	bad.AllowedTenants = []string{"99999999-0000-0000-0000-000000000000"}
	tr, _ = e.runTrial(b, e.adminIdentity(), bad, "", "admin")
	check("tenant", "tenant", tr)
	// a claim the token does not carry
	bad = good
	bad.IdentityClaim = "no_such_claim"
	tr, _ = e.runTrial(b, e.adminIdentity(), bad, "", "admin")
	check("claims", "claims", tr)
	// somebody signed in as someone else cannot finish another's test
	other := e.browser()
	other.login("editor", "")
	tr, _ = e.runTrial(other, e.adminIdentity(), good, "", "admin")
	check("another person's session", "session", tr)
	// no session at all
	tr, _ = e.runTrial(e.browser(), e.adminIdentity(), good, "", "admin")
	check("no session", "session", tr)
	// an unknown or expired test goes back to the page with error=expired
	if r := b.get(TrialStartPath("nope")); r.StatusCode != 303 || !strings.Contains(r.Loc(), "error=expired") {
		t.Fatalf("%d %q", r.StatusCode, r.Loc())
	}
	// a finished test cannot be started again
	if r := b.get(TrialStartPath(tr.ID)); r.StatusCode != 303 || !strings.Contains(r.Loc(), "error=expired") {
		t.Fatalf("a finished test restarts: %d %q", r.StatusCode, r.Loc())
	}
	// none of it changed anything live
	if b.cookie(SessionCookie).Value != session || !reflect.DeepEqual(e.svc.SSO(), live) {
		t.Fatal("a failed test changed the live settings")
	}
	if code, _ := b.meta(); code != 200 {
		t.Fatalf("%d", code)
	}
}

func TestTrialNeedsASecretForThatProviderAndIsBounded(t *testing.T) {
	t.Parallel()
	e, _ := consoleSecretEnv(t, options{})
	oc := e.svc.oidcSettings()
	other := oc
	other.ClientID = "another-client"
	// the stored secret is bound to the other client: it is not offered to this one
	if _, err := e.svc.StartTrial(e.adminIdentity(), other, ""); err != ErrTrialNoSecret {
		t.Fatalf("%v", err)
	}
	// a typed one is
	if _, err := e.svc.StartTrial(e.adminIdentity(), other, "typed-for-the-test"); err != nil {
		t.Fatal(err)
	}
	// the environment's secret is for its pinned provider only
	e.svc.o.ClientSecret, e.svc.o.Pins = "env-secret", Pins{Issuer: oc.Issuer, ClientID: oc.ClientID}
	if _, err := e.svc.StartTrial(e.adminIdentity(), other, ""); err != ErrTrialNoSecret {
		t.Fatalf("%v", err)
	}
	if _, err := e.svc.StartTrial(e.adminIdentity(), oc, ""); err != nil {
		t.Fatal(err)
	}
	// not a usable provider
	bad := oc
	bad.Issuer = "http://insecure.example"
	if _, err := e.svc.StartTrial(e.adminIdentity(), bad, "x"); err == nil {
		t.Fatal("an http issuer")
	}
	// at most maxTrial at once
	for range maxTrial {
		_, _ = e.svc.StartTrial(e.adminIdentity(), oc, "")
	}
	if _, err := e.svc.StartTrial(e.adminIdentity(), oc, ""); err != ErrTrialBusy {
		t.Fatalf("%v", err)
	}
	// they expire
	e.clk.Advance(trialTTL + 1)
	if _, err := e.svc.StartTrial(e.adminIdentity(), oc, ""); err != nil {
		t.Fatalf("after the expiry: %v", err)
	}
}
