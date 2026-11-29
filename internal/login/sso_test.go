package login

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
	other := oc
	other.Label = "x"
	otherClaim := oc
	otherClaim.NameClaim = "other"
	if !e.svc.TrialPassed(oc, "", e.adminIdentity()) || !e.svc.TrialPassed(other, "", e.adminIdentity()) || e.svc.TrialPassed(otherClaim, "", e.adminIdentity()) ||
		e.svc.TrialPassed(oc, "", &auth.Identity{ID: "ed@kazuha.org"}) {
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
	check := func(name, reason string, tr Trial, oc config.OIDC, typed string) {
		t.Helper()
		got, ok := e.svc.TrialResult(tr.ID, e.adminIdentity())
		if !ok || got.State != TrialFailed || got.Reason != reason || got.Admin {
			t.Errorf("%s: %+v", name, got)
		}
		if e.svc.TrialPassed(oc, typed, e.adminIdentity()) {
			t.Errorf("%s: a failed test counts as passed", name)
		}
	}
	good := e.svc.oidcSettings()
	// a client secret the provider does not accept
	tr, r := e.runTrial(b, e.adminIdentity(), good, "not-the-secret", "admin")
	if r.StatusCode != 303 {
		t.Fatalf("%d %q", r.StatusCode, r.Loc())
	}
	check("wrong secret", "idp_error", tr, good, "not-the-secret")
	// a tenant that is not the administrator's
	bad := good
	bad.AllowedTenants = []string{"99999999-0000-0000-0000-000000000000"}
	tr, _ = e.runTrial(b, e.adminIdentity(), bad, "", "admin")
	check("tenant", "tenant", tr, bad, "")
	// a claim the token does not carry
	bad = good
	bad.IdentityClaim = "no_such_claim"
	tr, _ = e.runTrial(b, e.adminIdentity(), bad, "", "admin")
	check("claims", "claims", tr, bad, "")
	// somebody signed in as someone else cannot finish another's test
	other := e.browser()
	other.login("editor", "")
	tr, _ = e.runTrial(other, e.adminIdentity(), good, "", "admin")
	check("another person's session", "session", tr, good, "")
	// no session at all
	tr, _ = e.runTrial(e.browser(), e.adminIdentity(), good, "", "admin")
	check("no session", "session", tr, good, "")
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

// ---- a test sign-in while single sign-on is off (a first setup, a fix)

func TestTrialWorksWhileSSOIsOff(t *testing.T) {
	t.Parallel()
	for name, prep := range map[string]func(e *env, fs *fakeSecrets){
		"no secret stored":           func(e *env, fs *fakeSecrets) { fs.mu.Lock(); fs.set = false; fs.mu.Unlock() },
		"a secret of another client": func(e *env, fs *fakeSecrets) { fs.put(e.idpS.URL, "another-client", clientSecret) },
	} {
		e, fs := consoleSecretEnv(t, options{})
		b := e.browser()
		b.login("admin", "") // signed in while SSO still works
		prep(e, fs)
		if v := e.svc.SSO(); v.Active {
			t.Fatalf("%s: SSO is on: %+v", name, v)
		}
		if r := e.browser().get("/auth/oidc/start"); r.StatusCode != 404 {
			t.Fatalf("%s: a real sign-in start while SSO is off: %d", name, r.StatusCode)
		}
		oc := e.svc.oidcSettings()
		// no secret for it: one must be typed
		if _, err := e.svc.StartTrial(e.adminIdentity(), oc, ""); err != ErrTrialNoSecret {
			t.Fatalf("%s: %v", name, err)
		}
		session := b.cookie(SessionCookie).Value
		tr, r := e.runTrial(b, e.adminIdentity(), oc, clientSecret, "admin")
		if r.StatusCode != 303 || r.Loc() != "/admin/signin/sso?sso_test="+tr.ID {
			t.Fatalf("%s: %d %q", name, r.StatusCode, r.Loc())
		}
		got, ok := e.svc.TrialResult(tr.ID, e.adminIdentity())
		if !ok || got.State != TrialOK || !got.Admin {
			t.Fatalf("%s: %+v", name, got)
		}
		// still off, nothing issued
		if e.svc.SSO().Active || b.cookie(SessionCookie).Value != session {
			t.Fatalf("%s: the test changed something live", name)
		}
	}
	// a real callback while SSO is off is still refused
	e, _ := consoleSecretEnv(t, options{})
	e.svc.o.Secrets = &fakeSecrets{}
	if r := e.browser().get("/auth/oidc/callback?state=x&code=y"); r.StatusCode != 404 {
		t.Fatalf("%d", r.StatusCode)
	}
}

func TestTrialWithTheWrongSecretFailsWhileSSOIsOff(t *testing.T) {
	t.Parallel()
	e, fs := consoleSecretEnv(t, options{})
	b := e.browser()
	b.login("admin", "")
	fs.mu.Lock()
	fs.set = false
	fs.mu.Unlock()
	tr, _ := e.runTrial(b, e.adminIdentity(), e.svc.oidcSettings(), "not-the-secret", "admin")
	if got, _ := e.svc.TrialResult(tr.ID, e.adminIdentity()); got.State != TrialFailed || got.Reason != "idp_error" {
		t.Fatalf("%+v", got)
	}
}

// ---- one snapshot per callback

func TestACallbackIsOfOneProviderWhateverChangesDuringTheExchange(t *testing.T) {
	t.Parallel()
	e, _ := consoleSecretEnv(t, options{})
	// while the provider issues the token, rackbook.yml is pushed with another client id: the sign-in was begun and exchanged for the old one
	changed := false
	e.idp.Mutate = func(c map[string]any) {
		if !changed {
			changed = true
			e.setOIDC("client_id: "+clientID, "client_id: another-client")
		}
	}
	b := e.browser()
	if r := b.login("admin", ""); r.Loc() != "/" {
		t.Fatalf("%q", r.Loc())
	}
	// the session is stamped with the client the exchange used, so under the new settings it is of the old generation and ends
	if code, _ := b.meta(); code != 401 {
		t.Fatalf("a login that mixed two providers works: %d", code)
	}
}

// ---- the fingerprint covers the secret

func TestTrialVouchesForTheSecretItWasMadeWith(t *testing.T) {
	t.Parallel()
	e, _ := consoleSecretEnv(t, options{})
	b := e.browser()
	b.login("admin", "")
	oc := e.svc.oidcSettings()
	tr, _ := e.runTrial(b, e.adminIdentity(), oc, "", "admin") // with the stored secret
	got, _ := e.svc.TrialResult(tr.ID, e.adminIdentity())
	if got.State != TrialOK {
		t.Fatalf("%+v", got)
	}
	if got.Fingerprint != oc.Fingerprint() || strings.Contains(got.Fingerprint, ".") {
		t.Fatalf("the result carries more than the settings' fingerprint: %q", got.Fingerprint)
	}
	if !e.svc.TrialPassed(oc, "", e.adminIdentity()) {
		t.Fatal("the secret in use is the one tested")
	}
	// a typed secret, even the same value, is not the stored secret's test: a probe with typed guesses learns nothing from a test made
	// with the stored one
	if e.svc.TrialPassed(oc, clientSecret, e.adminIdentity()) || e.svc.TrialPassed(oc, "a-different-secret", e.adminIdentity()) {
		t.Fatal("a typed secret is vouched for by a test made with the stored one")
	}
	// a test made with a typed secret vouches for that value only
	tr, _ = e.runTrial(b, e.adminIdentity(), oc, clientSecret, "admin")
	if g, _ := e.svc.TrialResult(tr.ID, e.adminIdentity()); g.State != TrialOK {
		t.Fatalf("%+v", g)
	}
	if !e.svc.TrialPassed(oc, clientSecret, e.adminIdentity()) || e.svc.TrialPassed(oc, "a-different-secret", e.adminIdentity()) {
		t.Fatal("a typed secret is vouched for by its own test only")
	}
	// nothing a client can see holds the secret or a hash of it
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), e.svc.secretBind(clientSecret)) || strings.Contains(string(raw), clientSecret) {
		t.Fatalf("%s", raw)
	}
}

// ---- the provider's connections never reach a metadata address

func TestTheProviderPolicyRefusesMetadataAndLinkLocalAndAllowsTheRest(t *testing.T) {
	t.Parallel()
	for ip, refused := range map[string]bool{
		"169.254.169.254": true, "169.254.0.1": true, "fe80::1": true, "fd00:ec2::254": true, "100.100.100.200": true, "192.0.0.192": true,
		"168.63.129.16": true, "::ffff:169.254.169.254": true,
		// an IPv4 address behind a gateway form is the IPv4 address: NAT64, 6to4 and the IPv4-compatible form
		"64:ff9b::a9fe:a9fe": true, "2002:a9fe:a9fe::1": true, "::169.254.169.254": true, "64:ff9b::6464:64c8": true, "2002:6464:64c8::1": true, "0.0.0.0": true, "224.0.0.1": true,
		// a LAN, a tailnet, the host itself and a unique-local network are ordinary homes of an identity provider
		"10.1.2.3": false, "192.168.1.1": false, "172.16.0.9": false, "100.64.1.1": false, "100.101.102.103": false, "127.0.0.1": false, "::1": false, "fd00::1": false, "8.8.8.8": false,
		"64:ff9b::808:808": false, "2002:808:808::1": false, "::10.0.0.1": false, "2001:db8::1": false,
	} {
		addr, err := netip.ParseAddr(ip)
		if err != nil {
			t.Fatal(err)
		}
		if got := refusedAddress(addr); got != refused {
			t.Errorf("%s: refused=%v, want %v", ip, got, refused)
		}
	}
}

func TestTestAndLiveProviderShareThePolicyAtDialTime(t *testing.T) {
	t.Parallel()
	e := newEnv(t, options{nogit: true})
	// the client of the login (the one the live provider and the tests use) is guarded
	for _, issuer := range []string{"https://169.254.169.254/", "https://[fe80::1]/", "https://[fd00:ec2::254]/", "https://100.100.100.200/"} {
		oc := e.svc.oidcSettings()
		oc.Issuer = issuer
		if _, err := e.svc.StartTrial(e.adminIdentity(), oc, "typed"); err == nil {
			t.Errorf("%s: a test reached a metadata address", issuer)
		}
		resp, err := e.svc.client.Get(issuer)
		if resp != nil {
			resp.Body.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "refused") {
			t.Errorf("%s: the live client: %v", issuer, err)
		}
	}
	if n := len(e.svc.tests.m); n != 0 {
		t.Errorf("%d refused tests kept their slot", n)
	}
	// the provider of the test env is on 127.0.0.1: loopback is allowed, for a test and for the live login alike
	if _, err := e.svc.StartTrial(e.adminIdentity(), e.svc.oidcSettings(), "typed"); err != nil {
		t.Fatalf("a loopback provider: %v", err)
	}
	if _, err := e.svc.provider(); err != nil {
		t.Fatalf("the live provider on loopback: %v", err)
	}
	// the proxy of the environment is kept
	if tr, ok := guardedClient(nil).Transport.(*http.Transport); !ok || tr.Proxy == nil {
		t.Fatal("the environment's proxy is not honoured")
	}
}

// ---- the limit holds under concurrency

func TestTrialLimitHoldsConcurrently(t *testing.T) {
	t.Parallel()
	e, _ := consoleSecretEnv(t, options{})
	oc := e.svc.oidcSettings()
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for range maxTrial * 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := e.svc.StartTrial(e.adminIdentity(), oc, ""); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if ok != maxTrial {
		t.Fatalf("%d tests started, the limit is %d", ok, maxTrial)
	}
}

// ---- an old cookie

func TestACookieWithoutTheClientEndsWhenTheProviderIsKnownToHaveChanged(t *testing.T) {
	t.Parallel()
	e := newEnv(t, options{nogit: true})
	for name, sess := range map[string]session{
		"no client id": {ID: "kazuha@kazuha.org", Method: "oidc", Iss: e.idpS.URL, Clm: "preferred_username"},
		"no claim":     {ID: "kazuha@kazuha.org", Method: "oidc", Iss: e.idpS.URL, Cli: clientID},
	} {
		if e.svc.sameSSOGeneration(sess) {
			t.Errorf("%s: survives", name)
		}
	}
	if !e.svc.sameSSOGeneration(session{Iss: e.idpS.URL, Cli: clientID, Clm: "preferred_username"}) {
		t.Error("a whole cookie of the provider in force ends")
	}
}

// A redirect that leaves https, or points at a metadata address, is refused: with a proxy only the proxy is checked when the connection is made.
func TestRedirectsOutOfHTTPSOrToMetadataAreRefused(t *testing.T) {
	t.Parallel()
	for name, target := range map[string]string{
		"plain http": "http://example.com/.well-known/openid-configuration", "a metadata literal": "https://169.254.169.254/latest/meta-data/",
		"a metadata literal over IPv6": "https://[fd00:ec2::254]/", "NAT64 metadata": "https://[64:ff9b::a9fe:a9fe]/",
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target, http.StatusFound) }))
		defer srv.Close()
		c := guardedClient(srv.Client())
		resp, err := c.Get(srv.URL)
		if resp != nil {
			resp.Body.Close()
		}
		if err == nil {
			t.Errorf("%s: the redirect was followed", name)
		}
	}
	// a redirect that stays on https and on an allowed address is followed
	var final *httptest.Server
	final = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, final.URL+"/end", http.StatusFound)
			return
		}
		w.Write([]byte("ok"))
	}))
	defer final.Close()
	resp, err := guardedClient(final.Client()).Get(final.URL + "/start")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}
