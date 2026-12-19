package login

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"

	"github.com/kazuhahub/rackbook/internal/accounts"
	"github.com/kazuhahub/rackbook/internal/auth"
)

// The fresh sign-in of every method (auth.FreshSignIn): single sign-on is tested in fresh_test.go. Here a passkey session and a local
// account.

// identityOfBrowser is the identity the session service makes of the browser's cookie, as the console's middleware sees it.
func (e *env) identityOfBrowser(b *browser) *auth.Identity {
	e.t.Helper()
	c := b.cookie(SessionCookie)
	if c == nil {
		e.t.Fatal("no session cookie")
	}
	r := httptest.NewRequest("GET", "/api/meta", nil)
	r.AddCookie(c)
	id, err := e.svc.Identify(nil, r)
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

// fresh runs the confirmation ceremony of a passkey session and returns the answer of its finish step.
func (d *device) fresh(b *browser) (begin, finish resp) {
	d.e.t.Helper()
	begin = b.postJSON(auth.PasskeyFreshPath+"/begin", `{}`)
	if begin.StatusCode != 200 {
		return begin, resp{}
	}
	var c ceremony
	if err := json.Unmarshal([]byte(begin.Body), &c); err != nil {
		d.e.t.Fatal(err)
	}
	opts, err := virtualwebauthn.ParseAssertionOptions(string(c.Options))
	if err != nil {
		d.e.t.Fatal(err)
	}
	body := virtualwebauthn.CreateAssertionResponse(d.rp, d.auth, d.cred, *opts)
	return begin, b.postJSON(auth.PasskeyFreshPath+"/finish?ceremony="+url.QueryEscape(c.Ceremony), body)
}

// enrolled is a device enrolled for the person, who signs in through single sign-on to do it.
func (e *env) enrolled(user string) *device {
	e.t.Helper()
	b := e.browser()
	b.login(user, "")
	d := e.newDevice()
	if fin := d.enrol(b, "key"); fin.StatusCode != 201 {
		e.t.Fatalf("enrol: %d %s", fin.StatusCode, fin.Body)
	}
	return d
}

// A passkey login is a fresh sign-in when the assertion verified the person (a PIN or a biometric), and only then.
func TestPasskeyLoginIsFreshOnlyWithUserVerification(t *testing.T) {
	t.Parallel()
	e := newEnv(t, options{passkeys: true, nogit: true})
	dev := e.enrolled("admin")
	b := e.browser()
	if r := dev.login(b, ""); r.StatusCode != 200 {
		t.Fatalf("login: %d %s", r.StatusCode, r.Body)
	}
	id := e.identityOfBrowser(b)
	if id.Method != auth.MethodPasskey || id.FreshAt.IsZero() || !auth.FreshSignIn(id, e.clk.Now()) {
		t.Fatalf("a verified passkey login is a fresh sign-in: %+v", id)
	}
	// the same person with an authenticator that does not verify the user (user verification is only preferred at sign-in)
	dev.auth.Options.UserNotVerified = true
	b2 := e.browser()
	if r := dev.login(b2, ""); r.StatusCode != 200 {
		t.Fatalf("login without verification: %d %s", r.StatusCode, r.Body)
	}
	id = e.identityOfBrowser(b2)
	if !id.FreshAt.IsZero() || auth.FreshSignIn(id, e.clk.Now()) {
		t.Fatalf("an unverified passkey login is not fresh: %+v", id)
	}
	// and it ages out like any other
	e.keepAlive(b, auth.FreshSignInWindow-time.Minute)
	if !auth.FreshSignIn(e.identityOfBrowser(b), e.clk.Now()) {
		t.Fatal("still fresh just inside the window")
	}
	e.keepAlive(b, 2*time.Minute)
	if auth.FreshSignIn(e.identityOfBrowser(b), e.clk.Now()) {
		t.Fatal("no longer fresh after the window")
	}
}

// A new assertion with user verification renews the fresh time of a passkey session, and nothing else about it.
func TestPasskeyFreshAssertionRenewsTheSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t, options{passkeys: true, nogit: true})
	dev := e.enrolled("admin")
	dev.auth.Options.UserNotVerified = true
	b := e.browser()
	if r := dev.login(b, ""); r.StatusCode != 200 {
		t.Fatalf("login: %d %s", r.StatusCode, r.Body)
	}
	before := e.sessionOf(b)
	if auth.FreshSignIn(e.identityOfBrowser(b), e.clk.Now()) {
		t.Fatal("not fresh before the confirmation")
	}
	// the ceremony asks for user verification whatever the sign-in did
	dev.auth.Options.UserNotVerified = false
	begin, fin := dev.fresh(b)
	if !strings.Contains(begin.Body, `"userVerification":"required"`) {
		t.Fatalf("the confirmation must require user verification: %s", begin.Body)
	}
	if fin.StatusCode != 200 || !strings.Contains(fin.Body, `"ok":true`) {
		t.Fatalf("finish: %d %s\n%s", fin.StatusCode, fin.Body, e.logs)
	}
	id := e.identityOfBrowser(b)
	if !auth.FreshSignIn(id, e.clk.Now()) || !id.FreshAt.Equal(e.clk.Now().Truncate(time.Second)) {
		t.Fatalf("fresh after the confirmation: %+v (now %s)", id, e.clk.Now())
	}
	after := e.sessionOf(b)
	if after.Issued != before.Issued || after.ID != before.ID || after.Cred != before.Cred || after.Method != auth.MethodPasskey {
		t.Fatalf("the confirmation must not extend or change the session: %+v -> %+v", before, after)
	}
	if ev := e.last(); ev.Event != "reauth" || ev.Method != auth.MethodPasskey || ev.Identity != "kazuha@kazuha.org" {
		t.Fatalf("audit: %+v", ev)
	}
	// it ages out again, in a session kept alive by activity (which must not renew it)
	e.keepAlive(b, auth.FreshSignInWindow+time.Minute)
	if auth.FreshSignIn(e.identityOfBrowser(b), e.clk.Now()) {
		t.Fatal("it ages out again")
	}
	// and a stale fresh time is renewed by a new assertion with user verification
	staleAt := e.identityOfBrowser(b).FreshAt
	if staleAt.IsZero() || !staleAt.Equal(id.FreshAt) {
		t.Fatalf("activity moved the fresh time: %s, was %s", staleAt, id.FreshAt)
	}
	if _, fin := dev.fresh(b); fin.StatusCode != 200 || !strings.Contains(fin.Body, `"ok":true`) {
		t.Fatalf("renewing a stale fresh time: %d %s", fin.StatusCode, fin.Body)
	}
	if renewed := e.identityOfBrowser(b); !auth.FreshSignIn(renewed, e.clk.Now()) || !renewed.FreshAt.After(staleAt) {
		t.Fatalf("fresh again after the assertion: %+v", renewed)
	}
}

func TestPasskeyFreshAssertionRefusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t, options{passkeys: true, nogit: true})
	dev := e.enrolled("admin")
	other := e.enrolled("editor")
	b := e.browser()
	dev.auth.Options.UserNotVerified = true
	if r := dev.login(b, ""); r.StatusCode != 200 {
		t.Fatalf("login: %d %s", r.StatusCode, r.Body)
	}
	stale := func(why string) {
		t.Helper()
		if auth.FreshSignIn(e.identityOfBrowser(b), e.clk.Now()) {
			t.Fatalf("%s: the session became fresh", why)
		}
	}
	// the assertion did not verify the person
	if _, fin := dev.fresh(b); fin.StatusCode != 401 || !strings.Contains(fin.Body, "passkey_failed") {
		t.Fatalf("no user verification: %d %s", fin.StatusCode, fin.Body)
	}
	stale("no user verification")
	// the assertion is a valid one of another person
	if _, fin := other.fresh(b); fin.StatusCode != 401 {
		t.Fatalf("another person's passkey: %d %s", fin.StatusCode, fin.Body)
	}
	stale("another person's passkey")
	// a single sign-on session has no passkey to confirm with, and no session has nothing to confirm
	sso := e.browser()
	sso.login("admin", "")
	if r := sso.postJSON(auth.PasskeyFreshPath+"/begin", `{}`); r.StatusCode != 403 || !strings.Contains(r.Body, "passkey_session_only") {
		t.Fatalf("an SSO session: %d %s", r.StatusCode, r.Body)
	}
	if r := e.browser().postJSON(auth.PasskeyFreshPath+"/begin", `{}`); r.StatusCode != 401 {
		t.Fatalf("no session: %d %s", r.StatusCode, r.Body)
	}
	// cross-site posts are refused by the write guard, as for the other /auth posts
	if r := b.do("POST", auth.PasskeyFreshPath+"/begin", map[string]string{"Sec-Fetch-Site": "cross-site", "Content-Type": "application/json"}, strings.NewReader("{}")); r.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site: %d", r.StatusCode)
	}
}

// A local account's sign-in is its password and second factor, so the time of it is its fresh time; but an account with no second
// factor is never fresh, however recently it signed in.
func TestLocalSessionIsFreshOnlyWithASecondFactor(t *testing.T) {
	t.Parallel()
	e := newEnv(t, options{local: true, nogit: true, roles: localRoles})
	e.addLocal("alice", accounts.StateActive)
	b := e.localBrowser("alice")
	id := e.identityOfBrowser(b)
	if id.Method != auth.MethodLocal || id.FreshAt.IsZero() || !id.NoSecondFactor || auth.FreshSignIn(id, e.clk.Now()) {
		t.Fatalf("no second factor: %+v", id)
	}
	// an authenticator makes it fresh: the same session, no new sign-in
	e.changeLocal("alice", "factor_added", func(a *accounts.Account) {
		a.TOTP = &accounts.TOTP{Secret: []byte("12345678901234567890"), Added: e.clk.Now()}
	})
	b = e.localBrowser("alice")
	id = e.identityOfBrowser(b)
	if id.NoSecondFactor || !auth.FreshSignIn(id, e.clk.Now()) {
		t.Fatalf("with an authenticator: %+v", id)
	}
	// it is the time of the last full authentication that counts
	e.keepAlive(b, auth.FreshSignInWindow-time.Minute)
	if !auth.FreshSignIn(e.identityOfBrowser(b), e.clk.Now()) {
		t.Fatal("fresh just inside the window")
	}
	e.keepAlive(b, 2*time.Minute)
	if auth.FreshSignIn(e.identityOfBrowser(b), e.clk.Now()) {
		t.Fatal("not fresh after the window")
	}
	// removing the last factor takes the freshness away at once, though the session goes on
	e.localBrowser("alice")
	e.changeLocal("alice", "factor_removed", func(a *accounts.Account) { a.TOTP = nil })
	b = e.localBrowser("alice")
	if id := e.identityOfBrowser(b); !id.NoSecondFactor || auth.FreshSignIn(id, e.clk.Now()) {
		t.Fatalf("after removing the factor: %+v", id)
	}
}

// assertion begins a ceremony at beginPath and answers it with the device, returning the ceremony and the body of the assertion.
func (d *device) assertion(b *browser, beginPath string) (string, string) {
	d.e.t.Helper()
	begin := b.postJSON(beginPath, `{}`)
	if begin.StatusCode != 200 {
		d.e.t.Fatalf("begin %s: %d %s", beginPath, begin.StatusCode, begin.Body)
	}
	var c ceremony
	if err := json.Unmarshal([]byte(begin.Body), &c); err != nil {
		d.e.t.Fatal(err)
	}
	opts, err := virtualwebauthn.ParseAssertionOptions(string(c.Options))
	if err != nil {
		d.e.t.Fatal(err)
	}
	return c.Ceremony, virtualwebauthn.CreateAssertionResponse(d.rp, d.auth, d.cred, *opts)
}

// A sign-in ceremony only prefers user verification, so an assertion that did not verify the person completes it; finishing the
// confirmation with it must fail, because the confirmation checks the flag itself and not only what the ceremony asked for.
func TestPasskeyFreshRefusesASignInCeremonyWithoutUserVerification(t *testing.T) {
	t.Parallel()
	e := newEnv(t, options{passkeys: true, nogit: true})
	dev := e.enrolled("admin")
	b := e.browser()
	dev.auth.Options.UserNotVerified = true // a verified sign-in would already be fresh
	if r := dev.login(b, ""); r.StatusCode != 200 {
		t.Fatalf("login: %d %s", r.StatusCode, r.Body)
	}
	cer, body := dev.assertion(b, "/auth/passkey/begin")
	if fin := b.postJSON(auth.PasskeyFreshPath+"/finish?ceremony="+url.QueryEscape(cer), body); fin.StatusCode != 401 {
		t.Fatalf("an unverified assertion of a sign-in ceremony: %d %s", fin.StatusCode, fin.Body)
	}
	if auth.FreshSignIn(e.identityOfBrowser(b), e.clk.Now()) {
		t.Fatal("the session became fresh")
	}
}

// A ceremony and its assertion are used once: sending the same pair again is refused, and does not move the fresh time.
func TestPasskeyFreshAssertionCannotBeReplayed(t *testing.T) {
	t.Parallel()
	e := newEnv(t, options{passkeys: true, nogit: true})
	dev := e.enrolled("admin")
	b := e.browser()
	if r := dev.login(b, ""); r.StatusCode != 200 {
		t.Fatalf("login: %d %s", r.StatusCode, r.Body)
	}
	cer, body := dev.assertion(b, auth.PasskeyFreshPath+"/begin")
	target := auth.PasskeyFreshPath + "/finish?ceremony=" + url.QueryEscape(cer)
	if fin := b.postJSON(target, body); fin.StatusCode != 200 {
		t.Fatalf("the first time: %d %s", fin.StatusCode, fin.Body)
	}
	at := e.identityOfBrowser(b).FreshAt
	e.clk.Advance(5 * time.Minute)
	if fin := b.postJSON(target, body); fin.StatusCode != 401 {
		t.Fatalf("the same ceremony and assertion again: %d %s", fin.StatusCode, fin.Body)
	}
	if got := e.identityOfBrowser(b).FreshAt; !got.Equal(at) {
		t.Fatalf("the replay moved the fresh time: %s -> %s", at, got)
	}
}

// keepAlive moves the clock on by d in steps shorter than the idle limit, with a request to the app at each step, so that the session
// stays alive the whole time. Activity re-seals the session; it must not renew the fresh sign-in.
func (e *env) keepAlive(b *browser, d time.Duration) {
	e.t.Helper()
	for d > 0 {
		step := min(d, 5*time.Hour)
		e.clk.Advance(step)
		d -= step
		if status, _ := b.meta(); status != 200 {
			e.t.Fatalf("the session ended while kept alive: %d", status)
		}
	}
}
