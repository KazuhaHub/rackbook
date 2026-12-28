package login

import (
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/auth"
)

// loginFresh is login through /auth/oidc/start?fresh=1.
func (b *browser) loginFresh(user, ret string) resp {
	b.t.Helper()
	b.user = user
	if b.e.idp.Mutate == nil {
		// the provider times a sign-in it was asked to force (a test provider says so only when told to)
		b.e.idp.Mutate = func(c map[string]any) { c["auth_time"] = b.e.clk.Now().Unix() }
	}
	start := "/auth/oidc/start?fresh=1"
	if ret != "" {
		start += "&return=" + url.QueryEscape(ret)
	}
	r1 := b.get(start)
	if r1.StatusCode != 302 {
		b.t.Fatalf("start: %d %s", r1.StatusCode, r1.Body)
	}
	az, _ := url.Parse(r1.Loc())
	q := az.Query()
	q.Set("user", user)
	az.RawQuery = q.Encode()
	r2 := b.get(az.String())
	if r2.StatusCode != 302 {
		b.t.Fatalf("authorize: %d %s", r2.StatusCode, r2.Body)
	}
	return b.get(r2.Loc())
}

// sessionOf opens the session cookie the browser holds.
func (e *env) sessionOf(b *browser) session {
	e.t.Helper()
	c := b.cookie(SessionCookie)
	if c == nil {
		e.t.Fatal("no session cookie")
	}
	sess, err := e.svc.codec.open(c.Value)
	if err != nil {
		e.t.Fatal(err)
	}
	return sess
}

// A fresh sign-in asks the provider to prompt for credentials and to time the sign-in; an ordinary one does not.
func TestFreshStartAsksTheProviderToPrompt(t *testing.T) {
	t.Parallel()
	e := newEnv(t, options{})
	b := e.browser()
	b.login("admin", "")
	q := e.idp.LastAuthorize()
	if q == nil || q.Get("prompt") != "" || q.Get("max_age") != "" {
		t.Fatalf("an ordinary sign-in sends neither: %v", q)
	}
	b.loginFresh("admin", "")
	q = e.idp.LastAuthorize()
	if q.Get("prompt") != "login" || q.Get("max_age") != "600" || q.Get("code_challenge") == "" || q.Get("state") == "" {
		t.Fatalf("authorization request of a fresh sign-in: %v", q)
	}
	// any other value of the flag is an ordinary sign-in
	for _, v := range []string{"0", "true", ""} {
		if r := e.browser().get("/auth/oidc/start?fresh=" + v); r.StatusCode != 302 || strings.Contains(r.Loc(), "prompt=") || strings.Contains(r.Loc(), "max_age=") {
			t.Fatalf("fresh=%q: %d %s", v, r.StatusCode, r.Loc())
		}
	}
}

func TestFreshSignInNeedsTheProvidersAuthTime(t *testing.T) {
	t.Parallel()
	now := func() int64 { return time.Now().Unix() }
	cases := []struct {
		name string
		edit func(c map[string]any)
		ok   bool
		why  string // the word the refusal log line carries
	}{
		{"missing", func(c map[string]any) {}, false, "missing"},
		{"old", func(c map[string]any) { c["auth_time"] = now() - 3600 }, false, "before_attempt"},
		{"just before the attempt, within the skew", func(c map[string]any) { c["auth_time"] = now() - 30 }, true, ""},
		{"too far ahead", func(c map[string]any) { c["auth_time"] = now() + 600 }, false, "future"},
		{"not a number", func(c map[string]any) { c["auth_time"] = "yesterday" }, false, "missing"},
		{"zero", func(c map[string]any) { c["auth_time"] = 0 }, false, "missing"},
		{"good", func(c map[string]any) { c["auth_time"] = now() }, true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, options{})
			b := e.browser()
			if r := b.login("admin", ""); r.StatusCode != 303 {
				t.Fatalf("first login %d", r.StatusCode)
			}
			before := b.cookie(SessionCookie).Value
			var sent any // the auth_time the provider put in the token
			e.idp.Mutate = func(c map[string]any) { tc.edit(c); sent = c["auth_time"] }
			r := b.loginFresh("admin", "/c/devices")
			if tc.ok {
				if r.StatusCode != 303 || r.Loc() != "/c/devices" {
					t.Fatalf("%d %q\n%s", r.StatusCode, r.Loc(), e.logs)
				}
				sess := e.sessionOf(b)
				if sess.Fresh == 0 || sess.Fresh > e.clk.Now().Unix() || e.clk.Now().Unix()-sess.Fresh > 60 {
					t.Fatalf("fsh = %d, now %d", sess.Fresh, e.clk.Now().Unix())
				}
				ev := e.last()
				if ev.Event != "login" || len(ev.Detail) != 1 || ev.Detail[0] != "fresh" {
					t.Fatalf("%+v", ev)
				}
				return
			}
			if r.StatusCode != 303 || !strings.HasPrefix(r.Loc(), "/auth/login?") || !strings.Contains(r.Loc(), "error=not_fresh") || !strings.Contains(r.Loc(), "return=%2Fc%2Fdevices") {
				t.Fatalf("%d %q", r.StatusCode, r.Loc())
			}
			if c := b.cookie(SessionCookie); c == nil || c.Value != before {
				t.Fatal("the session they had must stay as it is")
			}
			if e.sessionOf(b).Fresh != 0 {
				t.Fatal("no fresh sign-in was made")
			}
			refusal := ""
			for _, line := range strings.Split(e.logs.String(), "\n") {
				if strings.Contains(line, "did not sign the person in again") {
					refusal = line
				}
			}
			if !strings.Contains(refusal, "auth_time="+tc.why) {
				t.Fatalf("the refusal line must say %s:\n%s", tc.why, e.logs)
			}
			if v, isTime := sent.(int64); isTime && v > 0 && strings.Contains(refusal, strconv.FormatInt(v, 10)) {
				t.Fatalf("the refusal line must not carry the value: %s", refusal)
			}
			evs := e.events()
			ev := evs[len(evs)-1]
			if ev.Event != "login_refused" || ev.Reason != "not_fresh" || ev.Identity != "kazuha@kazuha.org" || ev.Method != "oidc" {
				t.Fatalf("%+v", ev)
			}
			logins := 0
			for _, ev := range evs {
				if ev.Event == "login" {
					logins++
				}
			}
			if logins != 1 {
				t.Fatalf("a refused fresh sign-in must not log in: %d logins", logins)
			}
		})
	}
}

// An ordinary sign-in after a fresh one issues a session without fsh when its token carries no auth_time.
func TestOrdinarySignInAfterAFreshOneIsNotFresh(t *testing.T) {
	t.Parallel()
	e := newEnv(t, options{})
	e.idp.Mutate = func(c map[string]any) { c["auth_time"] = time.Now().Unix() }
	b := e.browser()
	b.loginFresh("admin", "")
	sess := e.sessionOf(b)
	if sess.Fresh == 0 {
		t.Fatal("fresh sign-in")
	}
	// the identity of the session carries it, as the gate reads it
	if id := identityOf(sess); !auth.FreshSignIn(id, e.clk.Now()) {
		t.Fatalf("%+v", id)
	}
	// activity re-seals the session and keeps it
	e.clk.Advance(2 * time.Minute)
	if status, _ := b.meta(); status != 200 {
		t.Fatalf("meta %d", status)
	}
	if got := e.sessionOf(b); got.Fresh != sess.Fresh {
		t.Fatalf("fsh lost on activity: %d, was %d", got.Fresh, sess.Fresh)
	}
	e.idp.Mutate = nil
	b.login("admin", "")
	if got := e.sessionOf(b); got.Fresh != 0 {
		t.Fatalf("an ordinary sign-in must not carry fsh: %+v", got)
	}
	if ev := e.last(); ev.Event != "login" || len(ev.Detail) != 0 {
		t.Fatalf("%+v", ev)
	}
	if id := identityOf(e.sessionOf(b)); !id.FreshAt.IsZero() {
		t.Fatalf("%+v", id)
	}
}

// An ordinary sign-in counts as a fresh one when the provider's auth_time says the person signed in within the window: signing in
// once in the morning is enough. Without an auth_time it does not, and neither does one that is too old.
func TestOrdinarySignInCountsByAuthTime(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		edit func(c map[string]any, now int64) // nil: no auth_time
		want bool
		note string // the auth_time word the login log line carries
	}{
		{"an hour ago", func(c map[string]any, now int64) { c["auth_time"] = now - 3600 }, true, "used"},
		{"one second inside the window", func(c map[string]any, now int64) { c["auth_time"] = now - int64(auth.FreshSignInWindow.Seconds()) + 1 }, true, "used"},
		{"exactly the window", func(c map[string]any, now int64) { c["auth_time"] = now - int64(auth.FreshSignInWindow.Seconds()) }, false, "stale"},
		{"13 hours ago", func(c map[string]any, now int64) { c["auth_time"] = now - 13*3600 }, false, "stale"},
		{"no auth_time", nil, false, "absent"},
		{"within the skew ahead", func(c map[string]any, now int64) { c["iat"], c["auth_time"] = now, now+60 }, true, "used"},
		{"more than the skew ahead", func(c map[string]any, now int64) { c["iat"], c["auth_time"] = now+600, now+61 }, false, "ignored"},
		{"later than a backdated iat", func(c map[string]any, now int64) { c["iat"], c["auth_time"] = now-100, now-39 }, true, "used"},
		{"Entra shape", func(c map[string]any, now int64) { entraShape(c, now, now-3) }, true, "used"},
		{"zero", func(c map[string]any, now int64) { c["auth_time"] = 0 }, false, "absent"},
		{"negative", func(c map[string]any, now int64) { c["auth_time"] = -5 }, false, "absent"},
		{"a string", func(c map[string]any, now int64) { c["auth_time"] = strconv.FormatInt(now, 10) }, false, "absent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, options{})
			if tc.edit != nil {
				e.idp.Mutate = func(c map[string]any) { tc.edit(c, e.clk.Now().Unix()) }
			}
			b := e.browser()
			if r := b.login("admin", ""); r.StatusCode != 303 {
				t.Fatalf("login %d\n%s", r.StatusCode, e.logs)
			}
			if got := auth.FreshSignIn(identityOf(e.sessionOf(b)), e.clk.Now()); got != tc.want {
				t.Fatalf("fresh = %v, want %v (fsh %d)", got, tc.want, e.sessionOf(b).Fresh)
			}
			if want := "auth_time=" + tc.note; !strings.Contains(e.logs.String(), want) || strings.Contains(e.logs.String(), "auth_time=1") {
				t.Fatalf("the login line must carry %s and never the value:\n%s", want, e.logs)
			}
			// the audit says when the sign-in used the provider's auth_time (and it is not a forced one)
			ev := e.last()
			used := len(ev.Detail) == 1 && strings.HasPrefix(ev.Detail[0], "auth_time:")
			if used != (tc.note == "used" || tc.note == "stale") {
				t.Fatalf("audit of auth_time=%s: %+v", tc.note, ev)
			}
			if ev.Event != "login" || (e.sessionOf(b).Fresh != 0) != used {
				t.Fatalf("%+v", ev)
			}
		})
	}
}

// An auth_time a little in the future (clock difference) is kept no later than the server's now.
func TestFreshAtIsCappedAtNow(t *testing.T) {
	t.Parallel()
	e := newEnv(t, options{})
	e.idp.Mutate = func(c map[string]any) { c["auth_time"] = time.Now().Unix() + 30 }
	b := e.browser()
	b.loginFresh("admin", "")
	if sess := e.sessionOf(b); sess.Fresh == 0 || sess.Fresh > e.clk.Now().Unix() {
		t.Fatalf("fsh %d, now %d", sess.Fresh, e.clk.Now().Unix())
	}
}

// The edges of what auth_time may be, against the clock of this server (the attempt began at base); the token's iat plays no part.
func TestFreshSignInAuthTimeBoundaries(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		edit func(c map[string]any, base int64)
		ok   bool
	}{
		{"began-60s", func(c map[string]any, base int64) { c["iat"], c["auth_time"] = base, base-60 }, true},
		{"began-61s", func(c map[string]any, base int64) { c["iat"], c["auth_time"] = base, base-61 }, false},
		{"now+60s", func(c map[string]any, base int64) { c["iat"], c["auth_time"] = base, base+60 }, true},
		{"now+61s", func(c map[string]any, base int64) { c["iat"], c["auth_time"] = base, base+61 }, false},
		{"issued-at+60s", func(c map[string]any, base int64) { c["iat"], c["auth_time"] = base-100, base-40 }, true},
		{"issued-at+61s", func(c map[string]any, base int64) { c["iat"], c["auth_time"] = base-100, base-39 }, true},
		{"Entra shape", func(c map[string]any, base int64) { entraShape(c, base, base-3) }, true},
		{"Entra shape, signed in before the attempt", func(c map[string]any, base int64) { entraShape(c, base, base-200) }, false},
		{"Entra shape, signed in an hour ago", func(c map[string]any, base int64) { entraShape(c, base, base-3600) }, false},
		{"float seconds", func(c map[string]any, base int64) { c["iat"], c["auth_time"] = base, float64(base)+0.5 }, true},
		{"old float", func(c map[string]any, base int64) { c["iat"], c["auth_time"] = base, float64(base)-3600.5 }, false},
		{"numeric string", func(c map[string]any, base int64) { c["iat"], c["auth_time"] = base, strconv.FormatInt(base, 10) }, false},
		{"null", func(c map[string]any, base int64) { c["iat"], c["auth_time"] = base, nil }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, options{})
			b := e.browser()
			base := e.clk.Now().Unix()
			e.idp.Mutate = func(c map[string]any) { tc.edit(c, base) }
			r := b.loginFresh("admin", "")
			if tc.ok != (r.StatusCode == 303 && r.Loc() == "/") {
				t.Fatalf("ok=%v: %d %q", tc.ok, r.StatusCode, r.Loc())
			}
			if !tc.ok && (!strings.Contains(r.Loc(), "error=not_fresh") || b.cookie(SessionCookie) != nil) {
				t.Fatalf("%q", r.Loc())
			}
			if tc.ok {
				if s := e.sessionOf(b); s.Fresh == 0 || s.Fresh > base {
					t.Fatalf("fsh %d, now %d", s.Fresh, base)
				}
			}
		})
	}
}

// entraShape gives the claims the times of a Microsoft Entra ID token: iat and nbf five minutes before now, exp still ahead.
func entraShape(c map[string]any, now, authTime int64) {
	c["iat"], c["nbf"], c["exp"], c["auth_time"] = now-300, now-300, now+3600, authTime
}

// An ID token that is already expired is refused by its check, and the log names it.
func TestExpiredIDTokenIsNamedInTheLog(t *testing.T) {
	t.Parallel()
	e := newEnv(t, options{})
	e.idp.Mutate = func(c map[string]any) {
		now := e.clk.Now().Unix()
		entraShape(c, now, now-3)
		c["exp"] = now - 3
	}
	b := e.browser()
	r := b.loginFresh("admin", "")
	if !strings.Contains(r.Loc(), "error=idp_error") || b.cookie(SessionCookie) != nil {
		t.Fatalf("%d %q", r.StatusCode, r.Loc())
	}
	if !strings.Contains(e.logs.String(), "detail=expired") {
		t.Fatalf("%s", e.logs)
	}
}

// When the provider answers a fresh sign-in with an error, the pending login is dropped and no session is made.
func TestFreshSignInIdentityProviderError(t *testing.T) {
	t.Parallel()
	e := newEnv(t, options{})
	b := e.browser()
	r1 := b.get("/auth/oidc/start?fresh=1")
	if r1.StatusCode != 302 {
		t.Fatalf("start: %d", r1.StatusCode)
	}
	az, _ := url.Parse(r1.Loc())
	state := az.Query().Get("state")
	if az.Query().Get("prompt") != "login" {
		t.Fatalf("%v", az.Query())
	}
	bind := b.cookie(LoginCookie).Value
	if r := b.get("/auth/oidc/callback?error=login_required&state=" + state); r.Loc() != "/auth/login?error=idp_error" {
		t.Fatalf("%q", r.Loc())
	}
	if b.cookie(SessionCookie) != nil {
		t.Fatal("no session")
	}
	b.setCookie(LoginCookie, bind)
	r2 := b.get(r1.Loc())
	if r := b.get(r2.Loc()); r.Loc() != "/auth/login?error=expired" || b.cookie(SessionCookie) != nil {
		t.Fatalf("the dropped login cannot be completed: %q", r.Loc())
	}
}

// An authorization URL whose query cannot be parsed fails the start like any other start error.
func TestFreshAuthURLNeedsAParsableQuery(t *testing.T) {
	t.Parallel()
	if _, err := freshAuthURL("https://idp.example/authorize?state=%zz&x=1", ""); err == nil {
		t.Fatal("a broken query is refused")
	}
	got, err := freshAuthURL("https://idp.example/authorize?state=s&prompt=none&max_age=300", "")
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(got)
	if q := u.Query(); q.Get("prompt") != "login" || q.Get("max_age") != "600" || q.Get("state") != "s" {
		t.Fatalf("%s", got)
	}
}

// A forced sign-in tells the provider who is signing in again, so that the person does not type the name; an ordinary sign-in and
// a browser with no valid session send no name.
func TestFreshStartSendsTheSignInName(t *testing.T) {
	t.Parallel()
	hint := func(b *browser, target string) (string, bool) {
		t.Helper()
		r := b.get(target)
		az, err := url.Parse(r.Loc())
		if err != nil || r.StatusCode != 302 {
			t.Fatalf("%s: %d %q", target, r.StatusCode, r.Loc())
		}
		return az.Query().Get("login_hint"), az.Query().Has("login_hint")
	}
	const fresh = "/auth/oidc/start?fresh=1"

	e := newEnv(t, options{})
	b := e.browser()
	if h, sent := hint(b, fresh); sent {
		t.Fatalf("no session: %q", h)
	}
	b.login("admin", "")
	if h, _ := hint(b, fresh); h != "kazuha@kazuha.org" {
		t.Fatalf("the session's sign-in name: %q", h)
	}
	if h, sent := hint(b, "/auth/oidc/start"); sent {
		t.Fatalf("an ordinary sign-in: %q", h)
	}
	if h, sent := hint(b, fresh+"&login_hint=other%40example.org"); !sent || h != "kazuha@kazuha.org" {
		t.Fatalf("the name comes from the session, not from the link: %q", h)
	}
	// the hint does not bind who signs in: the identity is the ID token's
	if r := b.loginFresh("editor", ""); r.StatusCode != 303 || e.sessionOf(b).ID == "kazuha@kazuha.org" {
		t.Fatalf("another account may sign in: %d %q", r.StatusCode, r.Loc())
	}

	// Only a session that is valid now gives a name, and only when the identity is a sign-in name. Every case starts from one that does.
	var now int64
	for _, c := range []struct {
		name   string
		oidc   string
		change func(*session)
		cookie func(string) string
		want   string
	}{
		{name: "a valid session", want: "someone@example.org"},
		{name: "a name with no domain", change: func(s *session) { s.ID = "alice" }, want: "alice"},
		{name: "upn", oidc: "    identity_claim: upn\n", change: func(s *session) { s.Clm = "upn" }, want: "someone@example.org"},
		{name: "email", oidc: "    identity_claim: email\n", change: func(s *session) { s.Clm = "email" }, want: "someone@example.org"},
		{name: "a signature that does not verify", cookie: func(v string) string {
			p, _, _ := strings.Cut(v, ".")
			return p + ".AAAA"
		}},
		{name: "expired", change: func(s *session) { s.Issued, s.Seen = now-400*86400, now-400*86400 }},
		{name: "another issuer", change: func(s *session) { s.Iss = "https://other.example" }},
		{name: "another client", change: func(s *session) { s.Cli = "other" }},
		{name: "an Entra guest", change: func(s *session) { s.ID = "someone_example.org#ext#@tenant.example" }},
		{name: "a subject", oidc: "    identity: subject\n", change: func(s *session) { s.Clm = "sub" }},
		{name: "a display name", oidc: "    identity_claim: name\n", change: func(s *session) { s.Clm = "name" }},
	} {
		ce := newEnv(t, options{oidc: c.oidc}) // one each: sign-in starts are rate limited
		now = ce.clk.Now().Unix()
		sess := session{ID: "someone@example.org", Method: auth.MethodOIDC, Clm: "preferred_username", Iss: ce.idp.Issuer, Cli: clientID, Issued: now, Seen: now}
		if c.change != nil {
			c.change(&sess)
		}
		v, err := ce.svc.codec.seal(sess)
		if err != nil {
			t.Fatal(err)
		}
		if c.cookie != nil {
			v = c.cookie(v)
		}
		cb := ce.browser()
		cb.setCookie(SessionCookie, v)
		if h, sent := hint(cb, fresh); h != c.want || sent != (c.want != "") {
			t.Errorf("%s: login_hint %q (sent %v), want %q", c.name, h, sent, c.want)
		}
	}

	// a passkey session that is live gives no name, even if it named a claim: its person did not sign in at the provider
	pe := newEnv(t, options{passkeys: true, nogit: true})
	dev := pe.enrolled("admin")
	pb := pe.browser()
	if r := dev.login(pb, ""); r.StatusCode != 200 {
		t.Fatalf("passkey login: %d %s", r.StatusCode, r.Body)
	}
	ps := pe.sessionOf(pb)
	ps.Clm = "preferred_username"
	v, err := pe.svc.codec.seal(ps)
	if err != nil {
		t.Fatal(err)
	}
	pb.setCookie(SessionCookie, v)
	if st, _ := pb.meta(); st != 200 || ps.Method != auth.MethodPasskey {
		t.Fatalf("the passkey session is live: %d %s", st, ps.Method)
	}
	if h, sent := hint(pb, fresh); sent {
		t.Errorf("a passkey session: %q", h)
	}
}
