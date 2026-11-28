package localauth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/kazuhahub/rackbook/internal/accounts"
	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/config"
)

// A fake siteverify endpoint on 127.0.0.1: no test talks to a real provider. The tokens it is given say what it answers.
type fakeProvider struct {
	t   *testing.T
	srv *httptest.Server

	mu      sync.Mutex
	forms   []url.Values
	respond func(token string) (status int, body any)
	hold    chan struct{} // when set, every call waits for it
	inside  atomic.Int32
	maxIn   atomic.Int32
}

const (
	testSecret  = "turnstile-test-secret-0123456789"
	testSiteKey = "1x00000000000000000000AA" // the key Cloudflare publishes for tests that always pass
)

func newFakeProvider(t *testing.T) *fakeProvider {
	f := &fakeProvider{t: t}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeProvider) serve(w http.ResponseWriter, r *http.Request) {
	n := f.inside.Add(1)
	defer f.inside.Add(-1)
	for {
		m := f.maxIn.Load()
		if n <= m || f.maxIn.CompareAndSwap(m, n) {
			break
		}
	}
	_ = r.ParseForm()
	f.mu.Lock()
	f.forms = append(f.forms, r.PostForm)
	respond, hold := f.respond, f.hold
	f.mu.Unlock()
	if hold != nil {
		<-hold
	}
	token := r.PostForm.Get("response")
	status, body := http.StatusOK, any(map[string]any{"success": false, "error-codes": []string{"invalid-input-response"}})
	if respond != nil {
		status, body = respond(token)
	} else if token == "good" {
		body = map[string]any{"success": true, "hostname": "rackbook.test", "action": "login", "cdata": ""}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (f *fakeProvider) setRespond(fn func(token string) (int, any)) {
	f.mu.Lock()
	f.respond = fn
	f.mu.Unlock()
}

func (f *fakeProvider) calls() []url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]url.Values(nil), f.forms...)
}

// ok answers a token with a success on the right host, echoing the action and cdata the widget would have been given.
func ok(action, cdata string) map[string]any {
	return map[string]any{"success": true, "hostname": "rackbook.test", "action": action, "cdata": cdata}
}

type capEnv struct {
	*env
	fp   *fakeProvider
	logs *syncBuf
}

// newCapEnv is an environment with the CAPTCHA on, the fake provider behind the siteverify calls and the secret from the
// environment of the deployment.
func newCapEnv(t *testing.T, authYAML string, fp *fakeProvider) *capEnv {
	t.Helper()
	logs := &syncBuf{}
	e := newEnv(t, envOpts{auth: authYAML, mutate: func(o *Options) {
		o.Logger = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		o.EnvCaptchaSecret = accounts.Secret(testSecret)
		o.SkipProbe = true
		if fp != nil {
			o.CaptchaEndpoint, o.CaptchaHTTP = fp.srv.URL, fp.srv.Client()
		}
	}})
	return &capEnv{env: e, fp: fp, logs: logs}
}

const (
	imageAlways     = "  captcha: {enabled: true, provider: image, trigger: always}\n"
	imageAfter      = "  captcha: {enabled: true, provider: image}\n"
	turnstileAlways = "  captcha: {enabled: true, provider: turnstile, site_key: 1x00000000000000000000AA, trigger: always}\n"
	turnstileAfter  = "  captcha: {enabled: true, provider: turnstile, site_key: 1x00000000000000000000AA}\n"
)

// attempt asks for an attempt as the page does.
func (b *browser) attempt(name, kind string) (token string, challenge map[string]any, needed bool) {
	b.e.t.Helper()
	r := b.post("/auth/local/attempt", map[string]string{"context": kind, "username": name})
	if r.Status != 200 {
		b.e.t.Fatalf("attempt: %d %s", r.Status, r.Body)
	}
	m := r.json()
	token, _ = m["attempt"].(string)
	challenge, _ = m["challenge"].(map[string]any)
	needed, _ = m["captcha"].(bool)
	return
}

func (e *env) signInWith(b *browser, p *person, password, attempt, solve string) resp {
	e.t.Helper()
	return b.post("/auth/local/login", map[string]string{"username": p.name, "password": password, "code": e.code(p), "attempt": attempt, "captcha": solve})
}

// imageAnswer reads the answer of the image sealed into an attempt, which the page of course cannot do.
func (e *env) imageAnswer(attempt string) string {
	e.t.Helper()
	var t ceremonyToken
	if err := e.svc.sealer.open(purposeLogin, attempt, &t); err != nil {
		e.t.Fatal(err)
	}
	return t.Img
}

func reasons(e *env) []string {
	var out []string
	for _, ev := range e.events("captcha_failed") {
		out = append(out, ev.Reason)
	}
	return out
}

// ---- the image provider

func TestImageCaptchaAttemptAndSolve(t *testing.T) {
	e := newCapEnv(t, imageAlways, nil)
	alice := e.addAccount("alice")
	b := e.browser(addrA)
	tok, ch, need := b.attempt("", "login")
	if !need || ch["provider"] != "image" || !strings.HasPrefix(fmt.Sprint(ch["image"]), "data:image/") {
		t.Fatalf("an image challenge is expected: %v", ch)
	}
	if ch["site_key"] != nil || ch["cdata"] != nil {
		t.Fatalf("the image provider has no site key: %v", ch)
	}
	ans := e.imageAnswer(tok)
	if len(ans) != 5 {
		t.Fatalf("the answer sealed into the attempt: %q", ans)
	}
	// the token does not show the answer
	if strings.Contains(tok, ans) {
		t.Fatal("the answer is readable in the token")
	}
	if r := e.signInWith(b, alice, goodPassword, tok, ans); r.Status != 200 {
		t.Fatalf("a right answer signs in: %d %s", r.Status, r.Body)
	}
	if got := e.events("captcha_failed"); len(got) != 0 {
		t.Fatalf("a right answer is no failure: %v", got)
	}
}

// One image yields one guess: the nonce is recorded before the answer is looked at, so even the right answer after a wrong one
// is refused, and a token is never accepted twice.
func TestImageAttemptIsSingleUseAndOneGuess(t *testing.T) {
	e := newCapEnv(t, imageAlways, nil)
	alice := e.addAccount("alice")
	b := e.browser(addrA)
	tok, _, _ := b.attempt("", "login")
	ans := e.imageAnswer(tok)
	wrong := "00000"
	if ans == wrong {
		wrong = "11111"
	}
	r := e.signInWith(b, alice, goodPassword, tok, wrong)
	if r.Status != 401 || r.code() != "captcha_required" {
		t.Fatalf("a wrong answer: %d %s", r.Status, r.Body)
	}
	// the right answer to the same image is refused now
	if r := e.signInWith(b, alice, goodPassword, tok, ans); r.Status != 401 || r.code() != "captcha_required" {
		t.Fatalf("one image, one guess: %d %s", r.Status, r.Body)
	}
	e.svc.capFailed.Flush(e.clk.Now().Add(2*time.Minute), true)
	if got := reasons(e.env); len(got) < 2 || got[0] != "wrong_answer" || got[1] != "binding" {
		t.Fatalf("a wrong answer, then the right answer to a used image: %v", got)
	}
	// a new attempt works, and then cannot be replayed
	tok2, _, _ := b.attempt("", "login")
	ans2 := e.imageAnswer(tok2)
	if r := e.signInWith(b, alice, goodPassword, tok2, ans2); r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	if r := e.signInWith(e.browser(addrA), alice, goodPassword, tok2, ans2); r.Status != 401 || r.code() != "captcha_required" {
		t.Fatalf("a used attempt is refused: %d %s", r.Status, r.Body)
	}
}

// An attempt binds its network, its kind, and its time.
func TestAttemptTokenBinding(t *testing.T) {
	e := newCapEnv(t, imageAlways, nil)
	alice := e.addAccount("alice")
	a, bb := e.browser(addrA), e.browser(addrB)
	tok, _, _ := a.attempt("", "login")
	ans := e.imageAnswer(tok)
	if r := e.signInWith(bb, alice, goodPassword, tok, ans); r.Status != 401 || r.code() != "captcha_required" {
		t.Fatalf("an attempt minted for another network is refused: %d %s", r.Status, r.Body)
	}
	// the same network may still use it: the refusal did not spend it
	if r := e.signInWith(a, alice, goodPassword, tok, ans); r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	// a token of another purpose, a changed one and garbage
	tok2, _, _ := a.attempt("", "login")
	for name, bad := range map[string]string{"garbage": "AAAA", "empty": "", "flipped": flip(tok2), "truncated": tok2[:len(tok2)/2]} {
		if r := e.signInWith(a, alice, goodPassword, bad, e.imageAnswer(tok2)); r.Status != 401 || r.code() != "captcha_required" {
			t.Errorf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	tt, err := e.svc.sealer.seal("rackbook some other purpose", ceremonyToken{Nonce: "n", Bucket: "203.0.113.10", Expires: e.clk.Now().Add(time.Minute).Unix(), Kind: kindLogin, Img: "12345"})
	if err != nil {
		t.Fatal(err)
	}
	if r := e.signInWith(a, alice, goodPassword, tt, "12345"); r.Status != 401 {
		t.Fatalf("a token of another purpose: %d %s", r.Status, r.Body)
	}
	// a login attempt is not a link attempt
	if r := a.post("/auth/local/setup/open", map[string]string{"token": "x", "attempt": tok2, "captcha": e.imageAnswer(tok2)}); r.Status != 401 || r.code() != "captcha_required" {
		t.Fatalf("a login attempt opens no link: %d %s", r.Status, r.Body)
	}
	// and it expires
	tok3, _, _ := a.attempt("", "login")
	ans3 := e.imageAnswer(tok3)
	e.clk.Advance(ceremonyTTL + time.Second)
	if r := e.signInWith(a, alice, goodPassword, tok3, ans3); r.Status != 401 || r.code() != "captcha_required" {
		t.Fatalf("an expired attempt: %d %s", r.Status, r.Body)
	}
	e.svc.capFailed.Flush(e.clk.Now(), true)
	found := false
	for _, ev := range e.events("captcha_failed") {
		found = found || ev.Reason == "expired"
	}
	if !found {
		t.Fatalf("expired is audited: %v", reasons(e.env))
	}
}

func flip(tok string) string {
	b := []byte(tok)
	if b[len(b)/2] == 'A' {
		b[len(b)/2] = 'B'
	} else {
		b[len(b)/2] = 'A'
	}
	return string(b)
}

// A required CAPTCHA that has no solve, or no attempt, is the one answer for every name, and no hash was run.
func TestUnsolvedCaptchaIsRefusedBeforeAnyHashAndForEveryName(t *testing.T) {
	e := newCapEnv(t, imageAlways, nil)
	alice := e.addAccount("alice")
	before := e.svc.sample.seq()
	var answers []string
	for _, name := range []string{"alice", "nobody", "bob"} {
		b := e.browser(addrA)
		tok, _, _ := b.attempt(name, "login")
		for _, solve := range []string{"", "x"} {
			r := b.post("/auth/local/login", map[string]string{"username": name, "password": goodPassword, "code": e.code(alice), "attempt": tok, "captcha": solve})
			answers = append(answers, fmt.Sprintf("%d %s", r.Status, r.Body))
		}
		r := b.post("/auth/local/login", map[string]string{"username": name, "password": goodPassword, "code": e.code(alice)})
		answers = append(answers, fmt.Sprintf("%d %s", r.Status, r.Body))
	}
	for _, a := range answers {
		if a != answers[0] || !strings.HasPrefix(a, "401 ") || !strings.Contains(a, "captcha_required") {
			t.Fatalf("answers differ or are not captcha_required: %q vs %q", a, answers[0])
		}
	}
	if e.svc.sample.seq() != before {
		t.Fatal("an unsolved CAPTCHA must refuse before any hash")
	}
	if n := len(e.slept()); n < len(answers) {
		t.Fatalf("each refusal takes the fixed delay, got %d sleeps for %d answers", n, len(answers))
	}
	for _, d := range e.slept() {
		if d != refusalDelay {
			t.Fatalf("delay %v", d)
		}
	}
}

// ---- after_failures

func TestAfterFailuresSwitchesOnAtTheThreshold(t *testing.T) {
	e := newCapEnv(t, imageAfter, nil)
	alice := e.addAccount("alice")
	b := e.browser(addrA)
	// no failures: no CAPTCHA, but the attempt is still single use, and a login needs one
	tok, ch, need := b.attempt("alice", "login")
	if need || ch != nil {
		t.Fatalf("not needed yet: %v", ch)
	}
	if r := e.signInWith(b, alice, "wrong password!!", tok, ""); r.Status != 401 || r.code() != "sign_in_failed" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	for i := 0; i < 2; i++ {
		tok, _, need = b.attempt("alice", "login")
		if need {
			t.Fatalf("failure %d: below the threshold", i+1)
		}
		e.signInWith(b, alice, "wrong password!!", tok, "")
	}
	// three failures in the window: the bucket and the name are both at the threshold
	if _, ch, need = b.attempt("", "login"); !need || ch["provider"] != "image" {
		t.Fatalf("the bucket reached the threshold: %v", ch)
	}
	// an attempt minted before the trigger fired is refused for a CAPTCHA at the login, whatever the password, and no hash is run
	e2 := newCapEnv(t, imageAfter, nil)
	alice2 := e2.addAccount("alice")
	c := e2.browser(addrB)
	early, _, _ := c.attempt("", "login")
	for i := 0; i < 3; i++ {
		tok, _, _ := c.attempt("", "login")
		e2.signInWith(c, alice2, "wrong password!!", tok, "")
	}
	before := e2.svc.sample.seq()
	if r := e2.signInWith(c, alice2, goodPassword, early, ""); r.Status != 401 || r.code() != "captcha_required" || e2.svc.sample.seq() != before {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
}

// The name that has failed the threshold in the window needs a CAPTCHA from any network, and the answer does not say whether the
// name is an account.
func TestAfterFailuresFiresOnTheNameFromAnotherNetworkAndForUnknownNames(t *testing.T) {
	e := newCapEnv(t, imageAfter, nil)
	alice := e.addAccount("alice")
	_ = alice
	// failures against alice and against a name that does not exist, from different networks each time
	for i := 0; i < 3; i++ {
		for _, name := range []string{"alice", "ghost"} {
			b := e.browser(fmt.Sprintf("198.51.100.%d", 50+i))
			tok, _, _ := b.attempt(name, "login")
			b.post("/auth/local/login", map[string]string{"username": name, "password": "wrong password!!", "code": "000000", "attempt": tok})
		}
	}
	fresh := e.browser("192.0.2.9")
	for _, name := range []string{"alice", "ghost"} {
		if _, ch, need := fresh.attempt(name, "login"); !need || ch["provider"] != "image" {
			t.Fatalf("%s: the name reached the threshold from other networks: %v", name, ch)
		}
	}
	if _, _, need := fresh.attempt("bob", "login"); need {
		t.Fatal("a name with no failures needs none")
	}
	if _, _, need := fresh.attempt("", "login"); need {
		t.Fatal("no name typed yet: the bucket has no failures")
	}
	// the page asked for the attempt before the name was typed and the login then names alice: refused for a CAPTCHA, no hash
	tok, _, _ := fresh.attempt("", "login")
	before := e.svc.sample.seq()
	r := fresh.post("/auth/local/login", map[string]string{"username": "alice", "password": goodPassword, "code": e.code(alice), "attempt": tok})
	if r.Status != 401 || r.code() != "captcha_required" || e.svc.sample.seq() != before {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
}

// With the CAPTCHA on, reaching the throttle makes it required instead of refusing: a shared network gets a CAPTCHA, not a 429.
func TestThrottleMakesTheCaptchaRequiredInsteadOfRefusing(t *testing.T) {
	e := newCapEnv(t, "  captcha: {enabled: true, provider: image, threshold: 100}\n  throttle: {max: 3, window: 15m}\n", nil)
	alice := e.addAccount("alice")
	b := e.browser(addrA)
	for i := 0; i < 3; i++ {
		tok, _, need := b.attempt("", "login")
		if need {
			t.Fatalf("attempt %d: needed too early", i)
		}
		e.signInWith(b, alice, "wrong password!!", tok, "")
	}
	tok, ch, need := b.attempt("", "login")
	if !need || ch == nil {
		t.Fatal("the throttle's max is reached: a CAPTCHA is required for the bucket")
	}
	// without a solve: the CAPTCHA answer, not a 429
	if r := e.signInWith(b, alice, goodPassword, tok, ""); r.Status != 401 || r.code() != "captcha_required" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	// with the solve the attempt goes past the throttle
	tok, _, _ = b.attempt("", "login")
	if r := e.signInWith(b, alice, goodPassword, tok, e.imageAnswer(tok)); r.Status != 200 {
		t.Fatalf("a solved CAPTCHA goes past the throttle: %d %s", r.Status, r.Body)
	}
	// an attempt that was minted before the limit was reached and not solved is not let through by the throttle's absence
	e2 := newCapEnv(t, "  captcha: {enabled: true, provider: image, threshold: 100}\n  throttle: {max: 2, window: 15m}\n", nil)
	alice2 := e2.addAccount("alice")
	c := e2.browser(addrA)
	early, _, _ := c.attempt("", "login")
	for i := 0; i < 2; i++ {
		tok, _, _ := c.attempt("", "login")
		e2.signInWith(c, alice2, "wrong password!!", tok, "")
	}
	if r := e2.signInWith(c, alice2, goodPassword, early, ""); r.Status != 401 || r.code() != "captcha_required" {
		t.Fatalf("an unsolved attempt at a throttled bucket needs the CAPTCHA now: %d %s", r.Status, r.Body)
	}
}

// With the CAPTCHA on but not needed, the attempt is used once in the free part of the replay set; when that has no room for the
// network the CAPTCHA is required.
func TestFreeSetFullMakesTheCaptchaRequired(t *testing.T) {
	e := newCapEnv(t, "  captcha: {enabled: true, provider: image, threshold: 100}\n  throttle: {max: 1000, window: 15m}\n", nil)
	alice := e.addAccount("alice")
	b := e.browser(addrA)
	for i := 0; i < replayPerBucket; i++ {
		tok, _, need := b.attempt("", "login")
		if need {
			t.Fatalf("attempt %d: still room", i)
		}
		// (the code is fixed: e.code moves the clock, and the entries live five minutes)
		if r := b.post("/auth/local/login", map[string]string{"username": "alice", "password": "wrong password!!", "code": "000000", "attempt": tok}); r.code() != "sign_in_failed" {
			t.Fatalf("%d %s", r.Status, r.Body)
		}
	}
	_ = alice
	// the bucket's quota in the free set is spent: the CAPTCHA is required, though nothing else asks for one
	if _, ch, need := b.attempt("", "login"); !need || ch == nil {
		t.Fatalf("the free set has no room for this network: a CAPTCHA is required (%v)", ch)
	}
	// another network is not affected
	if _, _, need := e.browser(addrB).attempt("", "login"); need {
		t.Fatal("the quota is per network")
	}
}

// ---- token providers

func TestTurnstileSignInChecksActionCdataAndHost(t *testing.T) {
	fp := newFakeProvider(t)
	e := newCapEnv(t, turnstileAlways, fp)
	alice := e.addAccount("alice")
	b := e.browser(addrA)
	tok, ch, need := b.attempt("", "login")
	if !need || ch["provider"] != "turnstile" || ch["site_key"] != testSiteKey || ch["action"] != "login" || len(fmt.Sprint(ch["cdata"])) != 32 {
		t.Fatalf("the challenge for the widget: %v", ch)
	}
	cdata := fmt.Sprint(ch["cdata"])
	fp.setRespond(func(string) (int, any) { return 200, ok("login", cdata) })
	if r := e.signInWith(b, alice, goodPassword, tok, "solve-1"); r.Status != 200 {
		t.Fatalf("a good solve: %d %s", r.Status, r.Body)
	}
	form := fp.calls()[0]
	if form.Get("secret") != testSecret || form.Get("response") != "solve-1" || form.Get("remoteip") != addrA {
		t.Fatalf("the siteverify call: %v", form)
	}

	for name, tc := range map[string]struct {
		resp   func(cdata string) any
		reason string
	}{
		"action mismatch": {func(c string) any { return ok("link", c) }, "binding"},
		"no action":       {func(c string) any { return ok("", c) }, "binding"},
		"cdata mismatch":  {func(c string) any { return ok("login", "ffffffffffffffffffffffffffffffff") }, "binding"},
		"no cdata":        {func(c string) any { return ok("login", "") }, "binding"},
		"host mismatch":   {func(c string) any { m := ok("login", c); m["hostname"] = "evil.example"; return m }, "hostname_mismatch"},
		"no hostname":     {func(c string) any { m := ok("login", c); delete(m, "hostname"); return m }, "hostname_missing"},
		"provider rejected": {func(c string) any {
			return map[string]any{"success": false, "error-codes": []string{"timeout-or-duplicate", "x y", strings.Repeat("a", 100)}}
		}, "rejected"},
	} {
		t.Run(name, func(t *testing.T) {
			b := e.browser(addrB)
			tok, ch, _ := b.attempt("", "login")
			c := fmt.Sprint(ch["cdata"])
			fp.setRespond(func(string) (int, any) { return 200, tc.resp(c) })
			before := e.svc.sample.seq()
			r := e.signInWith(b, alice, goodPassword, tok, "solve")
			if r.Status != 401 || r.code() != "captcha_required" || e.svc.sample.seq() != before {
				t.Fatalf("%d %s", r.Status, r.Body)
			}
			e.svc.capFailed.Flush(e.clk.Now().Add(time.Hour), true)
			var last audit.Event
			for _, ev := range e.events("captcha_failed") {
				if ev.Reason == tc.reason && ev.Code == "" {
					last = ev
				}
			}
			if last.Event == "" {
				t.Fatalf("captcha_failed with reason %s: %v", tc.reason, reasons(e.env))
			}
			if tc.reason == "rejected" {
				if strings.Join(last.Detail, ",") != "timeout-or-duplicate" {
					t.Fatalf("only the plain provider codes are kept: %v", last.Detail)
				}
			}
			// refused, so the attempt is not spent by it: nothing was recorded as solved
			if e.svc.solved.Has(attemptNonce(e.env, tok)) {
				t.Fatal("a refused solve must not be recorded as solved")
			}
		})
	}
}

func attemptNonce(e *env, tok string) string {
	var t ceremonyToken
	if err := e.svc.sealer.open(purposeLogin, tok, &t); err != nil {
		e.t.Fatal(err)
	}
	return t.Nonce
}

// reCAPTCHA v2 and hCaptcha return no action and no cdata: only Turnstile is asked for them, the sealed attempt binds the rest.
func TestRecaptchaAndHCaptchaAreNotAskedForActionOrCdata(t *testing.T) {
	for _, prov := range []string{"recaptcha", "hcaptcha"} {
		t.Run(prov, func(t *testing.T) {
			fp := newFakeProvider(t)
			fp.setRespond(func(token string) (int, any) {
				return 200, map[string]any{"success": token == "good", "hostname": "rackbook.test", "challenge_ts": "2026-11-28T10:00:00Z"}
			})
			e := newCapEnv(t, "  captcha: {enabled: true, provider: "+prov+", site_key: k-1, trigger: always}\n", fp)
			alice := e.addAccount("alice")
			b := e.browser(addrA)
			tok, ch, need := b.attempt("", "login")
			if !need || ch["provider"] != prov || ch["site_key"] != "k-1" || ch["cdata"] != nil || ch["action"] != nil {
				t.Fatalf("%v", ch)
			}
			if r := e.signInWith(b, alice, goodPassword, tok, "good"); r.Status != 200 {
				t.Fatalf("%d %s", r.Status, r.Body)
			}
		})
	}
}

// The solved set: a solve is single use for the attempt it was spent on, and an attempt that verified cannot be spent again even
// with a fresh solve.
func TestSolvedAttemptCannotBeUsedAgain(t *testing.T) {
	fp := newFakeProvider(t)
	fp.setRespond(func(string) (int, any) { return 200, ok("login", "") })
	e := newCapEnv(t, "  captcha: {enabled: true, provider: recaptcha, site_key: k-1, trigger: always}\n", fp)
	alice := e.addAccount("alice")
	fp.setRespond(func(string) (int, any) { return 200, map[string]any{"success": true, "hostname": "rackbook.test"} })
	b := e.browser(addrA)
	tok, _, _ := b.attempt("", "login")
	if r := e.signInWith(b, alice, "wrong password!!", tok, "s1"); r.Status != 401 || r.code() != "sign_in_failed" {
		t.Fatalf("the solve verified; the password was wrong: %d %s", r.Status, r.Body)
	}
	calls := len(fp.calls())
	if r := e.signInWith(b, alice, goodPassword, tok, "s2"); r.Status != 401 || r.code() != "captcha_required" {
		t.Fatalf("a solved attempt is not reused: %d %s", r.Status, r.Body)
	}
	if len(fp.calls()) != calls {
		t.Fatal("a used attempt is refused before the provider is asked")
	}
	if !e.svc.solved.Has(attemptNonce(e.env, tok)) {
		t.Fatal("the solved set holds the attempt")
	}
}

// Many requests with the same attempt and the same solve at once: exactly one gets through.
func TestConcurrentReuseOfOneSolvedAttempt(t *testing.T) {
	fp := newFakeProvider(t)
	fp.setRespond(func(string) (int, any) { return 200, map[string]any{"success": true, "hostname": "rackbook.test"} })
	e := newCapEnv(t, "  captcha: {enabled: true, provider: hcaptcha, site_key: k-1, trigger: always}\n  throttle: {max: 1000, window: 15m}\n", fp)
	alice := e.addAccount("alice")
	b := e.browser(addrA)
	tok, _, _ := b.attempt("", "login")
	codes := make([]string, 24)
	for i := range codes {
		codes[i] = "000000"
	}
	_ = alice
	var wg sync.WaitGroup
	var passed, refused atomic.Int32
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			bb := e.browser(addrA)
			r := bb.post("/auth/local/login", map[string]string{"username": "alice", "password": "wrong password!!", "code": codes[i], "attempt": tok, "captcha": "s"})
			switch r.code() {
			case "sign_in_failed":
				passed.Add(1) // got through the CAPTCHA; the password is wrong on purpose
			case "captcha_required":
				refused.Add(1)
			default:
				t.Errorf("%d %s", r.Status, r.Body)
			}
		}()
	}
	wg.Wait()
	if passed.Load() != 1 || refused.Load() != 23 {
		t.Fatalf("one attempt, one use: passed %d refused %d", passed.Load(), refused.Load())
	}
}

// At most 32 siteverify calls run at once; the 33rd is 503 busy, and nothing is held for it.
func TestSiteverifyConcurrencyIsBounded(t *testing.T) {
	fp := newFakeProvider(t)
	fp.hold = make(chan struct{})
	fp.setRespond(func(string) (int, any) { return 200, map[string]any{"success": true, "hostname": "rackbook.test"} })
	e := newCapEnv(t, "  captcha: {enabled: true, provider: recaptcha, site_key: k-1, trigger: always}\n  throttle: {max: 1000, window: 15m}\n", fp)
	alice := e.addAccount("alice")
	n := maxSiteverifyInFlight
	toks := make([]string, n+3)
	for i := range toks {
		toks[i], _, _ = e.browser(fmt.Sprintf("198.51.100.%d", i+1)).attempt("", "login")
	}
	codes := make([]string, len(toks))
	for i := range codes {
		codes[i] = "000000" // the password is wrong on purpose: only whether the CAPTCHA let the attempt through matters here
	}
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.browser(fmt.Sprintf("198.51.100.%d", i+1)).post("/auth/local/login", map[string]string{"username": "alice", "password": "wrong password!!", "code": codes[i], "attempt": toks[i], "captcha": "s"})
		}()
	}
	deadline := time.Now().Add(10 * time.Second)
	for fp.inside.Load() < int32(n) {
		if time.Now().After(deadline) {
			t.Fatalf("only %d calls reached the provider", fp.inside.Load())
		}
		time.Sleep(5 * time.Millisecond)
	}
	r := e.browser(fmt.Sprintf("198.51.100.%d", n+1)).post("/auth/local/login", map[string]string{"username": "alice", "password": "wrong password!!", "code": codes[n], "attempt": toks[n], "captcha": "s"})
	if r.Status != 503 || r.code() != "busy" || r.Header.Get("Retry-After") == "" {
		t.Fatalf("the 33rd call: %d %s", r.Status, r.Body)
	}
	close(fp.hold)
	wg.Wait()
	if fp.maxIn.Load() > int32(maxSiteverifyInFlight) {
		t.Fatalf("%d siteverify calls at once", fp.maxIn.Load())
	}
	// busy is not a spent attempt: it can be tried again
	if r := e.browser(fmt.Sprintf("198.51.100.%d", n+1)).post("/auth/local/login", map[string]string{"username": "alice", "password": goodPassword, "code": e.code(alice), "attempt": toks[n], "captcha": "s"}); r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	_ = alice
}

// ---- outage

func TestProviderOutageFailsClosedWithoutFallback(t *testing.T) {
	for name, respond := range map[string]func(string) (int, any){
		"5xx":       func(string) (int, any) { return 503, map[string]any{} },
		"not json":  func(string) (int, any) { return 200, "x" }, // a string is valid JSON but not the shape
		"forbidden": func(string) (int, any) { return 403, map[string]any{} },
	} {
		t.Run(name, func(t *testing.T) {
			fp := newFakeProvider(t)
			e := newCapEnv(t, turnstileAlways, fp)
			alice := e.addAccount("alice")
			fp.setRespond(respond)
			b := e.browser(addrA)
			tok, _, _ := b.attempt("", "login")
			before := e.svc.sample.seq()
			r := e.signInWith(b, alice, goodPassword, tok, "s")
			if r.Status != 503 || r.code() != "captcha_unavailable" || r.Header.Get("Retry-After") == "" || e.svc.sample.seq() != before {
				t.Fatalf("%d %s", r.Status, r.Body)
			}
			// the attempt is not spent by an outage: the same attempt works when the provider is back
			var ch map[string]any
			var tok2 string
			tok2, ch, _ = b.attempt("", "login")
			fp.setRespond(func(string) (int, any) { return 200, ok("login", fmt.Sprint(ch["cdata"])) })
			if r := e.signInWith(b, alice, goodPassword, tok2, "s"); r.Status != 200 {
				t.Fatalf("%d %s", r.Status, r.Body)
			}
			e.svc.capFailed.Flush(e.clk.Now().Add(time.Hour), true)
			if got := reasons(e.env); len(got) == 0 || got[0] != "unavailable" {
				t.Fatalf("captcha_failed unavailable: %v", got)
			}
		})
	}
	t.Run("provider gone", func(t *testing.T) {
		fp := newFakeProvider(t)
		e := newCapEnv(t, turnstileAlways, fp)
		alice := e.addAccount("alice")
		fp.srv.Close()
		b := e.browser(addrA)
		tok, _, _ := b.attempt("", "login")
		r := e.signInWith(b, alice, goodPassword, tok, "s")
		if r.Status != 503 || r.code() != "captcha_unavailable" {
			t.Fatalf("%d %s", r.Status, r.Body)
		}
		// nothing about the failure carries an address or the secret
		for _, ev := range e.events("captcha_failed") {
			if strings.Contains(strings.Join(ev.Detail, " "), "127.0.0.1") || strings.Contains(strings.Join(ev.Detail, " "), testSecret) {
				t.Fatalf("%v", ev)
			}
		}
	})
	t.Run("the image provider has no provider to be out", func(t *testing.T) {
		e := newCapEnv(t, imageAlways, nil)
		alice := e.addAccount("alice")
		b := e.browser(addrA)
		tok, _, _ := b.attempt("", "login")
		if r := e.signInWith(b, alice, goodPassword, tok, e.imageAnswer(tok)); r.Status != 200 {
			t.Fatalf("%d %s", r.Status, r.Body)
		}
	})
}

// A token provider without a secret cannot verify anything: a sign-in that needs a CAPTCHA is refused (fail closed), one that does not
// is not touched, and the start says so.
func TestTokenProviderWithoutASecretFailsClosed(t *testing.T) {
	fp := newFakeProvider(t)
	logs := &syncBuf{}
	e := newEnv(t, envOpts{auth: turnstileAfter, mutate: func(o *Options) {
		o.Logger = slog.New(slog.NewTextHandler(logs, nil))
		o.CaptchaEndpoint, o.CaptchaHTTP, o.SkipProbe = fp.srv.URL, fp.srv.Client(), true
	}})
	if !strings.Contains(logs.String(), "no secret is set") {
		t.Fatalf("the start warns: %s", logs.String())
	}
	alice := e.addAccount("alice")
	b := e.browser(addrA)
	tok, _, need := b.attempt("", "login")
	if need {
		t.Fatal("not needed yet")
	}
	if r := e.signInWith(b, alice, goodPassword, tok, ""); r.Status != 200 {
		t.Fatalf("a sign-in that needs no CAPTCHA is not touched: %d %s", r.Status, r.Body)
	}
	e.svc.o.EnvCaptchaSecret = ""
	b2 := e.browser(addrB)
	for i := 0; i < 3; i++ {
		tok, _, _ := b2.attempt("", "login")
		e.signInWith(b2, alice, "wrong password!!", tok, "")
	}
	tok2, ch, need := b2.attempt("", "login")
	if !need || ch["provider"] != "turnstile" {
		t.Fatalf("%v", ch)
	}
	if r := e.signInWith(b2, alice, goodPassword, tok2, "s"); r.Status != 503 || r.code() != "captcha_unavailable" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	if len(fp.calls()) != 0 {
		t.Fatal("with no secret nothing is sent to the provider")
	}
	// the stored secret is used when there is no environment one, and the environment one wins when both are set
	sec, err := accounts.OpenSecrets(accounts.Options{StateDir: e.dir, Key: e.key, Log: e.log, Now: e.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	e.svc.o.Secrets = sec
	if err := sec.Apply(accounts.Update{Set: map[string]string{accounts.SecretCaptcha: "stored-secret-0123456789"}}, audit.Event{Method: "cli"}); err != nil {
		t.Fatal(err)
	}
	if v, ok := e.svc.captchaSecret(); !ok || string(v) != "stored-secret-0123456789" {
		t.Fatal("the stored secret is used")
	}
	e.svc.o.EnvCaptchaSecret = "env-secret-0123456789"
	if v, _ := e.svc.captchaSecret(); string(v) != "env-secret-0123456789" || !e.svc.CaptchaEnvSecretSet() {
		t.Fatal("the environment wins")
	}
}

// ---- the outage probe

func TestOutageProbeCountsOnlyItsOwnFailures(t *testing.T) {
	fp := newFakeProvider(t)
	e := newCapEnv(t, turnstileAfter, fp)
	ctx := context.Background()
	alice := e.addAccount("alice")
	_ = alice
	down := func(string) (int, any) { return 502, map[string]any{} }
	up := func(string) (int, any) {
		return 200, map[string]any{"success": false, "error-codes": []string{"invalid-input-response"}}
	}

	// a provider that answers, even to say the token is wrong, is up
	fp.setRespond(up)
	e.svc.probeOnce(ctx)
	if e.svc.CaptchaOutage() {
		t.Fatal("up")
	}
	if c := fp.calls(); len(c) != 1 || c[0].Get("response") != probeToken || c[0].Get("secret") != testSecret {
		t.Fatalf("the probe sends a dummy token with the secret: %v", c)
	}

	// failures of sign-ins do not count, only the probe's own
	fp.setRespond(down)
	for i := 0; i < 8; i++ {
		e.svc.captchaGate(ctx, e.svc.settings(), kindLogin, "b", "n", "", "", "")
	}
	for i := 0; i < probeFailuresForOutage; i++ {
		e.svc.probeOnce(ctx) // five in a row, but all at the same moment: not an outage yet
	}
	if e.svc.CaptchaOutage() {
		t.Fatal("five in a row need at least two minutes")
	}
	e.clk.Advance(probeOutageAfter)
	e.svc.probeOnce(ctx)
	if !e.svc.CaptchaOutage() {
		t.Fatal("five in a row over two minutes is an outage")
	}
	starts := e.events("captcha_outage")
	if len(starts) != 1 || starts[0].Code != "start" {
		t.Fatalf("%v", starts)
	}
	e.svc.probeOnce(ctx)
	if len(e.events("captcha_outage")) != 1 {
		t.Fatal("one event per outage")
	}
	// a 4xx is not an outage (it is not a network error, a timeout or a 5xx) and ends the streak
	fp.setRespond(func(string) (int, any) { return 429, map[string]any{} })
	e.svc.probeOnce(ctx)
	if e.svc.CaptchaOutage() {
		t.Fatal("a 429 is not an outage and ends it")
	}
	if ev := e.events("captcha_outage"); len(ev) != 2 || ev[1].Code != "end" {
		t.Fatalf("%v", ev)
	}
	// nothing switches automatically: the provider is still turnstile
	if e.svc.settings().CaptchaProvider != config.CaptchaTurnstile {
		t.Fatal("the provider is never switched")
	}

	// a streak of four, a success, and four again are not an outage
	fp.setRespond(down)
	for i := 0; i < 4; i++ {
		e.svc.probeOnce(ctx)
	}
	fp.setRespond(up)
	e.svc.probeOnce(ctx)
	fp.setRespond(down)
	e.clk.Advance(3 * time.Minute)
	for i := 0; i < 4; i++ {
		e.svc.probeOnce(ctx)
	}
	if e.svc.CaptchaOutage() {
		t.Fatal("the streak was broken")
	}
	// a network error counts
	fp.srv.Close()
	for i := 0; i < probeFailuresForOutage; i++ {
		e.svc.probeOnce(ctx)
		e.clk.Advance(time.Minute)
	}
	if !e.svc.CaptchaOutage() {
		t.Fatal("network errors count")
	}
	// with the CAPTCHA off the probe has nothing to look at and an outage ends
	e.setAuth(envOpts{})
	e.svc.probeOnce(ctx)
	if e.svc.CaptchaOutage() {
		t.Fatal("an outage ends when there is no token provider to look at")
	}
}

func TestProbeDoesNothingForTheImageProvider(t *testing.T) {
	fp := newFakeProvider(t)
	e := newCapEnv(t, imageAlways, fp)
	e.svc.probeOnce(context.Background())
	if len(fp.calls()) != 0 {
		t.Fatal("the image provider has no endpoint to probe")
	}
}

// ---- hostnames, secrets and the log

func TestHostIsPinnedToBaseURL(t *testing.T) {
	fp := newFakeProvider(t)
	e := newCapEnv(t, turnstileAlways, fp)
	if h := e.svc.base.Hostname(); h != "rackbook.test" {
		t.Fatal(h)
	}
	alice := e.addAccount("alice")
	// the same host in another case is the same host
	b := e.browser(addrA)
	tok, ch, _ := b.attempt("", "login")
	fp.setRespond(func(string) (int, any) {
		m := ok("login", fmt.Sprint(ch["cdata"]))
		m["hostname"] = "RackBook.Test"
		return 200, m
	})
	if r := e.signInWith(b, alice, goodPassword, tok, "s"); r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
}

// The secret is in no log line, no audit event and no API answer, whatever happened to the sign-in.
func TestCaptchaSecretNeverAppears(t *testing.T) {
	fp := newFakeProvider(t)
	e := newCapEnv(t, turnstileAlways, fp)
	alice := e.addAccount("alice")
	var out strings.Builder
	record := func(rs ...resp) {
		for _, r := range rs {
			out.WriteString(r.Body)
			for k, v := range r.Header {
				out.WriteString(k + strings.Join(v, ","))
			}
		}
	}
	for _, respond := range []func(string) (int, any){
		func(string) (int, any) { return 503, nil },
		func(string) (int, any) {
			return 200, map[string]any{"success": false, "error-codes": []string{"invalid-input-secret"}}
		},
		func(string) (int, any) { return 200, "not the shape" },
	} {
		fp.setRespond(respond)
		b := e.browser(addrA)
		tok, _, _ := b.attempt("", "login")
		record(e.signInWith(b, alice, goodPassword, tok, "s"))
	}
	b := e.browser(addrA)
	a := b.post("/auth/local/attempt", map[string]string{"context": "login"})
	record(a)
	cfgResp := httptest.NewRecorder()
	e.mux.ServeHTTP(cfgResp, httptest.NewRequest("GET", "/auth/config", nil))
	out.WriteString(cfgResp.Body.String())
	e.svc.probeOnce(context.Background())
	e.svc.capFailed.Flush(e.clk.Now().Add(time.Hour), true)
	e.svc.Close()

	var events strings.Builder
	if err := e.log.EachEvent("", func(ev audit.Event, raw string) bool {
		events.WriteString(raw + "\n")
		b, _ := json.Marshal(ev)
		events.Write(b)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(e.dir, "audit", "*"))
	for _, f := range files {
		if b, err := os.ReadFile(f); err == nil {
			events.Write(b)
		}
	}
	for name, text := range map[string]string{"answers": out.String(), "audit": events.String(), "log": e.logs.String()} {
		if strings.Contains(text, testSecret) {
			t.Errorf("the secret is in the %s", name)
		}
	}
	if events.Len() == 0 {
		t.Fatal("the audit log was not read")
	}
	if fmt.Sprintf("%v %+v %#v", accounts.Secret(testSecret), accounts.Secret(testSecret), accounts.Secret(testSecret)) != "[secret] [secret] [secret]" {
		t.Fatal("a Secret prints itself")
	}
}

// ---- links

func TestOpeningALinkNeedsTheCaptchaWhileItIsOn(t *testing.T) {
	e := newCapEnv(t, "  captcha: {enabled: true, provider: image, trigger: after_failures}\n", nil)
	tok, err := e.store.Invite(accounts.CLI("test"), "carol", "Carol", 72*time.Hour, e.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	b := e.browser(addrA)
	// links always need it (8.5), whatever the trigger of the sign-in
	if r := b.post("/auth/local/setup/open", map[string]string{"token": tok}); r.Status != 401 || r.code() != "captcha_required" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	at, ch, need := b.attempt("", "link")
	if !need || ch["provider"] != "image" {
		t.Fatalf("%v", ch)
	}
	if r := b.post("/auth/local/setup/open", map[string]string{"token": tok, "attempt": at, "captcha": "00000"}); r.Status != 401 {
		t.Fatalf("a wrong answer: %d %s", r.Status, r.Body)
	}
	at, _, _ = b.attempt("", "link")
	if r := b.post("/auth/local/setup/open", map[string]string{"token": tok, "attempt": at, "captcha": e.imageAnswer(at)}); r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	// with links: false the page opens as in piece 4
	e.setAuth(envOpts{auth: "  captcha: {enabled: true, provider: image, links: false}\n"})
	tok2, err := e.store.Invite(accounts.CLI("test"), "dave", "Dave", 72*time.Hour, e.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	if r := e.browser(addrB).post("/auth/local/setup/open", map[string]string{"token": tok2}); r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
}

// A token provider's attempt for a link carries the action "link".
func TestLinkAttemptUsesTheLinkAction(t *testing.T) {
	fp := newFakeProvider(t)
	e := newCapEnv(t, turnstileAfter, fp)
	tok, _ := e.store.Invite(accounts.CLI("test"), "carol", "Carol", 72*time.Hour, e.clk.Now())
	b := e.browser(addrA)
	at, ch, need := b.attempt("", "link")
	if !need || ch["action"] != "link" {
		t.Fatalf("%v", ch)
	}
	fp.setRespond(func(string) (int, any) { return 200, ok("login", fmt.Sprint(ch["cdata"])) })
	if r := b.post("/auth/local/setup/open", map[string]string{"token": tok, "attempt": at, "captcha": "s"}); r.Status != 401 {
		t.Fatalf("a login action does not open a link: %d %s", r.Status, r.Body)
	}
	at, ch, _ = b.attempt("", "link")
	fp.setRespond(func(string) (int, any) { return 200, ok("link", fmt.Sprint(ch["cdata"])) })
	if r := b.post("/auth/local/setup/open", map[string]string{"token": tok, "attempt": at, "captcha": "s"}); r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
}

// ---- the content-security policy

func TestCSPSourcesOnlyForTheConfiguredProviderOnlyOnItsPages(t *testing.T) {
	e := newCapEnv(t, turnstileAfter, nil)
	has := func(m map[string][]string, dir, origin string) bool {
		for _, o := range m[dir] {
			if o == origin {
				return true
			}
		}
		return false
	}
	got := e.svc.CSPSources("/auth/login")
	if !has(got, "script-src", "https://challenges.cloudflare.com") || !has(got, "frame-src", "https://challenges.cloudflare.com") || len(got) != 2 {
		t.Fatalf("%v", got)
	}
	if !has(e.svc.CSPSources("/auth/local/setup"), "frame-src", "https://challenges.cloudflare.com") {
		t.Fatal("the page that opens links carries the widget too")
	}
	for _, p := range []string{"/auth/local/reauth", "/", "/records/x", "/auth/oidc/callback", "/auth/local/login", "/auth/config"} {
		if got := e.svc.CSPSources(p); got != nil {
			t.Errorf("%s: %v", p, got)
		}
	}
	// the other providers bring their own origins and none of Cloudflare's
	for prov, want := range map[string]string{"recaptcha": "https://www.google.com", "hcaptcha": "https://*.hcaptcha.com"} {
		e.setAuth(envOpts{auth: "  captcha: {enabled: true, provider: " + prov + ", site_key: k}\n"})
		got := e.svc.CSPSources("/auth/login")
		if !has(got, "frame-src", want) {
			t.Errorf("%s: %v", prov, got)
		}
		for _, origins := range got {
			for _, o := range origins {
				if strings.Contains(o, "cloudflare") {
					t.Errorf("%s: %v", prov, got)
				}
			}
		}
	}
	// the image provider, no CAPTCHA, and the context switched off: nothing
	for name, y := range map[string]string{
		"image":   "  captcha: {enabled: true, provider: image}\n",
		"off":     "  captcha: {enabled: false, provider: turnstile, site_key: k}\n",
		"default": "",
	} {
		e.setAuth(envOpts{auth: y})
		if got := e.svc.CSPSources("/auth/login"); got != nil {
			t.Errorf("%s: %v", name, got)
		}
	}
	e.setAuth(envOpts{auth: "  captcha: {enabled: true, provider: turnstile, site_key: k, login: false}\n"})
	if e.svc.CSPSources("/auth/login") != nil || e.svc.CSPSources("/auth/local/setup") == nil {
		t.Fatal("the sign-in page carries the widget only when the sign-in has the CAPTCHA, the setup page only when links do")
	}
	e.setAuth(envOpts{auth: "  captcha: {enabled: true, provider: turnstile, site_key: k, links: false}\n"})
	if e.svc.CSPSources("/auth/login") == nil || e.svc.CSPSources("/auth/local/setup") != nil {
		t.Fatal("links: false")
	}
	// switching needs no restart: it is read on every call
	e.setAuth(envOpts{auth: turnstileAfter})
	if e.svc.CSPSources("/auth/login") == nil {
		t.Fatal("read per request")
	}
}

// ---- the page's configuration

func TestAuthConfigSaysWhereTheCaptchaIs(t *testing.T) {
	get := func(e *env) map[string]any {
		w := httptest.NewRecorder()
		e.mux.ServeHTTP(w, httptest.NewRequest("GET", "/auth/config", nil))
		var m map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &m)
		return m
	}
	if m := get(newEnv(t, envOpts{})); m["captcha"] != nil {
		t.Fatalf("off: no key at all, as in piece 4: %v", m)
	}
	m := get(newCapEnv(t, imageAfter, nil).env)
	if c, _ := m["captcha"].(map[string]any); c["login"] != true || c["links"] != true {
		t.Fatalf("%v", m)
	}
	if strings.Contains(fmt.Sprint(m), "site") || strings.Contains(fmt.Sprint(m), "provider\":\"turnstile") {
		t.Fatalf("the provider and the site key come with the attempt: %v", m)
	}
}

// ---- the command that sets the secret

func TestCaptchaSecretCommands(t *testing.T) {
	e := newCapEnv(t, turnstileAfter, nil)
	sec, err := accounts.OpenSecrets(accounts.Options{StateDir: e.dir, Key: e.key, Log: e.log, Now: e.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	env := AdminEnv{Secrets: sec}
	const value = "a-provider-secret-98765"
	if r := env.Do(AdminRequest{Cmd: CmdCaptchaSecretSet, Secret: value}); r.OK || r.Error == "" {
		t.Fatalf("an operator name is needed: %+v", r)
	}
	r := env.Do(AdminRequest{Cmd: CmdCaptchaSecretSet, Secret: value, Operator: "ops"})
	if !r.OK || strings.Contains(fmt.Sprint(r), value) {
		t.Fatalf("%+v", r)
	}
	if v, ok := sec.CaptchaSecret(); !ok || v != value || !sec.Status().HasCaptchaSecret {
		t.Fatal("stored")
	}
	ev := e.events("settings_secret_set")
	if len(ev) != 1 || ev[0].Method != "cli" || ev[0].Detail[0] != "operator:ops" || !contains(ev[0].Detail, "name:captcha_secret") {
		t.Fatalf("%+v", ev)
	}
	// the file holds it encrypted
	raw, err := os.ReadFile(accounts.SecretsPath(e.dir))
	if err != nil || bytes.Contains(raw, []byte(value)) {
		t.Fatal("secrets.enc holds it in the clear")
	}
	for name, bad := range map[string]string{"empty": "", "short": "abc", "space": "has a space inside", "newline": "abcdefgh\nijkl", "long": strings.Repeat("a", 513), "non-ascii": "secret-密码-1234567"} {
		if r := env.Do(AdminRequest{Cmd: CmdCaptchaSecretSet, Secret: accounts.Secret(bad), Operator: "ops"}); r.OK || r.Code != "bad_secret" || strings.Contains(r.Error, bad) && bad != "" {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if v, _ := sec.CaptchaSecret(); v != value {
		t.Fatal("a refused value changed nothing")
	}
	// the deployment's secret wins: the command refuses
	envSet := AdminEnv{Secrets: sec, EnvSecretSet: func() bool { return true }}
	if r := envSet.Do(AdminRequest{Cmd: CmdCaptchaSecretSet, Secret: "another-secret-0123", Operator: "ops"}); r.OK || r.Code != "set_by_deployment" {
		t.Fatalf("%+v", r)
	}
	if r := envSet.Do(AdminRequest{Cmd: CmdCaptchaSecretClear, Operator: "ops"}); r.OK || r.Code != "set_by_deployment" {
		t.Fatalf("%+v", r)
	}
	if r := env.Do(AdminRequest{Cmd: CmdCaptchaSecretClear, Operator: "ops"}); !r.OK {
		t.Fatalf("%+v", r)
	}
	if _, ok := sec.CaptchaSecret(); ok {
		t.Fatal("cleared")
	}
	if ev := e.events("settings_secret_cleared"); len(ev) != 1 || ev[0].Method != "cli" {
		t.Fatalf("%+v", ev)
	}
	if r := env.Do(AdminRequest{Cmd: CmdCaptchaSecretClear, Operator: "ops"}); !r.OK || len(e.events("settings_secret_cleared")) != 1 {
		t.Fatalf("clearing nothing changes nothing: %+v", r)
	}
	if r := (AdminEnv{}).Do(AdminRequest{Cmd: CmdCaptchaSecretSet, Secret: value, Operator: "ops"}); r.OK || r.Code != "no_secrets" {
		t.Fatalf("%+v", r)
	}
	for _, ev := range e.events("") {
		b, _ := json.Marshal(ev)
		if strings.Contains(string(b), value) {
			t.Fatalf("the secret is in an event: %s", b)
		}
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// A stored secret that is set while the server runs is used by the next sign-in.
func TestStoredSecretIsUsedWithoutARestart(t *testing.T) {
	fp := newFakeProvider(t)
	logs := &syncBuf{}
	e := newEnv(t, envOpts{auth: turnstileAlways, mutate: func(o *Options) {
		o.Logger = slog.New(slog.NewTextHandler(logs, nil))
		o.CaptchaEndpoint, o.CaptchaHTTP, o.SkipProbe = fp.srv.URL, fp.srv.Client(), true
	}})
	sec, err := accounts.OpenSecrets(accounts.Options{StateDir: e.dir, Key: e.key, Log: e.log, Now: e.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	e.svc.o.Secrets = sec
	alice := e.addAccount("alice")
	b := e.browser(addrA)
	tok, ch, _ := b.attempt("", "login")
	fp.setRespond(func(string) (int, any) { return 200, ok("login", fmt.Sprint(ch["cdata"])) })
	if r := e.signInWith(b, alice, goodPassword, tok, "s"); r.Status != 503 {
		t.Fatalf("no secret yet: %d %s", r.Status, r.Body)
	}
	env := e.svc.AdminEnv()
	if r := env.Do(AdminRequest{Cmd: CmdCaptchaSecretSet, Secret: "stored-secret-0123456789", Operator: "ops"}); !r.OK {
		t.Fatalf("%+v", r)
	}
	if r := e.signInWith(b, alice, goodPassword, tok, "s"); r.Status != 200 {
		t.Fatalf("the attempt was not spent by the refusal: %d %s", r.Status, r.Body)
	}
	if got := fp.calls(); len(got) != 1 || got[0].Get("secret") != "stored-secret-0123456789" {
		t.Fatal("the stored secret is what is sent")
	}
	if strings.Contains(logs.String(), "stored-secret") {
		t.Fatal("the secret is in the log")
	}
}

// ---- the sets and the budgets

func TestNonceSetsAreBoundedAndNeverEvict(t *testing.T) {
	clk := &clock{}
	clk.t.Store(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC).Unix())
	exp := func(d time.Duration) time.Time { return clk.Now().Add(d) }

	t.Run("single use", func(t *testing.T) {
		s := newNonceSet(clk.Now, 5, 100)
		if s.Add("n1", "b", exp(time.Minute), 0) != useOK || s.Add("n1", "b", exp(time.Minute), 0) != useDup || !s.Has("n1") {
			t.Fatal("recorded once")
		}
	})
	t.Run("per bucket quota and capacity, nothing evicted", func(t *testing.T) {
		s := newNonceSet(clk.Now, 3, 5)
		for i := 0; i < 3; i++ {
			if s.Add(fmt.Sprint("a", i), "A", exp(time.Minute), 0) != useOK {
				t.Fatal(i)
			}
		}
		if s.Add("a3", "A", exp(time.Minute), 0) != useFull {
			t.Fatal("quota")
		}
		s.Add("b0", "B", exp(time.Minute), 0)
		s.Add("b1", "B", exp(time.Minute), 0)
		if s.Add("c0", "C", exp(time.Minute), 0) != useFull {
			t.Fatal("capacity")
		}
		for _, n := range []string{"a0", "a1", "a2", "b0", "b1"} {
			if !s.Has(n) {
				t.Fatalf("%s was evicted", n)
			}
		}
	})
	t.Run("entries go when their token has expired", func(t *testing.T) {
		s := newNonceSet(clk.Now, 3, 3)
		s.Add("x", "A", exp(2*time.Minute), 0)
		if !s.Has("x") {
			t.Fatal()
		}
		clk.Advance(4 * time.Minute)
		if s.Has("x") || s.Len() != 0 || s.BucketEntries("A") != 0 {
			t.Fatal("expired entries are dropped, with their quota")
		}
		if s.Add("x", "A", exp(time.Minute), 0) != useOK {
			t.Fatal("room again")
		}
	})
	t.Run("an entry is kept at least until its token expires", func(t *testing.T) {
		s := newNonceSet(clk.Now, 3, 3)
		s.Add("y", "A", exp(5*time.Minute), 0)
		clk.Advance(4*time.Minute + 59*time.Second)
		if !s.Has("y") {
			t.Fatal("dropped before it expired")
		}
	})
}

func TestSolvedSetPartitions(t *testing.T) {
	clk := &clock{}
	clk.t.Store(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC).Unix())
	exp := clk.Now().Add(5 * time.Minute)
	s := newSolvedSet(clk.Now)
	// sizes of 8.7
	if got := []int{s.capacity[partGood], s.capacity[partHeadroom], s.capacity[partGeneral]}; got[0] != 50_000 || got[1] != 30_000 || got[2] != 220_000 || s.perBucket != 30 {
		t.Fatalf("%v", got)
	}
	if s.Spend("n", "A", false, exp) != useOK || s.Spend("n", "B", false, exp) != useDup {
		t.Fatal("single use")
	}
	// 30 per bucket
	for i := 0; i < 29; i++ {
		if s.Spend(fmt.Sprint("q", i), "A", false, exp) != useOK {
			t.Fatal(i)
		}
	}
	if s.Spend("over", "A", false, exp) != useFull || s.Has("over") {
		t.Fatal("a bucket holds at most 30")
	}
	// the first three of a bucket go to headroom, the rest to general
	if s.count[partHeadroom] != 3 || s.count[partGeneral] != 27 {
		t.Fatalf("headroom %d general %d", s.count[partHeadroom], s.count[partGeneral])
	}
	// a small partition set up to see what a full one does
	small := &solvedSet{newNonceSet(clk.Now, 30, 2, 2, 2)}
	spend := func(n, b string, good bool) useResult { return small.Spend(n, b, good, exp) }
	// general fills with buckets that already hold three
	for _, n := range []string{"a1", "a2", "a3"} {
		small.used[n] = nonceEntry{bucket: "X", part: partGeneral, minute: exp.Unix() / 60}
	}
	small.perBkt["X"], small.count[partGeneral] = 3, 2
	small.used["a1"] = nonceEntry{bucket: "X", part: partGeneral, minute: exp.Unix() / 60}
	if spend("x", "X", false) != useFull {
		t.Fatal("general is full and X has no headroom: refused, nothing evicted")
	}
	if !small.Has("a1") {
		t.Fatal("nothing is evicted")
	}
	// a new bucket still has headroom, and a good bucket its own partition, while general is full
	if spend("h1", "N", false) != useOK || spend("g1", "G", true) != useOK {
		t.Fatal("headroom and good stay available when general is full")
	}
	if small.count[partHeadroom] != 1 || small.count[partGood] != 1 {
		t.Fatalf("partitions: %v", small.count)
	}
	// filling headroom and good does not make room in general
	spend("h2", "N2", false)
	spend("g2", "G2", true)
	if spend("h3", "N3", false) != useFull || spend("g3", "G3", true) != useFull {
		t.Fatal("full partitions refuse")
	}
}

func TestImageBudgets(t *testing.T) {
	clk := &clock{}
	clk.t.Store(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC).Unix())
	b := newImageBudget(clk.Now)
	for i := 0; i < imageRenderPerBucket; i++ {
		if !b.Take("A") {
			t.Fatalf("render %d", i)
		}
	}
	if b.Take("A") {
		t.Fatal("10 a minute per bucket")
	}
	if !b.Take("B") {
		t.Fatal("another bucket has its own")
	}
	clk.Advance(time.Minute)
	if !b.Take("A") {
		t.Fatal("a new minute")
	}
	// 50 a second for the server
	b = newImageBudget(clk.Now)
	n := 0
	for i := 0; i < 200; i++ {
		if b.Take(fmt.Sprint("bucket", i)) {
			n++
		}
	}
	if n != imageRenderPerSecond {
		t.Fatalf("%d renders in one instant", n)
	}
	clk.Advance(time.Second)
	if !b.Take("later") {
		t.Fatal("the budget refills")
	}
}

// Over HTTP: the 11th image a network asks for in a minute is refused.
func TestImageRenderingIsBudgetedPerBucket(t *testing.T) {
	e := newCapEnv(t, imageAlways, nil)
	b := e.browser(addrA)
	for i := 0; i < imageRenderPerBucket; i++ {
		if r := b.post("/auth/local/attempt", map[string]string{"context": "login"}); r.Status != 200 {
			t.Fatalf("%d: %d %s", i, r.Status, r.Body)
		}
	}
	if r := b.post("/auth/local/attempt", map[string]string{"context": "login"}); r.Status != 429 || r.code() != "too_many_attempts" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	if r := e.browser(addrB).post("/auth/local/attempt", map[string]string{"context": "login"}); r.Status != 200 {
		t.Fatal("another network is not affected")
	}
}

// The image reservations: a bucket may reserve 10 at a time, and a full image set refuses a token unchecked.
func TestImageSetFullRefusesWithoutChecking(t *testing.T) {
	e := newCapEnv(t, imageAlways, nil)
	alice := e.addAccount("alice")
	b := e.browser(addrA)
	tok, _, _ := b.attempt("", "login")
	ans := e.imageAnswer(tok)
	for i := 0; i < imageSetPerBucket; i++ {
		e.svc.imageSet.Add(fmt.Sprint("other", i), "203.0.113.10", e.clk.Now().Add(time.Minute), 0)
	}
	r := e.signInWith(b, alice, goodPassword, tok, ans)
	if r.Status != 401 || r.code() != "captcha_required" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	if e.svc.imageSet.Has(attemptNonce(e.env, tok)) {
		t.Fatal("not reserved")
	}
}

// A solved attempt with no room in the solved set is refused, and nothing is evicted to make room.
func TestSolvedSetFullRefusesTheSpend(t *testing.T) {
	e := newCapEnv(t, imageAlways, nil)
	alice := e.addAccount("alice")
	b := e.browser(addrA)
	for i := 0; i < solvedPerBucket; i++ {
		e.svc.solved.Spend(fmt.Sprint("n", i), "203.0.113.10", false, e.clk.Now().Add(time.Hour))
	}
	tok, _, _ := b.attempt("", "login")
	r := e.signInWith(b, alice, goodPassword, tok, e.imageAnswer(tok))
	if r.Status != 429 || r.code() != "too_many_attempts" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	if !e.svc.solved.Has("n0") {
		t.Fatal("evicted")
	}
	e.svc.refused.Flush(e.clk.Now().Add(time.Hour), true)
	found := false
	for _, ev := range e.events("login_refused") {
		found = found || ev.Reason == "quota"
	}
	if !found {
		t.Fatal("quota is audited")
	}
}

func TestGoodBucketSpendsInTheGoodPartition(t *testing.T) {
	e := newCapEnv(t, imageAlways+"  throttle: {max: 1000, window: 15m}\n", nil)
	alice := e.addAccount("alice")
	b := e.browser(addrA)
	signIn := func(name, password string) resp {
		tok, _, _ := b.attempt(name, "login")
		return e.signInWith(b, alice, password, tok, e.imageAnswer(tok))
	}
	// a first sign-in makes addrA one of alice's good networks (it is spent in the general or headroom partition: it is not good yet)
	if r := signIn("alice", goodPassword); r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	if e.svc.solved.count[partGood] != 0 {
		t.Fatalf("the first sign-in is not from a good network yet: %v", e.svc.solved.count)
	}
	for i := 0; i < 3; i++ {
		if r := signIn("alice", "wrong password!!"); r.code() != "sign_in_failed" {
			t.Fatalf("%d %s", r.Status, r.Body)
		}
	}
	if e.svc.solved.count[partGood] == 0 {
		t.Fatalf("a sign-in for alice from a good network spends in the good partition: %v", e.svc.solved.count)
	}
}

// ---- concurrency

func TestConcurrentSignInsWithTheCaptchaOn(t *testing.T) {
	e := newCapEnv(t, imageAlways+"  throttle: {max: 1000, window: 15m}\n", nil)
	alice := e.addAccount("alice")
	const n = 16
	addr := func(i int) string { return fmt.Sprintf("198.51.100.%d", i+1) }
	toks, ans, codes := make([]string, n), make([]string, n), make([]string, n)
	for i := range toks {
		toks[i], _, _ = e.browser(addr(i)).attempt("", "login")
		ans[i] = e.imageAnswer(toks[i])
		codes[i] = e.code(alice)
		e.clk.Advance(-31 * time.Second) // the codes are distinct steps; the attempts must not expire meanwhile
	}
	_ = codes
	var wg sync.WaitGroup
	var okc, replayed atomic.Int32
	for i := 0; i < n; i++ {
		// the same attempt and answer from the right network and, at the same moment, from another: only the first can be used,
		// and only from the network the attempt was minted for
		wg.Add(2)
		go func() {
			defer wg.Done()
			r := e.browser(addr(i)).post("/auth/local/login", map[string]string{"username": "alice", "password": goodPassword, "code": "000000", "attempt": toks[i], "captcha": ans[i]})
			if r.code() == "sign_in_failed" || r.Status == 200 {
				okc.Add(1) // through the CAPTCHA (the code is wrong on purpose)
			}
		}()
		go func() {
			defer wg.Done()
			r := e.browser(addr((i+1)%n)).post("/auth/local/login", map[string]string{"username": "alice", "password": goodPassword, "code": "000000", "attempt": toks[i], "captcha": ans[i]})
			if r.code() == "captcha_required" {
				replayed.Add(1)
			}
		}()
	}
	wg.Wait()
	if okc.Load() != n || replayed.Load() != n {
		t.Fatalf("through %d of %d, refused elsewhere %d", okc.Load(), n, replayed.Load())
	}
}

// A passkey ceremony in an attempt whose nonce the CAPTCHA has already recorded is not recorded a second time, so a verified solve
// does not lose its passkey to a full free set; one that was not recorded by the CAPTCHA is recorded, as in piece 4.
func TestCeremonyOfARecordedAttemptIsNotRecordedAgain(t *testing.T) {
	e := newCapEnv(t, imageAlways, nil)
	ss := &sealedSessions{s: e.svc.sealer, purpose: purposeLogin, now: e.clk.Now, replay: e.svc.replay}
	ctx := withBucket(context.Background(), addrA)
	id, err := ss.Put(ctx, &webauthn.SessionData{Challenge: "c"})
	if err != nil {
		t.Fatal(err)
	}
	nonce := attemptNonce(e.env, id)
	before := len(e.svc.replay.used)
	if _, ok := ss.Take(withSpent(ctx, nonce), id); !ok || len(e.svc.replay.used) != before {
		t.Fatal("a recorded attempt's ceremony is taken without being recorded again")
	}
	if _, ok := ss.Take(ctx, id); !ok || len(e.svc.replay.used) != before+1 {
		t.Fatal("otherwise it is recorded")
	}
	if _, ok := ss.Take(ctx, id); ok {
		t.Fatal("and used once")
	}
	// the nonce of another attempt does not stand in for this one
	id2, _ := ss.Put(ctx, &webauthn.SessionData{Challenge: "c"})
	if _, ok := ss.Take(withSpent(ctx, "some-other-nonce"), id2); !ok || len(e.svc.replay.used) != before+2 {
		t.Fatal("the marker names one nonce")
	}
}
