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
	"slices"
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
func (b *browser) attempt(kind string) (token string, challenge map[string]any, needed bool) {
	b.e.t.Helper()
	return b.mint(map[string]any{"context": kind})
}

// attemptChallenge asks for one with a CAPTCHA, as the page does after a sign-in was answered captcha_required.
func (b *browser) attemptChallenge(kind string) (token string, challenge map[string]any, needed bool) {
	b.e.t.Helper()
	return b.mint(map[string]any{"context": kind, "challenge": true})
}

func (b *browser) mint(body map[string]any) (token string, challenge map[string]any, needed bool) {
	b.e.t.Helper()
	r := b.post("/auth/local/attempt", body)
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

// reasons lists the reasons of the captcha_failed summaries written so far, in order (each summary carries a histogram "reasons:a=1,b=2").
func reasons(e *env) []string {
	var out []string
	for _, ev := range e.events("captcha_failed") {
		for _, d := range ev.Detail {
			if v, ok := strings.CutPrefix(d, "reasons:"); ok {
				for _, kv := range strings.Split(v, ",") {
					out = append(out, strings.SplitN(kv, "=", 2)[0])
				}
			}
		}
	}
	return out
}

// ---- the image provider

func TestImageCaptchaAttemptAndSolve(t *testing.T) {
	e := newCapEnv(t, imageAlways, nil)
	alice := e.addAccount("alice")
	b := e.browser(addrA)
	tok, ch, need := b.attempt("login")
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
	tok, _, _ := b.attempt("login")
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
	e.svc.Tick()
	if got := strings.Join(reasons(e.env), ","); !strings.Contains(got, "wrong_answer") || !strings.Contains(got, "binding") {
		t.Fatalf("a wrong answer, then the right answer to a used image: %v", got)
	}
	// a new attempt works, and then cannot be replayed
	tok2, _, _ := b.attempt("login")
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
	tok, _, _ := a.attempt("login")
	ans := e.imageAnswer(tok)
	if r := e.signInWith(bb, alice, goodPassword, tok, ans); r.Status != 401 || r.code() != "captcha_required" {
		t.Fatalf("an attempt minted for another network is refused: %d %s", r.Status, r.Body)
	}
	// the same network may still use it: the refusal did not spend it
	if r := e.signInWith(a, alice, goodPassword, tok, ans); r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	// a token of another purpose, a changed one and garbage
	tok2, _, _ := a.attempt("login")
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
	tok3, _, _ := a.attempt("login")
	ans3 := e.imageAnswer(tok3)
	e.clk.Advance(ceremonyTTL + time.Second)
	if r := e.signInWith(a, alice, goodPassword, tok3, ans3); r.Status != 401 || r.code() != "captcha_required" {
		t.Fatalf("an expired attempt: %d %s", r.Status, r.Body)
	}
	e.svc.Tick()
	if !slices.Contains(reasons(e.env), "expired") {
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
	before := e.svc.hashed.Load()
	var answers []string
	for _, name := range []string{"alice", "nobody", "bob"} {
		b := e.browser(addrA)
		tok, _, _ := b.attempt("login")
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
	if e.svc.hashed.Load() != before {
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
	// no failures: no CAPTCHA, but the attempt is still single use, and a sign-in needs one
	tok, ch, need := b.attempt("login")
	if need || ch != nil {
		t.Fatalf("not needed yet: %v", ch)
	}
	if r := e.signInWith(b, alice, "wrong password!!", tok, ""); r.Status != 401 || r.code() != "sign_in_failed" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	for i := 0; i < 2; i++ {
		tok, _, need = b.attempt("login")
		if need {
			t.Fatalf("failure %d: below the threshold", i+1)
		}
		e.signInWith(b, alice, "wrong password!!", tok, "")
	}
	// three failures in the window: the bucket is at the threshold, and the next attempt carries a CAPTCHA
	tok, ch, need = b.attempt("login")
	if !need || ch["provider"] != "image" {
		t.Fatalf("the bucket reached the threshold: %v", ch)
	}
	// and the sign-in with the right answer is let through: the trigger fired, the CAPTCHA was solved
	if r := e.signInWith(b, alice, goodPassword, tok, e.imageAnswer(tok)); r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
}

// REGRESSION: an attempt used once without a CAPTCHA cannot be used again with a solve after the trigger has fired. Single use is one
// fact, whatever path took the nonce (here the free use, then a solve): the second use is refused before the provider is asked and
// before any hash.
func TestAttemptUsedWithoutACaptchaCannotBeReplayedWithASolve(t *testing.T) {
	fp := newFakeProvider(t)
	fp.setRespond(func(string) (int, any) { return 200, map[string]any{"success": true, "hostname": "rackbook.test"} })
	e := newCapEnv(t, "  captcha: {enabled: true, provider: recaptcha, site_key: k-1}\n  throttle: {max: 1000, window: 15m}\n", fp)
	dana := e.addAccount("dana")
	b := e.browser(addrA)
	tok, _, need := b.attempt("login")
	if need {
		t.Fatal("not needed yet")
	}
	// dana's sign-in with the attempt, no CAPTCHA, a wrong password (a guess)
	if r := e.signInWith(b, dana, "wrong password!!", tok, ""); r.code() != "sign_in_failed" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	// the trigger fires
	for i := 0; i < 3; i++ {
		t2, _, _ := b.attempt("login")
		e.signInWith(b, dana, "wrong password!!", t2, "")
	}
	if _, _, need := b.attempt("login"); !need {
		t.Fatal("the CAPTCHA is required now")
	}
	calls, seq := len(fp.calls()), e.svc.hashed.Load()
	// the old attempt again, now with a solve the provider would accept
	r := e.signInWith(b, dana, goodPassword, tok, "a-valid-solve")
	if r.Status != 401 || r.code() != "captcha_required" {
		t.Fatalf("a used attempt must not be replayed with a solve: %d %s", r.Status, r.Body)
	}
	if len(fp.calls()) != calls || e.svc.hashed.Load() != seq {
		t.Fatal("the replay is refused before the provider is asked and before any hash")
	}
}

// REGRESSION: the same for an image attempt. One that was used for a wrong guess at the password (its CAPTCHA was right) is spent for
// good: reusing it with the right answer is refused, at the same network and at another.
func TestAttemptUsedForAWrongGuessCannotBeReusedWithASolve(t *testing.T) {
	e := newCapEnv(t, imageAlways+"  throttle: {max: 1000, window: 15m}\n", nil)
	alice := e.addAccount("alice")
	b := e.browser(addrA)
	tok, _, _ := b.attempt("login")
	ans := e.imageAnswer(tok)
	if r := e.signInWith(b, alice, "wrong password!!", tok, ans); r.code() != "sign_in_failed" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	for _, br := range []*browser{b, e.browser(addrA)} {
		if r := e.signInWith(br, alice, goodPassword, tok, ans); r.Status != 401 || r.code() != "captcha_required" {
			t.Fatalf("%d %s", r.Status, r.Body)
		}
	}
	if e.svc.spent.Count(partGood)+e.svc.spent.Count(partHeadroom)+e.svc.spent.Count(partGeneral) != 1 {
		t.Fatal("the solve is in the solved partitions once")
	}
}

// REGRESSION: a ceremony taken by another path (a re-authentication or a reset proof take theirs through Take, with no CAPTCHA) cannot
// be replayed at the sign-in, and a sign-in's attempt cannot be taken afterwards by them.
func TestCeremonyTakenElsewhereCannotBeReplayedAtSignIn(t *testing.T) {
	for _, imageMode := range []string{imageAlways, imageAfter} {
		e := newCapEnv(t, imageMode+"  throttle: {max: 1000, window: 15m}\n", nil)
		alice := e.addAccount("alice")
		b := e.browser(addrA)
		ss := &sealedSessions{s: e.svc.sealer, purpose: purposeLogin, now: e.clk.Now, spent: e.svc.spent}
		ctx := withBucket(context.Background(), addrA)

		// the attempt the page minted for the sign-in (it has the kind and, for always, the image) is taken by a ceremony path
		tok, _, _ := b.attempt("login")
		if _, ok := ss.Take(ctx, tok); !ok {
			t.Fatal("the first take works")
		}
		ans := ""
		if strings.Contains(imageMode, "always") {
			ans = e.imageAnswer(tok)
		}
		if r := e.signInWith(b, alice, goodPassword, tok, ans); r.Status != 401 || r.code() != "captcha_required" {
			t.Fatalf("%s: a ceremony taken by another path is replayed at the sign-in: %d %s", imageMode, r.Status, r.Body)
		}
		// the other way round: the sign-in used the attempt, so a ceremony can not take it
		tok2, _, _ := b.attempt("login")
		ans2 := ""
		if strings.Contains(imageMode, "always") {
			ans2 = e.imageAnswer(tok2)
		}
		if r := e.signInWith(b, alice, "wrong password!!", tok2, ans2); r.code() != "sign_in_failed" {
			t.Fatalf("%d %s", r.Status, r.Body)
		}
		if _, ok := ss.Take(ctx, tok2); ok {
			t.Fatalf("%s: a ceremony of an attempt the sign-in used must not be taken again", imageMode)
		}
	}
}

// The name that has failed the threshold in the window needs a CAPTCHA from any network, decided at the sign-in where the name is
// supplied: the attempt carries no name, and the answer is the same for an account and for a name that is none.
func TestAfterFailuresFiresOnTheNameAtTheSignIn(t *testing.T) {
	e := newCapEnv(t, imageAfter+"  throttle: {max: 1000, window: 15m}\n", nil)
	alice := e.addAccount("alice")
	for i := 0; i < 3; i++ {
		for _, name := range []string{"alice", "ghost"} {
			b := e.browser(fmt.Sprintf("198.51.100.%d", 50+i))
			tok, _, _ := b.attempt("login")
			b.post("/auth/local/login", map[string]string{"username": name, "password": "wrong password!!", "code": "000000", "attempt": tok})
		}
	}
	fresh := e.browser("192.0.2.9")
	var answers []string
	for _, name := range []string{"alice", "ghost"} {
		tok, ch, need := fresh.attempt("login")
		if need || ch != nil {
			t.Fatal("the attempt knows no name: nothing is drawn for a network without failures")
		}
		before := e.svc.hashed.Load()
		r := fresh.post("/auth/local/login", map[string]string{"username": name, "password": goodPassword, "code": e.code(alice), "attempt": tok})
		if r.Status != 401 || r.code() != "captcha_required" || e.svc.hashed.Load() != before {
			t.Fatalf("%s: %d %s", name, r.Status, r.Body)
		}
		answers = append(answers, r.Body)
	}
	if answers[0] != answers[1] {
		t.Fatalf("an account and a name that is none are answered alike: %q %q", answers[0], answers[1])
	}
	// the page then asks for a challenge, solves it and signs in (the attempt that was refused was spent)
	tok, ch, need := fresh.attemptChallenge("login")
	if !need || ch["provider"] != "image" {
		t.Fatalf("%v", ch)
	}
	if r := e.signInWith(fresh, alice, goodPassword, tok, e.imageAnswer(tok)); r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	// a name with no failures needs nothing
	bob := e.addAccount("bob")
	b2 := e.browser("192.0.2.11")
	tok, _, _ = b2.attempt("login")
	if r := e.signInWith(b2, bob, goodPassword, tok, ""); r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
}

// The attempt has no username: whatever a caller sends, the answer does not depend on per-name state.
func TestAttemptIgnoresAUsername(t *testing.T) {
	e := newCapEnv(t, imageAfter+"  throttle: {max: 1000, window: 15m}\n", nil)
	for i := 0; i < 3; i++ {
		b := e.browser(fmt.Sprintf("198.51.100.%d", 50+i))
		tok, _, _ := b.attempt("login")
		b.post("/auth/local/login", map[string]string{"username": "alice", "password": "wrong password!!", "code": "000000", "attempt": tok})
	}
	b := e.browser("192.0.2.9")
	for _, name := range []string{"alice", "ghost", ""} {
		r := b.post("/auth/local/attempt", map[string]string{"context": "login", "username": name})
		if r.json()["captcha"] != false || r.json()["challenge"] != nil {
			t.Fatalf("%q: %s", name, r.Body)
		}
	}
}

// With the CAPTCHA on, reaching the throttle makes it required instead of refusing: a shared network gets a CAPTCHA, not a 429.
func TestThrottleMakesTheCaptchaRequiredInsteadOfRefusing(t *testing.T) {
	e := newCapEnv(t, "  captcha: {enabled: true, provider: image, threshold: 100}\n  throttle: {max: 3, window: 15m}\n", nil)
	alice := e.addAccount("alice")
	b := e.browser(addrA)
	for i := 0; i < 3; i++ {
		tok, _, need := b.attempt("login")
		if need {
			t.Fatalf("attempt %d: needed too early", i)
		}
		e.signInWith(b, alice, "wrong password!!", tok, "")
	}
	tok, ch, need := b.attempt("login")
	if !need || ch == nil {
		t.Fatal("the throttle's max is reached: a CAPTCHA is required for the bucket")
	}
	// without a solve: the CAPTCHA answer, not a 429
	if r := e.signInWith(b, alice, goodPassword, tok, ""); r.Status != 401 || r.code() != "captcha_required" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	// with the solve the attempt goes past the throttle
	tok, _, _ = b.attempt("login")
	if r := e.signInWith(b, alice, goodPassword, tok, e.imageAnswer(tok)); r.Status != 200 {
		t.Fatalf("a solved CAPTCHA goes past the throttle: %d %s", r.Status, r.Body)
	}
	// an attempt that was minted before the limit was reached and not solved is not let through by the throttle's absence
	e2 := newCapEnv(t, "  captcha: {enabled: true, provider: image, threshold: 100}\n  throttle: {max: 2, window: 15m}\n", nil)
	alice2 := e2.addAccount("alice")
	c := e2.browser(addrA)
	early, _, _ := c.attempt("login")
	for i := 0; i < 2; i++ {
		tok, _, _ := c.attempt("login")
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
		tok, _, need := b.attempt("login")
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
	if _, ch, need := b.attempt("login"); !need || ch == nil {
		t.Fatalf("the free set has no room for this network: a CAPTCHA is required (%v)", ch)
	}
	// another network is not affected
	if _, _, need := e.browser(addrB).attempt("login"); need {
		t.Fatal("the quota is per network")
	}
}

// ---- token providers

func TestTurnstileSignInChecksActionCdataAndHost(t *testing.T) {
	fp := newFakeProvider(t)
	e := newCapEnv(t, turnstileAlways, fp)
	alice := e.addAccount("alice")
	b := e.browser(addrA)
	tok, ch, need := b.attempt("login")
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
			tok, ch, _ := b.attempt("login")
			c := fmt.Sprint(ch["cdata"])
			fp.setRespond(func(string) (int, any) { return 200, tc.resp(c) })
			before := e.svc.hashed.Load()
			r := e.signInWith(b, alice, goodPassword, tok, "solve")
			if r.Status != 401 || r.code() != "captcha_required" || e.svc.hashed.Load() != before {
				t.Fatalf("%d %s", r.Status, r.Body)
			}
			e.svc.Tick()
			if !slices.Contains(reasons(e.env), tc.reason) {
				t.Fatalf("captcha_failed with reason %s: %v", tc.reason, reasons(e.env))
			}
			// refused, so the attempt is not spent by it: nothing was recorded as solved
			if e.svc.spent.Has(attemptNonce(e.env, tok)) {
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
			tok, ch, need := b.attempt("login")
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
	tok, _, _ := b.attempt("login")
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
	if !e.svc.spent.Has(attemptNonce(e.env, tok)) {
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
	tok, _, _ := b.attempt("login")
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
			case "captcha_required", "busy": // a replay, or no verify slot for this network (it has two): nothing was spent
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
		toks[i], _, _ = e.browser(fmt.Sprintf("198.51.100.%d", i+1)).attempt("login")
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
			tok, _, _ := b.attempt("login")
			before := e.svc.hashed.Load()
			r := e.signInWith(b, alice, goodPassword, tok, "s")
			if r.Status != 503 || r.code() != "captcha_unavailable" || r.Header.Get("Retry-After") == "" || e.svc.hashed.Load() != before {
				t.Fatalf("%d %s", r.Status, r.Body)
			}
			// the attempt is not spent by an outage: the same attempt works when the provider is back
			var ch map[string]any
			var tok2 string
			tok2, ch, _ = b.attempt("login")
			fp.setRespond(func(string) (int, any) { return 200, ok("login", fmt.Sprint(ch["cdata"])) })
			if r := e.signInWith(b, alice, goodPassword, tok2, "s"); r.Status != 200 {
				t.Fatalf("%d %s", r.Status, r.Body)
			}
			e.svc.Tick()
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
		tok, _, _ := b.attempt("login")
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
		tok, _, _ := b.attempt("login")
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
	tok, _, need := b.attempt("login")
	if need {
		t.Fatal("not needed yet")
	}
	if r := e.signInWith(b, alice, goodPassword, tok, ""); r.Status != 200 {
		t.Fatalf("a sign-in that needs no CAPTCHA is not touched: %d %s", r.Status, r.Body)
	}
	e.svc.o.EnvCaptchaSecret = ""
	b2 := e.browser(addrB)
	for i := 0; i < 3; i++ {
		tok, _, _ := b2.attempt("login")
		e.signInWith(b2, alice, "wrong password!!", tok, "")
	}
	tok2, ch, need := b2.attempt("login")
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
	if err := sec.Apply(accounts.Update{Set: map[string]string{accounts.SecretCaptchaPrefix + "turnstile": "stored-secret-0123456789"}}, audit.Event{Method: "cli"}); err != nil {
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
	tok, ch, _ := b.attempt("login")
	fp.setRespond(func(string) (int, any) {
		m := ok("login", fmt.Sprint(ch["cdata"]))
		m["hostname"] = "RackBook.Test"
		return 200, m
	})
	if r := e.signInWith(b, alice, goodPassword, tok, "s"); r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	// another host, a host that only ends like ours, ours inside another name, and none at all are refused
	for name, host := range map[string]string{"other host": "evil.example", "suffix": "evilrackbook.test", "subdomain": "x.rackbook.test", "inside": "rackbook.test.evil.example", "port": "rackbook.test:8443"} {
		b := e.browser(addrB)
		tok, ch, _ := b.attempt("login")
		fp.setRespond(func(string) (int, any) {
			m := ok("login", fmt.Sprint(ch["cdata"]))
			m["hostname"] = host
			return 200, m
		})
		if r := e.signInWith(b, alice, goodPassword, tok, "s"); r.Status != 401 || r.code() != "captcha_required" {
			t.Errorf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	e.svc.Tick()
	if got := reasons(e.env); len(got) == 0 || got[0] != "hostname_mismatch" {
		t.Fatalf("%v", got)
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
		tok, _, _ := b.attempt("login")
		record(e.signInWith(b, alice, goodPassword, tok, "s"))
	}
	b := e.browser(addrA)
	a := b.post("/auth/local/attempt", map[string]string{"context": "login"})
	record(a)
	cfgResp := httptest.NewRecorder()
	e.mux.ServeHTTP(cfgResp, httptest.NewRequest("GET", "/auth/config", nil))
	out.WriteString(cfgResp.Body.String())
	e.svc.probeOnce(context.Background())
	e.svc.Tick()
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
	at, ch, need := b.attempt("link")
	if !need || ch["provider"] != "image" {
		t.Fatalf("%v", ch)
	}
	if r := b.post("/auth/local/setup/open", map[string]string{"token": tok, "attempt": at, "captcha": "00000"}); r.Status != 401 {
		t.Fatalf("a wrong answer: %d %s", r.Status, r.Body)
	}
	at, _, _ = b.attempt("link")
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
	at, ch, need := b.attempt("link")
	if !need || ch["action"] != "link" {
		t.Fatalf("%v", ch)
	}
	fp.setRespond(func(string) (int, any) { return 200, ok("login", fmt.Sprint(ch["cdata"])) })
	if r := b.post("/auth/local/setup/open", map[string]string{"token": tok, "attempt": at, "captcha": "s"}); r.Status != 401 {
		t.Fatalf("a login action does not open a link: %d %s", r.Status, r.Body)
	}
	at, ch, _ = b.attempt("link")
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
	for prov, want := range map[string]string{"recaptcha": "https://www.google.com/recaptcha/", "hcaptcha": "https://*.hcaptcha.com"} {
		e.setAuth(envOpts{auth: "  captcha: {enabled: true, provider: " + prov + ", site_key: k}\n"})
		got := e.svc.CSPSources("/auth/login")
		if !has(got, "frame-src", want) {
			t.Errorf("%s: %v", prov, got)
		}
		for dir, origins := range got {
			for _, o := range origins {
				if strings.Contains(o, "cloudflare") {
					t.Errorf("%s: %v", prov, got)
				}
				// Google's origins are scoped to the paths it publishes: the rest of google.com and gstatic.com is not allowed
				if prov == "recaptcha" && !strings.HasSuffix(o, "/recaptcha/") {
					t.Errorf("recaptcha %s: %q is not path-scoped", dir, o)
				}
			}
		}
		if prov == "recaptcha" && (got["connect-src"] != nil || got["style-src"] != nil) {
			t.Errorf("reCAPTCHA v2 needs neither connect-src nor style-src: %v", got)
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
	if r := env.Do(AdminRequest{Provider: "turnstile", Cmd: CmdCaptchaSecretSet, Secret: value}); r.OK || r.Error == "" {
		t.Fatalf("an operator name is needed: %+v", r)
	}
	r := env.Do(AdminRequest{Provider: "turnstile", Cmd: CmdCaptchaSecretSet, Secret: value, Operator: "ops"})
	if !r.OK || strings.Contains(fmt.Sprint(r), value) {
		t.Fatalf("%+v", r)
	}
	if v, ok := sec.CaptchaSecretFor("turnstile"); !ok || v != value || !sec.Status().HasCaptchaSecret {
		t.Fatal("stored")
	}
	ev := e.events("settings_secret_set")
	if len(ev) != 1 || ev[0].Method != "cli" || ev[0].Detail[0] != "operator:ops" || !contains(ev[0].Detail, "name:captcha_secret:turnstile") {
		t.Fatalf("%+v", ev)
	}
	// the file holds it encrypted
	raw, err := os.ReadFile(accounts.SecretsPath(e.dir))
	if err != nil || bytes.Contains(raw, []byte(value)) {
		t.Fatal("secrets.enc holds it in the clear")
	}
	for name, bad := range map[string]string{"empty": "", "short": "abc", "space": "has a space inside", "newline": "abcdefgh\nijkl", "long": strings.Repeat("a", 513), "non-ascii": "secret-密码-1234567"} {
		if r := env.Do(AdminRequest{Provider: "turnstile", Cmd: CmdCaptchaSecretSet, Secret: accounts.Secret(bad), Operator: "ops"}); r.OK || r.Code != "bad_secret" || strings.Contains(r.Error, bad) && bad != "" {
			t.Errorf("%s: %+v", name, r)
		}
	}
	if v, _ := sec.CaptchaSecretFor("turnstile"); v != value {
		t.Fatal("a refused value changed nothing")
	}
	// the deployment's secret wins: the command refuses
	envSet := AdminEnv{Secrets: sec, EnvSecretSet: func() bool { return true }}
	if r := envSet.Do(AdminRequest{Provider: "turnstile", Cmd: CmdCaptchaSecretSet, Secret: "another-secret-0123", Operator: "ops"}); r.OK || r.Code != "set_by_deployment" {
		t.Fatalf("%+v", r)
	}
	if r := envSet.Do(AdminRequest{Cmd: CmdCaptchaSecretClear, Operator: "ops"}); r.OK || r.Code != "set_by_deployment" {
		t.Fatalf("%+v", r)
	}
	if r := env.Do(AdminRequest{Cmd: CmdCaptchaSecretClear, Operator: "ops"}); !r.OK {
		t.Fatalf("%+v", r)
	}
	if _, ok := sec.CaptchaSecretFor("turnstile"); ok {
		t.Fatal("cleared")
	}
	if ev := e.events("settings_secret_cleared"); len(ev) != 1 || ev[0].Method != "cli" {
		t.Fatalf("%+v", ev)
	}
	if r := env.Do(AdminRequest{Cmd: CmdCaptchaSecretClear, Operator: "ops"}); !r.OK || len(e.events("settings_secret_cleared")) != 1 {
		t.Fatalf("clearing nothing changes nothing: %+v", r)
	}
	if r := (AdminEnv{}).Do(AdminRequest{Provider: "turnstile", Cmd: CmdCaptchaSecretSet, Secret: value, Operator: "ops"}); r.OK || r.Code != "no_secrets" {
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
	tok, ch, _ := b.attempt("login")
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

func TestSpentSetIsOneRegistryAndNeverEvicts(t *testing.T) {
	clk := &clock{}
	clk.t.Store(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC).Unix())
	exp := func(d time.Duration) time.Time { return clk.Now().Add(d) }
	o1, o2 := new(byte), new(byte)

	t.Run("a nonce is used once, whatever took it", func(t *testing.T) {
		s := newSpentSet(clk.Now)
		if s.Add("n", "b", exp(time.Minute), o1, partFree) != useOK || !s.Has("n") {
			t.Fatal("recorded")
		}
		// every other way of using it is a replay: another free use, an image reservation, a solve, a ceremony of another request
		if s.Add("n", "b", exp(time.Minute), o2, partFree) != useDup || s.Add("n", "b", exp(time.Minute), o2, partImage) != useDup ||
			s.Spend("n", "b", false, exp(time.Minute), o2) != useDup || s.Claim("n", "b", exp(time.Minute), o2) != useDup || s.Claim("n", "b", exp(time.Minute), nil) != useDup {
			t.Fatal("a replay was accepted")
		}
	})
	t.Run("the ceremony of a recorded attempt is claimed once, by the request that recorded it", func(t *testing.T) {
		s := newSpentSet(clk.Now)
		s.Add("n", "b", exp(time.Minute), o1, partFree)
		if s.Claim("n", "b", exp(time.Minute), o1) != useOK {
			t.Fatal("the owner claims its ceremony")
		}
		if s.Claim("n", "b", exp(time.Minute), o1) != useDup {
			t.Fatal("once")
		}
		// a ceremony nobody recorded is recorded by the claim (a re-authentication, a reset proof) and is then used up for everyone
		if s.Claim("m", "b", exp(time.Minute), nil) != useOK || s.Claim("m", "b", exp(time.Minute), nil) != useDup || s.Add("m", "b", exp(time.Minute), o1, partFree) != useDup {
			t.Fatal("a ceremony taken on its own is used up")
		}
	})
	t.Run("quota per kind and bucket, capacity per partition, nothing evicted", func(t *testing.T) {
		s := newSpentSet(clk.Now)
		for i := 0; i < replayPerBucket; i++ {
			if s.Add(fmt.Sprint("a", i), "A", exp(time.Minute), nil, partFree) != useOK {
				t.Fatal(i)
			}
		}
		if s.Add("a-over", "A", exp(time.Minute), nil, partFree) != useFull || s.Room("A") {
			t.Fatal("a network holds 20 free uses")
		}
		if s.Add("img", "A", exp(time.Minute), nil, partImage) != useOK || !s.Room("B") {
			t.Fatal("the kinds have quotas of their own, and another network has room")
		}
		if !s.Has("a0") {
			t.Fatal("evicted")
		}
	})
	t.Run("entries go when their token has expired, not before", func(t *testing.T) {
		s := newSpentSet(clk.Now)
		s.Add("x", "A", exp(5*time.Minute), nil, partFree)
		clk.Advance(4*time.Minute + 59*time.Second)
		if !s.Has("x") {
			t.Fatal("dropped before it expired")
		}
		clk.Advance(2 * time.Minute)
		if s.Has("x") || s.Len() != 0 || s.BucketEntries("A", partFree) != 0 || s.Count(partFree) != 0 {
			t.Fatal("expired entries are dropped, with their quota")
		}
		if s.Add("x", "A", exp(time.Minute), nil, partFree) != useOK {
			t.Fatal("room again")
		}
	})
}

func TestSolvedPartitions(t *testing.T) {
	clk := &clock{}
	clk.t.Store(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC).Unix())
	exp := clk.Now().Add(5 * time.Minute)
	if partCapacity[partGood] != 50_000 || partCapacity[partHeadroom] != 30_000 || partCapacity[partGeneral] != 220_000 || groupQuota[2] != 30 || partCapacity[partImage] != 20_000 || groupQuota[1] != 10 {
		t.Fatalf("sizes of 8.7: %v %v", partCapacity, groupQuota)
	}
	s := newSpentSet(clk.Now)
	for i := 0; i < 30; i++ {
		if s.Spend(fmt.Sprint("q", i), "A", false, exp, nil) != useOK {
			t.Fatal(i)
		}
	}
	if s.Spend("over", "A", false, exp, nil) != useFull || s.Has("over") {
		t.Fatal("a network holds at most 30 solves")
	}
	if s.Count(partHeadroom) != 3 || s.Count(partGeneral) != 27 {
		t.Fatalf("the first three go to headroom, the rest to general: %d %d", s.Count(partHeadroom), s.Count(partGeneral))
	}
	// a good network uses the good partition
	if s.Spend("g", "G", true, exp, nil) != useOK || s.Count(partGood) != 1 {
		t.Fatal("good")
	}
	// when a partition is full its spend is refused and nothing is evicted, while the others stay open
	saved := partCapacity
	defer func() { partCapacity = saved }()
	partCapacity = [numParts]int{replayCapacity, imageSetCapacity, 2, 2, 2}
	s = newSpentSet(clk.Now)
	for i := 0; i < 4; i++ { // two go to headroom, two to general
		if s.Spend(fmt.Sprint("X", i), "X", false, exp, nil) != useOK {
			t.Fatal(i)
		}
	}
	if s.Spend("Y0", "X", false, exp, nil) != useFull {
		t.Fatal("headroom and general are full: refused")
	}
	if !s.Has("X0") || !s.Has("X3") || s.Has("Y0") {
		t.Fatal("nothing is evicted")
	}
	if s.Spend("G", "G", true, exp, nil) != useOK {
		t.Fatal("the good partition is its own")
	}
	// promotion of an image reservation
	s = newSpentSet(clk.Now)
	partCapacity = saved
	if s.Add("img", "A", exp, nil, partImage) != useOK || s.Promote("img", false) != useOK || s.Count(partImage) != 0 || s.Count(partHeadroom) != 1 || s.BucketEntries("A", partImage) != 0 || s.BucketEntries("A", partGood) != 1 {
		t.Fatal("promote")
	}
	if s.Promote("nope", false) != useDup {
		t.Fatal("a nonce that is not there cannot be promoted")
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
	tok, _, _ := b.attempt("login")
	ans := e.imageAnswer(tok)
	for i := 0; i < imageSetPerBucket; i++ {
		e.svc.spent.Add(fmt.Sprint("other", i), "203.0.113.10", e.clk.Now().Add(time.Minute), nil, partImage)
	}
	r := e.signInWith(b, alice, goodPassword, tok, ans)
	if r.Status != 401 || r.code() != "captcha_required" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	if e.svc.spent.Has(attemptNonce(e.env, tok)) {
		t.Fatal("not reserved")
	}
}

// A solved attempt with no room in the solved set is refused, and nothing is evicted to make room.
func TestSolvedSetFullRefusesTheSpend(t *testing.T) {
	e := newCapEnv(t, imageAlways, nil)
	alice := e.addAccount("alice")
	b := e.browser(addrA)
	for i := 0; i < solvedPerBucket; i++ {
		e.svc.spent.Spend(fmt.Sprint("n", i), "203.0.113.10", false, e.clk.Now().Add(time.Hour), nil)
	}
	tok, _, _ := b.attempt("login")
	r := e.signInWith(b, alice, goodPassword, tok, e.imageAnswer(tok))
	if r.Status != 429 || r.code() != "too_many_attempts" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	if !e.svc.spent.Has("n0") || !e.svc.spent.Has(attemptNonce(e.env, tok)) {
		t.Fatal("evicted")
	}
	e.svc.Tick()
	found := false
	for _, ev := range e.events("login_refused") {
		for _, d := range ev.Detail {
			found = found || strings.Contains(d, "quota=")
		}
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
		tok, _, _ := b.attempt("login")
		return e.signInWith(b, alice, password, tok, e.imageAnswer(tok))
	}
	// a first sign-in makes addrA one of alice's good networks (it is spent in the general or headroom partition: it is not good yet)
	if r := signIn("alice", goodPassword); r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	if e.svc.spent.Count(partGood) != 0 {
		t.Fatal("the first sign-in is not from a good network yet")
	}
	for i := 0; i < 3; i++ {
		if r := signIn("alice", "wrong password!!"); r.code() != "sign_in_failed" {
			t.Fatalf("%d %s", r.Status, r.Body)
		}
	}
	if e.svc.spent.Count(partGood) == 0 {
		t.Fatal("a sign-in for alice from a good network spends in the good partition")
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
		toks[i], _, _ = e.browser(addr(i)).attempt("login")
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

// A passkey ceremony is consumed exactly once, whatever path took it, and Take never skips the registry: the CAPTCHA of the same request
// has recorded the attempt (owner), so the request may claim its ceremony once; any other taker is a replay.
func TestCeremonyIsConsumedOnceWhateverPathTookIt(t *testing.T) {
	e := newCapEnv(t, imageAlways, nil)
	ss := &sealedSessions{s: e.svc.sealer, purpose: purposeLogin, now: e.clk.Now, spent: e.svc.spent}
	ctx := withBucket(context.Background(), addrA)
	put := func() (string, string) {
		id, err := ss.Put(ctx, &webauthn.SessionData{Challenge: "c"})
		if err != nil {
			t.Fatal(err)
		}
		return id, attemptNonce(e.env, id)
	}
	// a ceremony taken on its own (a re-authentication, a reset proof) is recorded, and used once
	id, nonce := put()
	if _, ok := ss.Take(ctx, id); !ok || !e.svc.spent.Has(nonce) {
		t.Fatal("the first take is recorded")
	}
	if _, ok := ss.Take(ctx, id); ok {
		t.Fatal("and used once")
	}
	// a ceremony of an attempt the CAPTCHA recorded for this request: claimed once by that request
	owner := new(byte)
	id2, nonce2 := put()
	e.svc.spent.Add(nonce2, addrA, e.clk.Now().Add(time.Minute), owner, partFree)
	if _, ok := ss.Take(withOwner(ctx, new(byte)), id2); ok {
		t.Fatal("another request cannot claim it")
	}
	if _, ok := ss.Take(withOwner(ctx, owner), id2); !ok {
		t.Fatal("the request that recorded the attempt claims its ceremony")
	}
	if _, ok := ss.Take(withOwner(ctx, owner), id2); ok {
		t.Fatal("once")
	}
	// the registry is the same one the CAPTCHA reads: an attempt a ceremony took is a replay at the sign-in
	id3, nonce3 := put()
	ss.Take(ctx, id3)
	if e.svc.spent.Add(nonce3, addrA, e.clk.Now().Add(time.Minute), owner, partFree) != useDup {
		t.Fatal("a ceremony taken elsewhere is spent for the sign-in too")
	}
}

// One network cannot hold every siteverify slot: it has two, and the rest are everyone else's.
func TestSiteverifySlotsHaveAShareForEachNetwork(t *testing.T) {
	fp := newFakeProvider(t)
	fp.hold = make(chan struct{})
	fp.setRespond(func(string) (int, any) { return 200, map[string]any{"success": true, "hostname": "rackbook.test"} })
	e := newCapEnv(t, "  captcha: {enabled: true, provider: recaptcha, site_key: k-1, trigger: always}\n  throttle: {max: 1000, window: 15m}\n", fp)
	post := func(addr, tok string) resp {
		return e.browser(addr).post("/auth/local/login", map[string]string{"username": "alice", "password": "wrong password!!", "code": "000000", "attempt": tok, "captcha": "s"})
	}
	toks := make([]string, maxVerifyPerBucket+1)
	for i := range toks {
		toks[i], _, _ = e.browser(addrA).attempt("login")
	}
	var wg sync.WaitGroup
	for i := 0; i < maxVerifyPerBucket; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); post(addrA, toks[i]) }()
	}
	deadline := time.Now().Add(10 * time.Second)
	for fp.inside.Load() < int32(maxVerifyPerBucket) {
		if time.Now().After(deadline) {
			t.Fatal("the calls did not reach the provider")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if r := post(addrA, toks[maxVerifyPerBucket]); r.Status != 503 || r.code() != "busy" {
		t.Fatalf("a third call from the same network: %d %s", r.Status, r.Body)
	}
	other, _, _ := e.browser(addrB).attempt("login")
	done := make(chan resp, 1)
	go func() { done <- post(addrB, other) }()
	deadline = time.Now().Add(10 * time.Second)
	for fp.inside.Load() < int32(maxVerifyPerBucket)+1 {
		if time.Now().After(deadline) {
			t.Fatal("another network was starved of a slot")
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(fp.hold)
	wg.Wait()
	if r := <-done; r.code() != "sign_in_failed" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	if len(e.svc.vslots.per) != 0 || len(e.svc.siteverifySlots) != 0 {
		t.Fatal("slots are given back")
	}
}

// A wrong or junk solve is a guess: it counts toward the throttle, which with the CAPTCHA on makes the CAPTCHA required for the
// network. No name is touched.
func TestJunkSolvesCountTowardTheThrottle(t *testing.T) {
	fp := newFakeProvider(t) // answers success: false to every token
	e := newCapEnv(t, "  captcha: {enabled: true, provider: recaptcha, site_key: k-1}\n  throttle: {max: 4, window: 15m}\n", fp)
	alice := e.addAccount("alice")
	b := e.browser(addrA)
	// the trigger is not on yet (threshold 3 is reached by the bucket's failures; so use junk from the start with a required CAPTCHA)
	e.setAuth(envOpts{auth: "  captcha: {enabled: true, provider: recaptcha, site_key: k-1, trigger: always}\n  throttle: {max: 4, window: 15m}\n"})
	for i := 0; i < 4; i++ {
		tok, _, need := b.attempt("login")
		if !need {
			t.Fatal("always")
		}
		if r := e.signInWith(b, alice, goodPassword, tok, "junk"); r.code() != "captcha_required" {
			t.Fatalf("%d %s", r.Status, r.Body)
		}
	}
	if n := e.svc.tables.buck[addrA].fails; n != 4 {
		t.Fatalf("four junk solves count four: %d", n)
	}
	// the name was not counted
	if e.svc.tables.NameFails("alice", 15*time.Minute) != 0 {
		t.Fatal("a junk solve counts against the network only")
	}
	// the ordinary request for a CAPTCHA (no solve yet) and an outage are not guesses
	tok, _, _ := b.attempt("login")
	e.signInWith(b, alice, goodPassword, tok, "")
	if n := e.svc.tables.buck[addrA].fails; n != 4 {
		t.Fatalf("no solve is no guess: %d", n)
	}
	// an attempt that carries a verified solve still goes past the throttle
	fp.setRespond(func(string) (int, any) { return 200, map[string]any{"success": true, "hostname": "rackbook.test"} })
	tok, _, _ = b.attempt("login")
	if r := e.signInWith(b, alice, goodPassword, tok, "s"); r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
}

func TestImageAnswerIsComparedInConstantTimeOnANormalisedForm(t *testing.T) {
	st := &sealedStore{id: "i", answer: " 12345 "}
	for solve, want := range map[string]bool{"12345": true, " 12345": true, "1234": false, "123456": false, "12346": false, "": false} {
		if got := st.Verify("i", solve, true); got != want {
			t.Errorf("%q: %v", solve, got)
		}
	}
	if st.Verify("other", "12345", true) {
		t.Fatal("the id binds")
	}
	if !(&sealedStore{id: "i", answer: "AbC12"}).Verify("i", "abc12", true) {
		t.Fatal("case is folded")
	}
}

// A network may make maxVerifyPerMinute siteverify calls a minute, whatever the solves: past that the attempt is refused without asking
// the provider, so junk tokens cannot be sent to it for free.
func TestSiteverifyCallsAreRateLimitedPerNetwork(t *testing.T) {
	fp := newFakeProvider(t) // answers success: false to every token
	e := newCapEnv(t, "  captcha: {enabled: true, provider: recaptcha, site_key: k-1, trigger: always}\n  throttle: {max: 1000, window: 15m}\n", fp)
	alice := e.addAccount("alice")
	b := e.browser(addrA)
	busy := 0
	for i := 0; i < 40; i++ {
		tok, _, _ := b.attempt("login")
		r := b.post("/auth/local/login", map[string]string{"username": "alice", "password": goodPassword, "code": "000000", "attempt": tok, "captcha": "junk"})
		if r.code() == "busy" {
			busy++
		} else if r.code() != "captcha_required" {
			t.Fatalf("%d %s", r.Status, r.Body)
		}
	}
	if got := len(fp.calls()); got != maxVerifyPerMinute || busy != 40-maxVerifyPerMinute {
		t.Fatalf("40 junk solves from one network made %d siteverify calls (%d refused unasked), the limit is %d", got, busy, maxVerifyPerMinute)
	}
	// another network is not affected, and the next minute is a new allowance
	other := e.browser(addrB)
	tok, _, _ := other.attempt("login")
	other.post("/auth/local/login", map[string]string{"username": "alice", "password": goodPassword, "code": "000000", "attempt": tok, "captcha": "junk"})
	if len(fp.calls()) != maxVerifyPerMinute+1 {
		t.Fatal("the allowance is per network")
	}
	e.clk.Advance(time.Minute)
	tok, _, _ = b.attempt("login")
	b.post("/auth/local/login", map[string]string{"username": "alice", "password": goodPassword, "code": "000000", "attempt": tok, "captcha": "junk"})
	if len(fp.calls()) != maxVerifyPerMinute+2 {
		t.Fatal("a new minute")
	}
	_ = alice
}

// A token refused only because it was minted for another network (binding) is not a guess and counts for nothing; a wrong solve counts
// toward the throttle, and never toward a lock of scope ip.
func TestOnlyGenuineJunkCountsAndNeverLocksANetwork(t *testing.T) {
	fp := newFakeProvider(t)
	e := newCapEnv(t, "  captcha: {enabled: true, provider: recaptcha, site_key: k-1, trigger: always}\n  throttle: {max: 3, window: 15m}\n  lock: {enabled: true, duration: 30m, scope: ip}\n", fp)
	alice := e.addAccount("alice")
	a, b := e.browser(addrA), e.browser(addrB)
	// an attempt of A's network used from B's, and garbage: binding, not guesses
	tok, _, _ := a.attempt("login")
	for _, bad := range []string{tok, "AAAA", flip(tok)} {
		if r := b.post("/auth/local/login", map[string]string{"username": "alice", "password": goodPassword, "code": "000000", "attempt": bad, "captcha": "junk"}); r.code() != "captcha_required" {
			t.Fatalf("%d %s", r.Status, r.Body)
		}
	}
	if row := e.svc.tables.buck[addrB]; row != nil && row.fails != 0 {
		t.Fatalf("a binding refusal is not a failure: %d", row.fails)
	}
	// real junk from A: counted for the throttle (so the CAPTCHA stays required), but never a lock, however many
	for i := 0; i < 10; i++ {
		tok, _, _ := a.attempt("login")
		if r := e.signInWith(a, alice, goodPassword, tok, "junk"); r.code() != "captcha_required" {
			t.Fatalf("%d %s", r.Status, r.Body)
		}
	}
	row := e.svc.tables.buck[addrA]
	if row == nil || row.fails != 10 || row.junk != 10 {
		t.Fatalf("ten junk solves count ten: %+v", row)
	}
	fp.setRespond(func(string) (int, any) { return 200, map[string]any{"success": true, "hostname": "rackbook.test"} })
	e.clk.Advance(time.Minute) // a new allowance of siteverify calls; the failures stay in their window
	tok, _, _ = a.attempt("login")
	// a wrong password now is the network's first real failure: junk did not lock it, and one real failure is far from the lock's max
	if r := e.signInWith(a, alice, "wrong password!!", tok, "s"); r.code() != "sign_in_failed" {
		t.Fatalf("junk solves must not lock the network: %d %s", r.Status, r.Body)
	}
	if e.svc.tables.buck[addrA].locked(e.clk.Now()) {
		t.Fatal("locked")
	}
}

// A CAPTCHA secret belongs to the provider it was set for: the command line says which (offline), or takes the provider in force (online),
// and a provider never runs with another provider's secret.
func TestCaptchaSecretIsOfOneProvider(t *testing.T) {
	e := newCapEnv(t, turnstileAfter, nil)
	sec, err := accounts.OpenSecrets(accounts.Options{StateDir: e.dir, Key: e.key, Log: e.log, Now: e.clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	const value = "a-provider-secret-98765"
	// offline: the provider must be named
	offline := AdminEnv{Secrets: sec}
	if r := offline.Do(AdminRequest{Cmd: CmdCaptchaSecretSet, Secret: value, Operator: "ops"}); r.OK || r.Code != "provider_needed" {
		t.Fatalf("%+v", r)
	}
	if r := offline.Do(AdminRequest{Cmd: CmdCaptchaSecretSet, Secret: value, Operator: "ops", Provider: "image"}); r.OK || r.Code != "provider_needed" {
		t.Fatalf("a provider with no secret: %+v", r)
	}
	// online: the provider in force is the default
	e.svc.o.Secrets, e.svc.o.EnvCaptchaSecret = sec, ""
	offline = AdminEnv{Secrets: sec}
	online := e.svc.AdminEnv()
	if r := online.Do(AdminRequest{Cmd: CmdCaptchaSecretSet, Secret: value, Operator: "ops"}); !r.OK || !strings.Contains(strings.Join(r.Lines, " "), "turnstile") {
		t.Fatalf("%+v", r)
	}
	if v, ok := sec.CaptchaSecretFor("turnstile"); !ok || v != value {
		t.Fatal("not stored for turnstile")
	}
	for _, other := range []string{"hcaptcha", "recaptcha"} {
		if _, ok := sec.CaptchaSecretFor(other); ok {
			t.Fatalf("a turnstile secret is offered to %s", other)
		}
	}
	if got := sec.CaptchaProviders(); len(got) != 1 || got[0] != "turnstile" {
		t.Fatalf("%v", got)
	}
	// the server uses it while turnstile is live, and not when the provider in force is hCaptcha
	if _, ok := e.svc.captchaSecret(); !ok {
		t.Fatal("turnstile is live and has its secret")
	}
	e.setAuth(envOpts{auth: "  captcha: {enabled: true, provider: hcaptcha, site_key: 1x00000000000000000000AA}\n"})
	if v, ok := e.svc.captchaSecret(); ok || v != "" {
		t.Fatal("hCaptcha runs with the secret of Turnstile")
	}
	if e.svc.HasCaptchaSecretFor("hcaptcha") || !e.svc.HasCaptchaSecretFor("turnstile") {
		t.Fatal("HasCaptchaSecretFor")
	}
	// clear: one provider's, or every stored one
	if r := online.Do(AdminRequest{Cmd: CmdCaptchaSecretSet, Secret: value + "x", Operator: "ops", Provider: "hcaptcha"}); !r.OK {
		t.Fatalf("%+v", r)
	}
	if r := online.Do(AdminRequest{Cmd: CmdCaptchaSecretClear, Operator: "ops", Provider: "turnstile"}); !r.OK {
		t.Fatalf("%+v", r)
	}
	if got := sec.CaptchaProviders(); len(got) != 1 || got[0] != "hcaptcha" {
		t.Fatalf("%v", got)
	}
	if r := online.Do(AdminRequest{Cmd: CmdCaptchaSecretClear, Operator: "ops"}); !r.OK || len(sec.CaptchaProviders()) != 0 || sec.Status().HasCaptchaSecret {
		t.Fatalf("a plain clear removes every one: %+v %v", r, sec.CaptchaProviders())
	}
}
