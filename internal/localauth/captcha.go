package localauth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/KazuhaHub/authcore/captcha"

	"github.com/kazuhahub/rackbook/internal/accounts"
	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/config"
)

// The CAPTCHA (docs/design-local-accounts.md, 8.5 to 8.7; piece 5). It is off until it is enabled in auth.captcha. When it is
// on, a sign-in (and opening an invite or reset link) carries an attempt, a sealed token minted by POST /auth/local/attempt;
// the attempt says whether a CAPTCHA is needed now, binds its network, expires in five minutes and is used once. The image
// provider seals the answer of the image into the attempt (authcore's ImageGenerator, with a Store whose Set captures the answer
// of the image being drawn and whose Verify checks the answer the request's attempt carries), so no image is kept anywhere. The
// token providers (Turnstile, reCAPTCHA v2, hCaptcha) are checked at their siteverify endpoint through authcore's TokenVerifier,
// pinned to the host of --base-url; Turnstile's action and cdata are checked too, as an extra beside the sealed attempt.
// Errors of the provider fail closed and there is no fallback to another provider.

// Kinds of attempt: what a CAPTCHA is asked for. They are also the Turnstile actions.
const (
	kindLogin = "login"
	kindLink  = "link"
)

const (
	captchaTimeout = 8 * time.Second
	maxDetailCodes = 5
	probeToken     = "rackbook-probe" // a token no provider accepts: the probe only looks at whether the endpoint answers
)

// capCfg is the CAPTCHA settings for one kind of attempt, with the secret resolved.
type capCfg struct {
	on        bool // enabled for this kind
	provider  string
	siteKey   string
	always    bool // the trigger is always (links are always)
	threshold int
	secret    accounts.Secret
	hasSecret bool
}

// captchaConfig resolves auth.captcha for a kind of attempt. The environment's secret wins over the stored one (9.3).
func (s *Service) captchaConfig(set config.SignInSettings, kind string) capCfg {
	c := capCfg{provider: set.CaptchaProvider, siteKey: set.CaptchaSiteKey, threshold: set.CaptchaThreshold}
	switch kind {
	case kindLogin:
		c.on, c.always = set.CaptchaEnabled && set.CaptchaLogin, set.CaptchaTrigger == config.CaptchaAlways
	case kindLink:
		c.on, c.always = set.CaptchaEnabled && set.CaptchaLinks, true
	}
	if c.on && config.TokenProvider(c.provider) {
		c.secret, c.hasSecret = s.captchaSecret()
	}
	return c
}

// captchaSecret is the secret of the token provider: RACKBOOK_CAPTCHA_SECRET when set, else the one stored in secrets.enc.
func (s *Service) captchaSecret() (accounts.Secret, bool) {
	if v := strings.TrimSpace(string(s.o.EnvCaptchaSecret)); v != "" {
		return accounts.Secret(v), true
	}
	if s.o.Secrets != nil {
		if v, ok := s.o.Secrets.CaptchaSecret(); ok && strings.TrimSpace(v) != "" {
			return accounts.Secret(strings.TrimSpace(v)), true
		}
	}
	return "", false
}

// CaptchaEnvSecretSet says RACKBOOK_CAPTCHA_SECRET is set: the console and the command line then cannot change the secret.
func (s *Service) CaptchaEnvSecretSet() bool {
	return strings.TrimSpace(string(s.o.EnvCaptchaSecret)) != ""
}

// captchaRequired says a CAPTCHA must be solved for this attempt now (8.5): always, or after the failures, or because the free
// part of the replay set has no room for this network (8.7). name is the typed name; empty for an attempt that is minted before
// one is typed.
func (s *Service) captchaRequired(c capCfg, set config.SignInSettings, kind, bucket, name string) bool {
	switch {
	case !c.on:
		return false
	case c.always, kind == kindLink:
		return true
	case !s.replay.Room(bucket):
		return true
	}
	return s.tables.CaptchaOver(bucket, name, c.threshold, set.ThrottleMax, set.ThrottleWindow)
}

// capAnswer is the refusal of an attempt by the CAPTCHA. nil means the attempt may go on.
type capAnswer struct {
	status int
	code   string
	msg    string
	// event and reason are for the audit log: captcha_failed with a reason of its table, or login_refused (quota, busy)
	event, reason string
	detail        []string
	retry         bool
	// local says no provider was asked: the answer is given after the fixed delay of 8.1
	local bool
}

const (
	msgCaptcha        = "Please confirm you are a person."
	msgCaptchaOut     = "The CAPTCHA service cannot be reached. Try again shortly."
	codeCaptchaNeeded = "captcha_required"
)

func needed(reason string, detail ...string) *capAnswer {
	return &capAnswer{status: http.StatusUnauthorized, code: codeCaptchaNeeded, msg: msgCaptcha, event: "captcha_failed", reason: reason, detail: detail, local: true}
}

// quiet is a refusal that is the ordinary way of asking for a CAPTCHA (no attempt yet, no solve yet): nothing is written.
func quiet() *capAnswer {
	return &capAnswer{status: http.StatusUnauthorized, code: codeCaptchaNeeded, msg: msgCaptcha, local: true}
}

// openAttempt opens the attempt token the request carries: it must be of this kind, minted for this network and not expired.
func (s *Service) openAttempt(token, kind, bucket string) (ceremonyToken, *capAnswer) {
	var t ceremonyToken
	if token == "" {
		return t, quiet()
	}
	if s.sealer.open(purposeLogin, token, &t) != nil || t.Kind != kind || t.Bucket != bucket || t.Nonce == "" {
		return t, needed("binding")
	}
	if !s.now().Before(time.Unix(t.Expires, 0)) {
		return t, needed("expired")
	}
	return t, nil
}

// captchaGate is the CAPTCHA step of 8.1: before the name is looked up and before anything is hashed. It opens the attempt,
// checks that its nonce is unused, verifies the solve when one is needed and only then records the nonce (8.7). It returns the
// context to carry on with (marked so that the passkey ceremony of the same attempt is not recorded twice) or the refusal.
func (s *Service) captchaGate(ctx context.Context, set config.SignInSettings, kind, bucket, name, addr, attempt, solve string) (context.Context, *capAnswer) {
	c := s.captchaConfig(set, kind)
	if !c.on {
		return ctx, nil
	}
	t, ans := s.openAttempt(attempt, kind, bucket)
	if ans != nil {
		return ctx, ans
	}
	exp := time.Unix(t.Expires, 0)
	if !s.captchaRequired(c, set, kind, bucket, name) {
		// no CAPTCHA now, but the attempt is still used once: the free part of the replay set
		switch s.replay.Record(t.Nonce, bucket, exp) {
		case useDup:
			return ctx, needed("binding")
		case useFull:
			return ctx, &capAnswer{status: http.StatusUnauthorized, code: codeCaptchaNeeded, msg: msgCaptcha, event: "login_refused", reason: "quota", local: true}
		}
		return withSpent(ctx, t.Nonce), nil
	}
	if solve == "" {
		return ctx, quiet()
	}
	if len(solve) > 4096 {
		return ctx, needed("rejected")
	}
	if config.TokenProvider(c.provider) {
		return s.gateToken(ctx, c, kind, bucket, name, addr, t, exp, solve)
	}
	return s.gateImage(ctx, bucket, name, t, exp, solve)
}

// gateImage checks the answer of the image sealed into the attempt. The nonce is recorded in the image set before the answer is
// looked at, so a failed image is always recorded and one image yields one guess; with no room the token is refused unchecked.
func (s *Service) gateImage(ctx context.Context, bucket, name string, t ceremonyToken, exp time.Time, solve string) (context.Context, *capAnswer) {
	if t.Img == "" {
		return ctx, quiet() // minted when no CAPTCHA was needed (the typed name has failed since): the page asks for a new attempt
	}
	switch s.imageSet.Add(t.Nonce, bucket, exp, 0) {
	case useDup:
		return ctx, needed("binding")
	case useFull:
		return ctx, &capAnswer{status: http.StatusUnauthorized, code: codeCaptchaNeeded, msg: msgCaptcha, event: "login_refused", reason: "quota", local: true}
	}
	if !captcha.NewImageGenerator(&sealedStore{id: nonceHex(t.Nonce), answer: t.Img}).Verify(nonceHex(t.Nonce), solve) {
		return ctx, needed("wrong_answer")
	}
	return s.spend(ctx, bucket, name, t, exp)
}

// gateToken checks a token provider's solve at its siteverify endpoint.
func (s *Service) gateToken(ctx context.Context, c capCfg, kind, bucket, name, addr string, t ceremonyToken, exp time.Time, solve string) (context.Context, *capAnswer) {
	if s.solved.Has(t.Nonce) {
		return ctx, needed("binding") // opened, and found used: before anything is asked of the provider
	}
	if !c.hasSecret {
		s.log.Error("the CAPTCHA provider needs a secret and none is set: sign-ins that need a CAPTCHA are refused", "provider", c.provider)
		return ctx, &capAnswer{status: http.StatusServiceUnavailable, code: "captcha_unavailable", msg: msgCaptchaOut, event: "captcha_failed", reason: "unavailable", detail: []string{"no_secret"}, retry: true}
	}
	select {
	case s.siteverifySlots <- struct{}{}:
		defer func() { <-s.siteverifySlots }()
	default:
		return ctx, &capAnswer{status: http.StatusServiceUnavailable, code: "busy", msg: msgBusy, event: "login_refused", reason: "busy", retry: true}
	}
	want := captcha.Expect{}
	if c.provider == config.CaptchaTurnstile {
		want = captcha.Expect{Action: kind, CData: nonceHex(t.Nonce)}
	}
	res, err := s.siteverify(ctx, c.provider, c.secret, solve, addr, want, nil)
	if err != nil {
		return ctx, &capAnswer{status: http.StatusServiceUnavailable, code: "captcha_unavailable", msg: msgCaptchaOut, event: "captcha_failed", reason: "unavailable", detail: []string{errorClass(err)}, retry: true}
	}
	switch {
	case res.HostnameMismatch:
		return ctx, needed("hostname_mismatch")
	case res.ActionMismatch || res.CDataMismatch:
		return ctx, needed("binding")
	case !res.Success:
		return ctx, needed("rejected", cleanCodes(res.ErrorCodes)...)
	case res.Hostname == "":
		// authcore skips the host pin when the provider reports no hostname; a successful result with none is refused here (8.5)
		return ctx, needed("hostname_missing")
	}
	return s.spend(ctx, bucket, name, t, exp)
}

// spend records the nonce of an attempt whose CAPTCHA verified in the solved set (8.7).
func (s *Service) spend(ctx context.Context, bucket, name string, t ceremonyToken, exp time.Time) (context.Context, *capAnswer) {
	good := false
	if name != "" {
		if a := s.store.Lookup(name); a != nil && inGoodBuckets(a, bucket, s.now()) {
			good = true
		}
	}
	switch s.solved.Spend(t.Nonce, bucket, good, exp) {
	case useDup:
		return ctx, needed("binding")
	case useFull:
		// a verified solve with no room for it: the attempt is refused, as 8.9 says, and nothing is evicted
		return ctx, &capAnswer{status: http.StatusTooManyRequests, code: "too_many_attempts", msg: msgTooMany, event: "login_refused", reason: "quota", local: true}
	}
	return withSolved(withSpent(ctx, t.Nonce)), nil
}

// answerCaptcha writes the refusal: its audit line (aggregated as login_refused is), and the answer, after the fixed delay when
// no provider was asked.
func (s *Service) answerCaptcha(w http.ResponseWriter, f facts, a *capAnswer) {
	if a.local {
		s.sleep(refusalDelay)
	}
	if a.event == "captcha_failed" {
		s.recordCaptcha(f, a)
	} else if a.event != "" {
		f.reason = a.reason
		s.record(f)
	}
	if a.retry {
		w.Header().Set("Retry-After", "2")
	}
	fail(w, a.status, a.code, a.msg)
}

// recordCaptcha counts a captcha_failed event and writes it in full when it is the first of its account in the bucket this
// minute (10); the rest is one summary.
func (s *Service) recordCaptcha(f facts, a *capAnswer) {
	ident := ""
	if f.name != "" {
		if acct := s.store.Lookup(f.name); acct != nil {
			ident = "local:" + f.name
		}
	}
	if s.capFailed.Note(s.now(), f.bucket, f.addr, ident, a.reason) {
		e := audit.Event{Event: "captcha_failed", Method: "local", Reason: a.reason, Addr: f.addr, Identity: ident}
		if len(a.detail) > 0 {
			e.Detail = append([]string(nil), a.detail...)
		}
		s.o.Audit.Record(e)
	}
}

// ---- images

// sealedStore is the captcha.Store of the image provider. Set, called while an image is drawn, keeps the answer so that it can
// be sealed into the attempt being minted; Verify checks the answer the request's attempt carries. Nothing is kept anywhere
// else, so there is no image store to fill or to evict.
type sealedStore struct {
	id     string
	answer string
}

func (s *sealedStore) Set(id, value string) error { s.id, s.answer = id, value; return nil }

func (s *sealedStore) Get(id string, _ bool) string {
	if id != s.id {
		return ""
	}
	return s.answer
}

func (s *sealedStore) Verify(id, answer string, _ bool) bool {
	if id == "" || answer == "" || id != s.id || s.answer == "" {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(s.answer), strings.TrimSpace(answer))
}

// drawImage draws an image for an attempt about to be minted: the image as a data URI and its answer, which goes into the
// token. The budget of 8.7 (50 a second, 10 a minute per bucket) is spent first.
func (s *Service) drawImage(bucket string) (image, answer string, err error) {
	if !s.imgBudget.Take(bucket) {
		return "", "", errImageBudget
	}
	st := &sealedStore{}
	ch, err := captcha.NewImageGenerator(st).Generate()
	if err != nil {
		return "", "", err
	}
	return ch.Image, st.answer, nil
}

var errImageBudget = errors.New("the image budget is out")

// ---- the token providers

// siteverify checks a token with the provider. client and the test endpoint are seams of the tests; production uses the provider's
// public endpoint over the default transport.
func (s *Service) siteverify(ctx context.Context, provider string, secret accounts.Secret, token, remoteIP string, want captcha.Expect, client *http.Client) (captcha.Result, error) {
	opts := []captcha.TokenOption{captcha.WithAllowedHostnames(s.base.Hostname()), captcha.WithTimeout(captchaTimeout)}
	if client == nil {
		client = s.o.CaptchaHTTP
	}
	if client != nil {
		opts = append(opts, captcha.WithHTTPClient(client))
	}
	if s.o.CaptchaEndpoint != "" {
		opts = append(opts, captcha.WithEndpoint(s.o.CaptchaEndpoint))
	}
	v, err := captcha.NewTokenVerifier(captcha.Provider(provider), string(secret), opts...)
	if err != nil {
		return captcha.Result{}, err
	}
	return v.VerifyExpect(ctx, token, remoteIP, want)
}

// errorClass names what kind of failure a siteverify error was, for the audit log: never its text, which carries addresses.
func errorClass(err error) string {
	switch {
	case errors.Is(err, captcha.ErrNetwork):
		return "network"
	case errors.Is(err, captcha.ErrBadStatus):
		return "status"
	case errors.Is(err, captcha.ErrDecodeResponse):
		return "decode"
	}
	return "error"
}

// cleanCodes keeps the provider's error codes that are short and plain: they come from the network and go into the audit log.
func cleanCodes(in []string) []string {
	var out []string
	for _, c := range in {
		if len(out) == maxDetailCodes {
			break
		}
		ok := c != "" && len(c) <= 64
		for _, r := range c {
			ok = ok && (r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_')
		}
		if ok {
			out = append(out, c)
		}
	}
	return out
}

// ---- the outage probe (8.5)

// probe is the state of the outage alert: a siteverify call with a dummy token every 30 seconds, in a slot of its own. It counts
// only its own network errors, timeouts and 5xx answers; five in a row over at least two minutes are an outage. Nothing
// switches automatically.
type probe struct {
	mu       sync.Mutex
	failures int
	first    time.Time
	outage   atomic.Bool
}

// CaptchaOutage says the probe has found the provider out of reach (the banner of 8.5 is piece 6's).
func (s *Service) CaptchaOutage() bool { return s.probe.outage.Load() }

func (s *Service) probeLoop() {
	defer s.wg.Done()
	t := time.NewTicker(probeEvery)
	defer t.Stop()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { <-s.stop; cancel() }()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
			s.probeOnce(ctx)
		}
	}
}

// statusRecorder remembers the status of the last answer, which authcore's error does not carry as a number.
type statusRecorder struct {
	base http.RoundTripper
	last atomic.Int64
}

func (r *statusRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	b := r.base
	if b == nil {
		b = http.DefaultTransport
	}
	resp, err := b.RoundTrip(req)
	if resp != nil {
		r.last.Store(int64(resp.StatusCode))
	}
	return resp, err
}

// probeOnce is one probe. With the CAPTCHA off, on another provider than a token one, or without a secret, there is nothing to
// look at and an outage that was found ends.
func (s *Service) probeOnce(ctx context.Context) {
	set := s.settings()
	c := s.captchaConfig(set, kindLogin)
	if !c.on {
		c = s.captchaConfig(set, kindLink)
	}
	if !c.on || !config.TokenProvider(c.provider) || !c.hasSecret {
		s.probeResult(false)
		return
	}
	var base http.RoundTripper
	if s.o.CaptchaHTTP != nil {
		base = s.o.CaptchaHTTP.Transport
	}
	rec := &statusRecorder{base: base}
	_, err := s.siteverify(ctx, c.provider, c.secret, probeToken, "", captcha.Expect{}, &http.Client{Transport: rec, Timeout: captchaTimeout})
	// a provider that answers, even to say the token is wrong, is up; only the three failures below count
	failed := errors.Is(err, captcha.ErrNetwork) || (errors.Is(err, captcha.ErrBadStatus) && rec.last.Load() >= 500)
	s.probeResult(failed)
}

// probeResult folds one probe into the streak and writes captcha_outage when an outage starts or ends.
func (s *Service) probeResult(failed bool) {
	p := &s.probe
	p.mu.Lock()
	now := s.now()
	var event string
	switch {
	case failed:
		if p.failures == 0 {
			p.first = now
		}
		p.failures++
		if p.failures >= probeFailuresForOutage && now.Sub(p.first) >= probeOutageAfter && !p.outage.Load() {
			p.outage.Store(true)
			event = "start"
		}
	default:
		p.failures, p.first = 0, time.Time{}
		if p.outage.Load() {
			p.outage.Store(false)
			event = "end"
		}
	}
	p.mu.Unlock()
	if event != "" {
		s.o.Audit.Record(audit.Event{Event: "captcha_outage", Method: "local", Code: event})
		if event == "start" {
			s.log.Error("the CAPTCHA provider cannot be reached: sign-ins that need a CAPTCHA are refused until it can", "provider", s.settings().CaptchaProvider)
		} else {
			s.log.Info("the CAPTCHA provider answers again")
		}
	}
}

// ---- the content-security policy of the pages that carry the widget

// captchaSources are the origins a provider's widget needs, per directive. They are the ones the providers publish for a
// content-security policy; the pages that do not need the widget get none.
var captchaSources = map[string]map[string][]string{
	config.CaptchaTurnstile: {
		"script-src": {"https://challenges.cloudflare.com"},
		"frame-src":  {"https://challenges.cloudflare.com"},
	},
	config.CaptchaRecaptcha: {
		"script-src": {"https://www.google.com", "https://www.gstatic.com"},
		"frame-src":  {"https://www.google.com"},
	},
	config.CaptchaHCaptcha: {
		"script-src":  {"https://hcaptcha.com", "https://*.hcaptcha.com"},
		"frame-src":   {"https://hcaptcha.com", "https://*.hcaptcha.com"},
		"style-src":   {"https://hcaptcha.com", "https://*.hcaptcha.com"},
		"connect-src": {"https://hcaptcha.com", "https://*.hcaptcha.com"},
	},
}

// CSPSources are the extra sources the content-security policy of this page needs for the CAPTCHA widget, per directive, or
// nil: only a page that shows the widget (the sign-in page for the sign-in, the setup page for links), only while the CAPTCHA
// is on, and only for the provider configured now. The image provider is served from the page's own origin and needs none.
func (s *Service) CSPSources(path string) map[string][]string {
	set := s.settings()
	kind := ""
	switch path {
	case "/auth/login":
		kind = kindLogin
	case "/auth/local/setup":
		kind = kindLink
	default:
		return nil
	}
	if !s.captchaConfig(set, kind).on || !config.TokenProvider(set.CaptchaProvider) {
		return nil
	}
	return captchaSources[set.CaptchaProvider]
}
