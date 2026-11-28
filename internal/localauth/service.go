// Package localauth is the sign-in of local accounts (docs/design-local-accounts.md, piece 4): the one-step
// sign-in, opening invite and reset links, first setup with a mandatory second factor, re-authentication, the
// sign-in protection (throttle, locks, the NIST cap, the second-factor limits, the dummy-hash budget), the
// aggregated events, and the admin channel the online command line uses. It sees the account store and the state
// key, which the HTTP-facing packages must not: the session itself is issued through login.Service.IssueLocal.
package localauth

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kazuhahub/rackbook/internal/accounts"
	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/clientip"
	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/login"
	"github.com/kazuhahub/rackbook/internal/routes"
	"github.com/kazuhahub/rackbook/internal/statekey"
)

// Options configures the Service.
type Options struct {
	Store *accounts.Store
	Key   *statekey.Key
	Audit *audit.Log
	Login *login.Service
	// Config returns the current rackbook.yml, which changes when the data repository is pulled. The sign-in
	// settings are read from it on every request.
	Config  func() *config.Config
	BaseURL string
	// Trusted are the --trusted-proxy CIDRs.
	Trusted []netip.Prefix
	// SSO says single sign-on is configured and enabled (never "healthy", 2.1).
	SSO bool
	// IsAdmin says whether the local account holds the admin role now; nil = nobody does.
	IsAdmin func(username string) bool
	// Hasher runs argon2id; nil = the server's (three slots, 64 MiB).
	Hasher *accounts.Hasher
	// GrantAdmin commits local:<username> to auth.roles.admin for the online `recover --grant-admin`; nil = not
	// available online (the command prints the line to add).
	GrantAdmin func(ctx context.Context, username, operator string) error
	// StateDir is where the admin channel's socket lives.
	StateDir string
	Now      func() time.Time
	Sleep    func(time.Duration) // a test seam; nil = time.Sleep
	Logger   *slog.Logger
	// Secrets is secrets.enc, where the CAPTCHA secret of a token provider is stored (9.3); nil = none stored.
	Secrets *accounts.Secrets
	// EnvCaptchaSecret is RACKBOOK_CAPTCHA_SECRET. When set it wins over the stored secret, and the command line cannot change it.
	EnvCaptchaSecret accounts.Secret
	// CaptchaHTTP and CaptchaEndpoint are seams for tests, which point the siteverify calls at a fake on 127.0.0.1; both are
	// empty in production (the provider's public endpoint, the default transport).
	CaptchaHTTP     *http.Client
	CaptchaEndpoint string
	// SkipProbe leaves the outage probe's timer off (tests call probeOnce themselves).
	SkipProbe bool
	// CommonList is a list of common passwords for the password rules and for the gate; nil (always, in production) = the embedded
	// list. Local sign-in opens only when the list has accounts.MinCommonPasswords entries (see Ready).
	CommonList *accounts.CommonList
	// SkipCalibration leaves the hash-only sample and the service-time ring empty at start and opens at once (tests fill them themselves).
	SkipCalibration bool
}

// Service implements the sign-in of local accounts.
type Service struct {
	o      Options
	log    *slog.Logger
	now    func() time.Time
	sleep  func(time.Duration)
	base   *url.URL
	hasher *accounts.Hasher
	store  *accounts.Store

	tables    *tables
	budget    *budget
	sample    *sample
	sleepOver atomic.Int64 // how late a sleep ends on this machine, in ns (sleepFor)
	fromRing  atomic.Int64 // how many sleeps were drawn from the service-time ring (the tests)
	// calibrated is set once the service-time ring has been filled by internal end-to-end checks (calibrateRing); until then the
	// endpoints under /auth/local/ answer 503 busy for the second or so it takes, so the fallback to the hash-only sample is a guard only
	calibrated atomic.Bool
	e2e        *sample // the end-to-end times of recent real sign-in checks, which the sleepers draw from (deadEnd)
	refused    *aggregator
	sealer     *sealer
	spent      *spentSet
	pk         *passkeyKit

	// the CAPTCHA (captcha.go): the image and solved sets of 8.7, the rendering budget, the siteverify slots, the aggregated
	// captcha_failed events and the outage probe
	imgBudget       *imageBudget
	siteverifySlots chan struct{}
	vslots          verifySlots
	vrate           verifyRate
	capFailed       *aggregator
	probe           probe

	// degraded is set when a counter write or an audit line could not be written. While it is set every attempt, right or wrong,
	// gets the same 503 before anything is verified; a probe write on a backoff clears it when the store works again.
	degraded  atomic.Bool
	probeMu   sync.Mutex
	nextProbe time.Time
	guard     *acctGuard
	// sso_only refusals wait for the time of a success's write (ssoDelay): the running estimate of it, and the bound on the waiters
	estMu    sync.Mutex
	writeEst time.Duration
	sleepers chan struct{}
	revMu    sync.Mutex
	revoker  Revoker

	problemMu   sync.Mutex
	problemSeen bool

	stop chan struct{}
	wg   sync.WaitGroup
	once sync.Once
}

// New validates the options and starts the calibration of the hash-only sample and the minute flush.
func New(o Options) (*Service, error) {
	if o.Store == nil || o.Key == nil || o.Login == nil || o.Config == nil {
		return nil, errors.New("localauth: the account store, the state key, the login service and the config are required")
	}
	base, err := url.Parse(o.BaseURL)
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return nil, errors.New("localauth: --base-url must be an https origin")
	}
	s := &Service{o: o, log: o.Logger, now: o.Now, sleep: o.Sleep, base: &url.URL{Scheme: "https", Host: base.Host}, hasher: o.Hasher, store: o.Store, stop: make(chan struct{})}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.sleep == nil {
		s.sleep = time.Sleep
	}
	if s.hasher == nil {
		s.hasher = accounts.NewHasher()
	}
	s.tables, s.budget, s.sample, s.e2e = newTables(s.now), newBudget(s.now), &sample{}, &sample{perBucket: ringPerBucket}
	s.refused = newAggregator("login_refused", func(e audit.Event) { s.o.Audit.Record(e) })
	s.sealer = newSealer(o.Key)
	s.spent, s.imgBudget = newSpentSet(s.now), newImageBudget(s.now)
	s.siteverifySlots = make(chan struct{}, maxSiteverifyInFlight)
	s.capFailed = newAggregator("captcha_failed", func(e audit.Event) { s.o.Audit.Record(e) })
	s.guard = newAcctGuard()
	s.writeEst, s.sleepers = 2*time.Millisecond, make(chan struct{}, maxSSOSleepers)
	if s.pk, err = newPasskeyKit(s.base, o.Store, o.Key, s.sealer, s.now, s.spent); err != nil {
		return nil, err
	}
	if !o.SkipCalibration {
		s.wg.Add(1)
		go s.calibrate()
	} else {
		s.calibrated.Store(true)
	}
	s.wg.Add(1)
	go s.flusher()
	s.warnCaptcha()
	if !o.SkipProbe {
		s.wg.Add(1)
		go s.probeLoop()
	}
	return s, nil
}

// Close stops the background work and writes the summaries of the minute that is running.
func (s *Service) Close() {
	s.once.Do(func() { close(s.stop) })
	s.wg.Wait()
	s.refused.Flush(s.now(), true)
	s.capFailed.Flush(s.now(), true)
}

// calibrate runs the hash-only sample's first runs through the slots, in the background (8.6).
func (s *Service) calibrate() {
	defer s.wg.Done()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { <-s.stop; cancel() }()
	for i := 0; i < calibrationRuns; i++ {
		d, err := s.hasher.DummyTimed(ctx, accounts.ClassNormal, "rackbook calibration")
		if err != nil {
			return
		}
		s.sample.Add(d, "", "")
	}
	s.calibrateRing(ctx)
	s.calibrated.Store(true)
}

// calibrateRing fills the service-time ring before local sign-in opens, with the real sign-in path run in this process on a name that is
// no account (a dummy check: the lookups, the reservations, a hash in a slot, the bookkeeping, the answer, all of it timed from the end
// of the body as a real check is), one network each so that no quota or budget is touched, and nothing is counted, audited or kept.
func (s *Service) calibrateRing(ctx context.Context) {
	for i := 0; i < ringCalibrationRuns && ctx.Err() == nil; i++ {
		body := `{"username":"calibration-` + itoa(i) + `","password":"rackbook calibration","code":"000000"}`
		req := httptest.NewRequest(http.MethodPost, "/auth/local/login", strings.NewReader(body)).WithContext(withCalibration(ctx))
		req.RemoteAddr = "192.0.2." + itoa(i+1) + ":1"
		s.signIn(httptest.NewRecorder(), req)
	}
}

const ringCalibrationRuns = 16

func (s *Service) flusher() {
	defer s.wg.Done()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
			s.refused.Flush(s.now(), false)
			s.capFailed.Flush(s.now(), false)
		}
	}
}

// Ready says local sign-in is open: the list of common passwords has the entries the design asks for. While it does not, every
// endpoint under /auth/local/ answers 503 password_list_incomplete, the command line refuses to invite, reset or recover, and the
// console is told local accounts are not offered; single sign-on is not affected.
func (s *Service) Ready() bool { return accounts.ListReady(s.o.CommonList) }

const msgListIncomplete = "Local sign-in is not open yet: the list of common passwords that new passwords are checked against is incomplete. An administrator must install the full list."

// gate answers 503 password_list_incomplete instead of the handler while the list is incomplete.
func (s *Service) gate(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.Ready() {
			fail(w, http.StatusServiceUnavailable, "password_list_incomplete", msgListIncomplete)
			return
		}
		if !s.calibrated.Load() { // the first second after a start, while the service-time ring is being filled
			w.Header().Set("Retry-After", "1")
			fail(w, http.StatusServiceUnavailable, "busy", msgBusy)
			return
		}
		h(w, r)
	}
}

// Mount registers the pages and endpoints under /auth/local/.
func (s *Service) Mount(mux routes.Mux, static http.Handler) {
	page := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		static.ServeHTTP(w, r)
	}
	mux.HandleFunc("GET /auth/local/setup", page)
	mux.HandleFunc("GET /auth/local/reauth", page)
	mux.HandleFunc("POST /auth/local/attempt", s.gate(s.attempt))
	mux.HandleFunc("POST /auth/local/login", s.gate(s.signIn))
	mux.HandleFunc("POST /auth/local/setup/open", s.gate(s.setupOpen))
	mux.HandleFunc("POST /auth/local/setup/totp", s.gate(s.setupTOTP))
	mux.HandleFunc("POST /auth/local/setup/passkey", s.gate(s.setupPasskey))
	mux.HandleFunc("POST /auth/local/setup/finish", s.gate(s.setupFinish))
	mux.HandleFunc("POST /auth/local/reauth", s.gate(s.reauth))
}

// ---- settings

func (s *Service) settings() config.SignInSettings { return s.o.Config().Auth.SignInSettings() }

// ssoOnly says sso_only is in force: it is on, the page offers single sign-on, and a local administrator exists. When
// it is on but no local administrator with a password and a second factor does, it is treated as off and a
// settings_problem is written once (2.1): the break-glass path must never be lost to a push.
func (s *Service) ssoOnly(set config.SignInSettings) bool {
	if !set.SSOOnlyConfigured(s.o.SSO) {
		s.setProblem(false)
		return false
	}
	if s.localAdminExists() {
		s.setProblem(false)
		return true
	}
	s.setProblem(true)
	return false
}

func (s *Service) setProblem(on bool) {
	s.problemMu.Lock()
	changed := s.problemSeen != on
	s.problemSeen = on
	s.problemMu.Unlock()
	if changed && on {
		s.o.Audit.Record(audit.Event{Event: "settings_problem", Code: "sso_only_without_local_admin", Area: "security"})
		s.log.Warn("auth.login.sso_only is on but no active local administrator with a second factor exists: it is treated as off")
	}
}

// LocalAdminExists says an active local account holds the admin role and has a password and a second factor.
func (s *Service) LocalAdminExists() bool { return s.localAdminExists() }

func (s *Service) localAdminExists() bool {
	if s.o.IsAdmin == nil {
		return false
	}
	var names []string
	s.store.Peek(func(st *accounts.State) {
		for n, a := range st.Accounts {
			if a.Live() && a.Password != "" && (a.TOTP != nil || len(a.Passkeys) > 0) {
				names = append(names, n)
			}
		}
	})
	for _, n := range names {
		if s.o.IsAdmin(n) {
			return true
		}
	}
	return false
}

// ---- HTTP helpers

const (
	msgFailed      = "Username, password or code is wrong."
	msgSSORequired = "Use your organisation's sign-in."
	msgTooMany     = "Too many attempts, try later."
	msgAuditDown   = "Sign-in is unavailable: the server cannot write its audit log. An administrator must check the server."
	msgBusy        = "Try again shortly."
	msgBadRequest  = "The request is not valid."
	maxBody        = 64 << 10
	refusalDelay   = 250 * time.Millisecond
)

// reply writes a JSON answer with its length known and sends it at once, so that work after the answer (the counter
// writes of a failed attempt, 8.6) does not delay it.
func reply(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Length", strconv.Itoa(len(b)+1))
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}

func fail(w http.ResponseWriter, status int, code, msg string) {
	reply(w, status, map[string]string{"error": code, "message": msg})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	if err := dec.Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "bad_request", msgBadRequest)
		return false
	}
	return true
}

// where is the client: the bucket for the protection (IPv6 by /48) and the address the audit log keeps.
func (s *Service) where(r *http.Request) (bucket, addr string) {
	return clientip.Bucket(r, s.o.Trusted, 48), clientip.Addr(r, s.o.Trusted)
}

// maxSSOSleepers bounds the sso_only refusals that wait at once, for the whole server.
const maxSSOSleepers = 64

// probeBackoff is how long a degraded service waits between two probe writes.
const probeBackoff = 5 * time.Second

// available says an attempt may be answered at all. It is not while the audit log cannot be written, and not while the service is
// degraded (an earlier counter write failed): every attempt, whether its credentials are right or wrong, then gets the same 503,
// so that nobody learns anything from which attempts fail. A degraded service tries one probe write per backoff and, when it
// works, says so in the audit log and goes on.
func (s *Service) available() bool {
	if !s.o.Audit.Writable() {
		return false
	}
	if !s.degraded.Load() {
		return true
	}
	s.probeMu.Lock()
	defer s.probeMu.Unlock()
	now := s.now()
	if now.Before(s.nextProbe) {
		return false
	}
	s.nextProbe = now.Add(probeBackoff)
	if err := s.store.Counter(nil, func(*accounts.State) error { return nil }); err != nil {
		return false
	}
	if s.degraded.CompareAndSwap(true, false) {
		s.o.Audit.Record(audit.Event{Event: "sign_in_degraded", Method: "local", Code: "end"})
		s.log.Info("local sign-in is available again: the store can be written")
	}
	return true
}

// degrade latches the service after a write failed.
func (s *Service) degrade(err error) {
	s.probeMu.Lock()
	s.nextProbe = s.now().Add(probeBackoff)
	s.probeMu.Unlock()
	if s.degraded.CompareAndSwap(false, true) {
		s.o.Audit.Record(audit.Event{Event: "sign_in_degraded", Method: "local", Code: "start"})
		s.log.Error("local sign-in is refused until the store or the audit log can be written again", "err", err)
	}
}

// normalise is the username as typed, folded to the form accounts use. Whether it is an account is not decided here.
func normalise(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if len(name) > 64 {
		name = name[:64]
	}
	return name
}

func (s *Service) classFor(a *accounts.Account, bucket string) accounts.Class {
	if a != nil && inGoodBuckets(a, bucket, s.now()) {
		return accounts.ClassPriority
	}
	return accounts.ClassNormal
}

const goodBucketAge = 30 * 24 * time.Hour

func inGoodBuckets(a *accounts.Account, bucket string, now time.Time) bool {
	for _, g := range a.GoodBuckets {
		if g.Bucket == bucket && now.Sub(g.Last) < goodBucketAge {
			return true
		}
	}
	return false
}

func withGoodBucket(a *accounts.Account, bucket string, now time.Time) {
	var keep []accounts.GoodBucket
	for _, g := range a.GoodBuckets {
		if g.Bucket != bucket && now.Sub(g.Last) < goodBucketAge {
			keep = append(keep, g)
		}
	}
	keep = append(keep, accounts.GoodBucket{Bucket: bucket, Last: now.UTC()})
	if len(keep) > 10 {
		keep = keep[len(keep)-10:]
	}
	a.GoodBuckets = keep
}

func contextBackground() context.Context { return context.Background() }

// SSOOnlyInForce says sso_only is on, offered, and backed by a local administrator (see ssoOnly): the role editor refuses
// to remove the last local administrator while it is.
func (s *Service) SSOOnlyInForce() bool { return s.ssoOnly(s.settings()) }

// warnCaptcha says at start what is wrong with the CAPTCHA settings, so that the operator does not find out from a refused sign-in:
// a token provider without a secret refuses every sign-in that needs a CAPTCHA, because nothing can verify the solve (8.5, fail
// closed).
func (s *Service) warnCaptcha() {
	set := s.settings()
	if !set.CaptchaEnabled || !config.TokenProvider(set.CaptchaProvider) {
		return
	}
	if _, ok := s.captchaSecret(); !ok {
		s.log.Warn("auth.captcha uses a token provider and no secret is set: a sign-in that needs a CAPTCHA is refused until it is (rackbook accounts captcha-secret set, or RACKBOOK_CAPTCHA_SECRET)", "provider", set.CaptchaProvider)
	}
}
