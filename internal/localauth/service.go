// Package localauth is the sign-in of local accounts (docs/design-local-accounts.md, piece 4): the one-step
// sign-in, opening invite and reset links, first setup with a mandatory second factor, re-authentication, the
// sign-in protection (throttle, locks, the NIST cap, the second-factor limits, the hashing slots), the
// aggregated events, and the admin channel the online command line uses. It sees the account store and the state
// key, which the HTTP-facing packages must not: the session itself is issued through login.Service.IssueLocal.
package localauth

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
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

	tables *tables
	// hashed counts every argon2id run of the sign-in: real checks, and the dummy check every name that cannot sign in is answered after
	// (the tests assert that there is one hash for every attempt that reaches the hashing step)
	hashed  atomic.Uint64
	refused *aggregator
	sealer  *sealer
	spent   *spentSet
	pk      *passkeyKit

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
	guard     *acctGuard // the reservations of the attempts in flight: held for a moment, never across a write
	wguard    *acctGuard // the account's after-answer writes: held across them, and taken by no step before an answer
	goodNets  netSet     // the networks that have had a successful sign-in: the reserved slot is theirs (classFor)
	revMu     sync.Mutex
	revoker   Revoker

	problemMu   sync.Mutex
	problemSeen bool

	stop chan struct{}
	wg   sync.WaitGroup
	once sync.Once
}

// New validates the options and starts the minute flush and the CAPTCHA outage probe.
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
	s.tables = newTables(s.now)
	s.refused = newAggregator("login_refused", func(e audit.Event) { s.o.Audit.Record(e) })
	s.sealer = newSealer(o.Key)
	s.spent, s.imgBudget = newSpentSet(s.now), newImageBudget(s.now)
	s.siteverifySlots = make(chan struct{}, maxSiteverifyInFlight)
	s.capFailed = newAggregator("captcha_failed", func(e audit.Event) { s.o.Audit.Record(e) })
	s.guard, s.wguard = newAcctGuard(), newAcctGuard()
	o.Store.Peek(func(st *accounts.State) { // the networks the accounts already know
		for _, a := range st.Accounts {
			for _, g := range a.GoodBuckets {
				s.goodNets.Add(g.Bucket, g.Last)
			}
		}
	})
	if s.pk, err = newPasskeyKit(s.base, o.Store, o.Key, s.sealer, s.now, s.spent); err != nil {
		return nil, err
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

// classFor is the slot class of a hash for a network. It is decided from the network alone, before and whatever the name is: a network
// that has had a successful sign-in (goodNets) may use the reserved slot, for an unknown name as for an account, so that when the general
// slots are full the answers of the two are the same. It changes only on a success.
func (s *Service) classFor(bucket string) accounts.Class {
	if s.goodNets.Has(bucket, s.now()) {
		return accounts.ClassPriority
	}
	return accounts.ClassNormal
}

// netSet is the set of networks that have had a successful sign-in, with the time of the last, kept for goodBucketAge. Nothing but a
// success adds to it, so nobody can put a network in by guessing; it is seeded at start from the good_buckets the accounts hold.
type netSet struct {
	mu sync.Mutex
	m  map[string]time.Time
}

const maxGoodNets = 100_000

func (n *netSet) Has(bucket string, now time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	t, ok := n.m[bucket]
	return ok && now.Sub(t) < goodBucketAge
}

func (n *netSet) Add(bucket string, now time.Time) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.m == nil {
		n.m = map[string]time.Time{}
	}
	if _, ok := n.m[bucket]; !ok && len(n.m) >= maxGoodNets {
		for k, t := range n.m { // the oldest quarter goes, which only a long-lived server with this many networks ever needs
			if now.Sub(t) >= goodBucketAge || len(n.m) >= maxGoodNets {
				delete(n.m, k)
			}
		}
	}
	n.m[bucket] = now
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
