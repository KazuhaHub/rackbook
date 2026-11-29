package localauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/kazuhahub/rackbook/internal/accounts"
	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/login"
	"github.com/kazuhahub/rackbook/internal/roles"
)

// The one-step sign-in (docs/design-local-accounts.md, 5.6 and 8): the password and the second factor are checked in
// the same request and a failure never says which was wrong.

// attemptRequest is the optional body of POST /auth/local/attempt: what the attempt is for ("login", the default, or "link"; any
// other context, such as a passkey proof, mints a ceremony without a CAPTCHA) and Challenge, which asks for a CAPTCHA to be drawn
// whatever the network's own state is (the page sets it after a sign-in was answered captcha_required). The name is not here: whether
// a typed name needs a CAPTCHA is decided at the sign-in, where it is supplied, and the attempt never depends on per-name state.
type attemptRequest struct {
	Context   string `json:"context"`
	Challenge bool   `json:"challenge"`
}

// attempt mints an attempt: a sealed token that carries a passkey challenge and, with the CAPTCHA, what it is for, whether a
// CAPTCHA is needed now and, for the image provider, the answer of the image drawn for it (8.7). Minting costs the server
// nothing it keeps. With the CAPTCHA off it is the ceremony of piece 4 and says "captcha": false.
func (s *Service) attempt(w http.ResponseWriter, r *http.Request) {
	bucket, _ := s.where(r)
	if s.tables.Flood(bucket) {
		s.sleep(refusalDelay)
		fail(w, http.StatusTooManyRequests, "too_many_attempts", msgTooMany)
		return
	}
	var in attemptRequest
	if r.ContentLength != 0 {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody)).Decode(&in) // a body that is not understood is an empty one
	}
	set := s.settings()
	kind := in.Context
	if kind == "" {
		kind = kindLogin
	}
	c := s.captchaConfig(set, kind)
	meta := &attemptMeta{}
	need, image := false, ""
	if c.on {
		meta.Kind = kind
		if need = in.Challenge || s.captchaRequired(c, set, kind, bucket, ""); need && !config.TokenProvider(c.provider) {
			var err error
			if image, meta.Img, err = s.drawImage(bucket); err != nil {
				if errors.Is(err, errImageBudget) {
					s.sleep(refusalDelay)
					fail(w, http.StatusTooManyRequests, "too_many_attempts", msgTooMany)
					return
				}
				s.log.Error("could not draw a CAPTCHA image", "err", err)
				fail(w, http.StatusInternalServerError, "internal", "internal error")
				return
			}
		}
	}
	opts, token, err := s.pk.BeginLogin(withMeta(withBucket(r.Context(), bucket), meta))
	if err != nil {
		s.log.Error("could not start a passkey ceremony", "err", err)
		fail(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	out := map[string]any{"attempt": token, "captcha": need, "passkey": opts}
	if need {
		ch := map[string]any{"provider": c.provider}
		switch c.provider {
		case config.CaptchaImage:
			ch["image"] = image
		case config.CaptchaTurnstile:
			ch["site_key"], ch["action"], ch["cdata"] = c.siteKey, kind, meta.Nonce
		default:
			ch["site_key"] = c.siteKey
		}
		out["challenge"] = ch
	}
	reply(w, http.StatusOK, out)
}

type signInRequest struct {
	Username string          `json:"username"`
	Password string          `json:"password"`
	Code     string          `json:"code"`
	Passkey  json.RawMessage `json:"passkey"`
	Attempt  string          `json:"attempt"`
	Captcha  string          `json:"captcha"`
	Return   string          `json:"return"`
}

func lockOf(set config.SignInSettings) lockSetting {
	return lockSetting{Enabled: set.LockEnabled, Duration: set.LockDuration, Scope: set.LockScope}
}

func hasAccountLock(a *accounts.Account, now time.Time) bool {
	for _, l := range a.Locks {
		if l.Scope == config.LockScopeAccount && l.Until.After(now) {
			return true
		}
	}
	return false
}

// facts is what is known of a failed attempt when its counters are written.
type facts struct {
	name, bucket, addr string
	acct               *accounts.Account // nil: not an account
	reason             string
	passwordWrong      bool // a real password check ran and failed
	codeWrong          bool // the password was right and the code was not
	viaPasskey         bool // a verified passkey went past the throttle (passkey_path_failures)
	proof              bool // a proof for a reset link: the account is reset_pending, its second-factor counter still counts
	reauth             bool // a failed re-authentication (5.7): reauth_failures count, three end every session
}

func (s *Service) signIn(w http.ResponseWriter, r *http.Request) {
	set := s.settings()
	bucket, addr := s.where(r)
	if !s.available() {
		fail(w, http.StatusServiceUnavailable, "audit_unavailable", msgAuditDown)
		return
	}
	// 1. before the body is read, the name looked up or anything hashed: the flood ceiling
	if s.tables.Flood(bucket) {
		s.refuseEarly(w, facts{bucket: bucket, addr: addr}, "flood")
		return
	}
	var in signInRequest
	if !decode(w, r, &in) {
		return
	}
	name := normalise(in.Username)
	now := s.now()
	ctx := withBucket(r.Context(), bucket)
	f := facts{name: name, bucket: bucket, addr: addr}

	// the CAPTCHA, when it is on (8.1, step 1): the attempt is opened and a solve verified before the name is looked up or anything is
	// hashed, and an unsolved one is the same answer for every name
	ctx, ans := s.captchaGate(ctx, set, kindLogin, bucket, name, addr, in.Attempt, in.Captcha)
	if ans != nil {
		s.answerCaptcha(w, f, ans)
		return
	}
	// a passkey assertion is verified before any hash: nobody can guess with it, so a verified one goes past the
	// throttle and the locks (8.2, 8.3)
	var pkOwner string
	if len(in.Passkey) > 0 && in.Attempt != "" {
		pkOwner, _ = s.pk.VerifyAssertion(ctx, in.Attempt, in.Passkey, false)
	}
	acct := s.store.Lookup(name)
	f.acct = acct
	passkeyOK := pkOwner != "" && pkOwner == name && acct != nil && acct.Live()

	// 2. the throttle and the locks of scope ip, ip_account and account (memory), checked and counted in one step: this attempt
	// is counted as a failure before any work is done, and given back if it turns out to be a success
	lk := lockOf(set)
	capOn := s.captchaConfig(set, kindLogin).on
	lk.CaptchaInstead = capOn && solvedOf(ctx) // an attempt that carries a verified CAPTCHA goes past the throttle: the CAPTCHA stands in for the refusal (8.2)
	tk, chk := s.tables.Begin(bucket, name, set.ThrottleMax, set.ThrottleWindow, lk, !passkeyOK)
	var res *resv
	finished := false
	defer func() {
		if !finished { // an early refusal, a busy answer, a request that went away: nothing was spent
			s.tables.Refund(tk)
			res.release()
		}
	}()
	switch {
	case !passkeyOK && chk.Throttled && !lk.CaptchaInstead:
		if capOn { // the network reached the limit while this attempt was on its way: it needs a CAPTCHA now
			s.answerCaptcha(w, f, quiet())
			return
		}
		s.refuseEarly(w, f, "throttled")
		return
	case !passkeyOK && chk.Locked:
		s.refuseEarly(w, f, "locked")
		return
	case !passkeyOK && acct != nil && hasAccountLock(acct, now): // the lock of an account is in the store too, and outlives a restart
		s.refuseEarly(w, f, "locked")
		return
	}
	ssoOnly := s.ssoOnly(set)

	// 3. the account's own counters: this attempt reserves its place before anything is hashed. An account that cannot sign in
	// this attempt gets a dummy argon2id, in the same slot and with the same parameters as a real check, and the same answer as a wrong
	// password
	var reason string
	acct, res, reason = s.reservePassword(name, bucket, passkeyOK, in.Code != "", false, set)
	f.acct = acct
	if reason == "passkey_path_limit" {
		passkeyOK = false
	}
	f.reason = reason
	if reason != "" {
		if err := s.deadEnd(ctx, bucket, s.classFor(bucket)); err != nil {
			s.busy(w, f, err)
			return
		}
		if in.Code != "" { // the work a real check does with a code (the writer, the code against a secret), whose result is dropped
			s.store.ProbeTOTP(name, in.Code, now)
		}
		s.answerFailed(w, ssoOnly)
		finished = true
		s.afterFailure(f, set, tk, nil)
		return
	}

	// 4. the password, in a slot, and then the second factor
	ok, rehash, err := s.hasher.Verify(ctx, s.classFor(bucket), in.Password, acct.Password)
	if err != nil {
		s.busy(w, f, err)
		return
	}
	s.hashed.Add(1)
	factor := ""
	var totpStep int64 // the step of a code that checked out: recorded in the success write, where it must be newer than the last used
	// Under sso_only an account that is not an administrator never has its second factor checked for real, whether its password was
	// right or wrong. What an administrator's wrong code costs (the writer, the code against the account's secret) is done for them
	// all the same, and its result dropped (ProbeTOTP: no step is stored, no counter moves), so that a right password of a non-administrator
	// and a right password of an administrator with a wrong code do the same work and cannot be told by how long it takes (8.8).
	nonAdmin := ssoOnly && !s.isAdmin(name)
	switch {
	case ok && nonAdmin:
		res.releasePassword()
		f.reason = "sso_required"
		if in.Code != "" {
			s.store.ProbeTOTP(name, in.Code, now)
		}
		res.release()
		finished = true
		reply(w, http.StatusForbidden, map[string]string{"error": "sso_required", "message": msgSSORequired})
		s.afterFailure(f, set, tk, nil) // it counts as a guess in the memory tables and in the aggregate, like any other
		return
	case !ok:
		f.passwordWrong, f.viaPasskey, f.reason = true, passkeyOK, "bad_credentials"
		if in.Code != "" { // the writer is taken for a wrong password as it is for a right one
			s.store.ProbeTOTP(name, in.Code, now)
		}
	case passkeyOK:
		res.releasePassword()
		factor = "passkey"
	case in.Code != "" && acct.TOTP != nil:
		res.releasePassword()
		var held bool
		if res, held = s.reserveTOTP(name, res, set); !held {
			f.reason = "totp_locked" // the limit was spent while this attempt waited: no code is checked
			s.store.ProbeTOTP(name, in.Code, now)
		} else if step, err := s.store.CheckTOTP(name, in.Code, now); err == nil {
			// checked against the committed state, with no lock a write holds; the step is recorded, and a replay refused, in the
			// success write below, atomically with it
			factor, totpStep = "totp", step
		} else {
			f.codeWrong, f.reason = true, "bad_credentials"
		}
	default:
		res.releasePassword()
		f.reason = "bad_credentials"
	}
	if factor == "" {
		s.answerFailed(w, ssoOnly)
		finished = true
		s.afterFailure(f, set, tk, res)
		return
	}

	// 5. sso_only was decided above, right after the password: only an administrator gets as far as a second factor
	// 6. success: the audit line is written before the session exists (fail closed)
	role := s.o.Login.LocalRole(name)
	if role == roles.None {
		s.log.Warn("local sign-in refused: the account has no role", "identity", "local:"+name)
		s.o.Audit.Record(audit.Event{Event: "login_refused", Identity: "local:" + name, Method: "local", Reason: "no_role", Addr: addr})
		fail(w, http.StatusForbidden, "no_role", "you are not allowed to use this ledger")
		return
	}
	ev := audit.Event{Event: "login", Identity: "local:" + name, Name: acct.Name, Method: "local", Role: role.String(), Addr: addr, Detail: []string{"factor:" + factor}}
	if err := s.store.Counter(&ev, func(st *accounts.State) error {
		a := st.Accounts[name]
		// what was decided at the reservation is decided again here, on the committed state of this very write: an account that
		// became restricted, passkey-only or out of second-factor attempts while this attempt was running is refused,
		// whatever was computed
		if a == nil || !a.Live() || !s.mayCommit(a, factor == "passkey", bucket, set, now, factor) {
			return errNotLive
		}
		a.ConsecutiveFailures, a.TOTPFailures, a.PasskeyPathFailures, a.ReauthFailures = 0, 0, 0, 0
		a.TOTPWindowStart, a.PasskeyWindowStart = time.Time{}, time.Time{}
		a.Locks = nil
		if a.State == accounts.StateRestricted || a.State == accounts.StatePasskeyOnly {
			a.State = accounts.StateActive
		}
		if factor == "totp" {
			if a.TOTP == nil || totpStep <= a.TOTP.LastStep {
				return errTOTPReplay // the code was used between the check and this write: refused, as a code that fails is
			}
			a.TOTP.LastStep = totpStep
		}
		a.LastLogin = &accounts.Seen{Time: now.UTC(), Addr: addr}
		withGoodBucket(a, bucket, now)
		return nil
	}); err != nil {
		if errors.Is(err, errTOTPReplay) {
			f.codeWrong, f.reason = true, "bad_credentials"
			s.answerFailed(w, ssoOnly)
			finished = true
			s.afterFailure(f, set, tk, res)
			return
		}
		s.counterError(w, f, err)
		return
	}
	s.goodNets.Add(bucket, now)
	s.tables.Refund(tk)
	res.release()
	finished = true
	if _, err := s.o.Login.IssueLocal(w, r, login.LocalGrant{Username: name, Name: acct.Name, Factor: factor}); err != nil {
		s.log.Error("could not issue a local session", "err", err)
		fail(w, http.StatusInternalServerError, "internal", "internal error")
		return
	}
	reply(w, http.StatusOK, map[string]any{"ok": true, "return": login.SafeReturn(in.Return)})
	if rehash {
		s.rehash(ctx, name, in.Password, acct.Password)
	}
}

// mayCommit is the check of a success inside its counter write (8.4): the account's state, the known networks and the
// second-factor limits, on the committed state.
func (s *Service) mayCommit(a *accounts.Account, viaPasskey bool, bucket string, set config.SignInSettings, now time.Time, factor string) bool {
	switch a.State {
	case accounts.StateRestricted:
		if !viaPasskey && !inGoodBuckets(a, bucket, now) {
			return false
		}
	case accounts.StatePasskeyOnly:
		if !viaPasskey {
			return false
		}
	}
	if factor == "totp" && totpCount(a, now) >= set.TOTPPerDay {
		return false
	}
	if viaPasskey && passkeyCount(a, now) >= set.PasskeyPathPerHour {
		return false
	}
	return true
}

var errNotLive = errors.New("the account cannot sign in")

// errTOTPReplay: the code checked out against the committed state, and its step was used before this write landed.
var errTOTPReplay = errors.New("the code was used meanwhile")

func (s *Service) isAdmin(name string) bool { return s.o.IsAdmin != nil && s.o.IsAdmin(name) }

// cannotSignIn says why this attempt cannot reach the password check, or "" when it can. The reasons are for the audit
// log; the answer is the same for all of them.
func (s *Service) cannotSignIn(a *accounts.Account, in signInRequest, passkeyOK bool, bucket string, set config.SignInSettings, now time.Time, totpSeen int) string {
	if a == nil {
		return "unknown_account"
	}
	switch a.State {
	case accounts.StateInvited:
		return "not_set_up"
	case accounts.StateResetPending:
		return "reset_pending"
	case accounts.StateDisabled:
		return "disabled"
	case accounts.StateRemoved:
		return "unknown_account"
	case accounts.StateRestricted:
		if !passkeyOK && !inGoodBuckets(a, bucket, now) {
			return "restricted"
		}
	case accounts.StatePasskeyOnly:
		if !passkeyOK {
			return "restricted"
		}
	}
	if a.Password == "" {
		return "not_set_up"
	}
	if !passkeyOK && in.Code != "" && totpSeen >= set.TOTPPerDay {
		return "totp_locked"
	}
	return ""
}

// deadEnd is the dummy argon2id of 5.6 that every name which cannot sign in (unknown, invited, reset-pending, disabled, removed, restricted
// or passkey-only without a way in) is answered after: always a real hash, in the same slot (the class of a real check from the same
// network) and with the same parameters as a real check, whatever the load. Timing is not imitated anywhere: nothing here depends on
// how fast other hashes are running, so load that an attacker shapes cannot separate a dead end from a wrong password (docs/
// design-local-accounts.md, 8.6). When no slot frees in the queue time the answer is the 503 busy that a real check gives too.
func (s *Service) deadEnd(ctx context.Context, bucket string, class accounts.Class) error {
	if err := s.hasher.Dummy(ctx, class, "rackbook dummy password"); err != nil {
		return err
	}
	s.hashed.Add(1)
	return nil
}

// answerFailed is the one answer of a failed sign-in; under sso_only it is the sso_required answer instead.
func (s *Service) answerFailed(w http.ResponseWriter, ssoOnly bool) {
	if ssoOnly {
		reply(w, http.StatusForbidden, map[string]string{"error": "sso_required", "message": msgSSORequired})
		return
	}
	reply(w, http.StatusUnauthorized, map[string]string{"error": "sign_in_failed", "message": msgFailed})
}

// refuseEarly answers a refusal that does not depend on the name: a fixed delay, no hash, the same answer for every
// name. The refusal is counted for the summary like any other.
func (s *Service) refuseEarly(w http.ResponseWriter, f facts, reason string) {
	s.sleep(refusalDelay)
	f.reason = reason
	s.record(f)
	fail(w, http.StatusTooManyRequests, "too_many_attempts", msgTooMany)
}

// busy answers 503 when no hashing slot became free in time (or the request went away).
func (s *Service) busy(w http.ResponseWriter, f facts, err error) { // the caller's deferred refund gives the places back
	if errors.Is(err, accounts.ErrBusy) {
		f.reason = "busy"
		s.record(f)
		w.Header().Set("Retry-After", "2")
		fail(w, http.StatusServiceUnavailable, "busy", msgBusy)
		return
	}
	fail(w, http.StatusServiceUnavailable, "busy", msgBusy)
}

// counterError answers a success whose audit line or counters could not be written: no session, 503. The service is then
// degraded until a write works again (see available).
func (s *Service) counterError(w http.ResponseWriter, f facts, err error) {
	if errors.Is(err, accounts.ErrAuditUnavailable) || errors.Is(err, accounts.ErrStoreFailed) || (!errors.Is(err, errNotLive) && !errors.Is(err, accounts.ErrNotCounterOnly)) {
		s.degrade(err)
		fail(w, http.StatusServiceUnavailable, "audit_unavailable", msgAuditDown)
		return
	}
	reply(w, http.StatusUnauthorized, map[string]string{"error": "sign_in_failed", "message": msgFailed})
}

// record counts a refusal and writes it in full when it is the first of its account in the bucket this minute.
func (s *Service) record(f facts) {
	ident := ""
	if f.acct != nil {
		ident = "local:" + f.name
	}
	if s.refused.Note(s.now(), f.bucket, f.addr, ident, f.reason) {
		s.o.Audit.Record(s.refusalEvent(f))
	}
}

func (s *Service) refusalEvent(f facts) audit.Event {
	e := audit.Event{Event: "login_refused", Method: "local", Reason: f.reason, Addr: f.addr}
	if f.acct != nil {
		e.Identity = "local:" + f.name
	}
	return e
}

// afterFailure is everything a failed attempt costs once its answer has been sent (8.6): the counters of an existing account in
// the store, with the attempt's audit line appended by RecordSync in the same write, and the release of the place the attempt
// reserved, in the same critical section as the write. The memory tables were counted when the attempt began (tk). If the
// write fails the answer already sent stands, and the service is degraded: it refuses every attempt, right or wrong alike,
// until a write works again.
func (s *Service) afterFailure(f facts, set config.SignInSettings, tk ticket, res *resv) {
	if endFor := s.settleFailure(f, set, tk, res); endFor != nil {
		// the third failed re-authentication ends the account's sessions: a change of its own, made after the counter write and
		// outside the account's lock, which it does not need (the sessions are ended by renewing the session id, whatever other
		// attempts are in flight)
		if err := s.store.EndSessions(accounts.Self(f.name, endFor.Name, f.addr), f.name, "reauth_failed", s.now()); err != nil {
			s.degrade(err)
		}
	}
}

// settleFailure writes the counters of a failed attempt and releases its reservation. The account's lock is held for the counter
// decision and the write, and for nothing else: the release of the place has to be one critical section with the write that
// replaces it, or another attempt could see the place both held and counted (or neither). Only attempts at the same account wait
// for it. It returns the account when its sessions are now to be ended.
func (s *Service) settleFailure(f facts, set config.SignInSettings, tk ticket, res *resv) *accounts.Account {
	now := s.now()
	ident := ""
	if f.acct != nil {
		ident = "local:" + f.name
	}
	full := s.refused.Note(now, f.bucket, f.addr, ident, f.reason)
	// the write lock of the account, which no step before an answer takes (the reservation stripe is only held for a moment, never across
	// the write), so that the next request does not wait for this write: that would show by its time that the account exists
	defer s.wguard.lock(f.name)()
	defer res.release() // after the write has landed: for that moment a place may be counted twice (the stored count and the place), which is the safe way
	cur := s.store.Lookup(f.name)
	live := cur != nil && (cur.Live() || f.proof && cur.State == accounts.StateResetPending)
	touches := live && (f.passwordWrong || f.codeWrong || tk.AccountLock() || f.reauth)
	if !touches {
		// Every refusal does the same work after its answer: a write of the account store, with the audit line when it is the first of its
		// account in the network this minute. For a refusal that counts against nothing (an unknown name, an account that cannot sign in, a
		// non-administrator's right password under sso_only) the write changes nothing; it is the same encryption, file write and fsync, taken
		// under the same lock, as the write of a wrong password. Work done after an answer only for the accounts that exist would be seen by
		// whatever else the machine is doing (another request's hash, on a loaded one), and would tell the two apart (8.8).
		var ev *audit.Event
		if full {
			p := s.refusalEvent(f)
			ev = &p
		}
		if err := s.store.Counter(ev, func(*accounts.State) error { return nil }); err != nil {
			s.degrade(err)
		}
		return nil
	}
	// the event this write carries: a transition outranks the plain refusal
	var ev *audit.Event
	plain := s.refusalEvent(f)
	if f.reauth {
		plain.Code = "reauth"
	}
	switch {
	case f.passwordWrong && cur.Live() && stateForCount(cur.State, cur.ConsecutiveFailures+1, set.NISTCap) != cur.State:
		st := stateForCount(cur.State, cur.ConsecutiveFailures+1, set.NISTCap)
		ev = &audit.Event{Event: "account_restricted", Identity: ident, Method: "local", Code: st, Addr: f.addr, Detail: []string{"failures:" + itoa(cur.ConsecutiveFailures+1)}}
	case f.codeWrong && totpAfter(cur, set, now) >= set.TOTPPerDay && totpCount(cur, now) < set.TOTPPerDay:
		ev = &audit.Event{Event: "account_locked", Identity: ident, Method: "local", Code: "totp", Addr: f.addr, Detail: []string{"failures:" + itoa(totpAfter(cur, set, now))}}
	case tk.AccountLock():
		ev = &audit.Event{Event: "account_locked", Identity: ident, Method: "local", Code: "account", Addr: f.addr, Detail: []string{"until:" + now.Add(set.LockDuration).UTC().Format(time.RFC3339)}}
	case full:
		ev = &plain
	}
	if ev != nil && full && ev != &plain {
		s.o.Audit.Record(plain)
	}
	err := s.store.Counter(ev, func(st *accounts.State) error {
		a := st.Accounts[f.name]
		if a == nil || !(a.Live() || f.proof && a.State == accounts.StateResetPending) {
			return nil
		}
		if f.passwordWrong {
			a.ConsecutiveFailures++
			if a.Live() { // an account waiting for its setup is counted, and has no state to restrict
				a.State = stateForCount(a.State, a.ConsecutiveFailures, set.NISTCap)
			}
			if f.viaPasskey {
				incWindow(&a.PasskeyPathFailures, &a.PasskeyWindowStart, now, time.Hour)
			}
		}
		if f.codeWrong {
			incWindow(&a.TOTPFailures, &a.TOTPWindowStart, now, 24*time.Hour)
			a.LastSecondFactorFailure = &accounts.Seen{Time: now.UTC(), Addr: f.addr}
		}
		if f.reauth {
			a.ReauthFailures++
		}
		if tk.AccountLock() {
			a.Locks = append(liveLocks(a.Locks, now), accounts.Lock{Scope: config.LockScopeAccount, Until: now.Add(set.LockDuration).UTC()})
		}
		return nil
	})
	if err != nil {
		s.degrade(err)
		return nil
	}
	if f.reauth && cur.ReauthFailures+1 >= MaxReauthFailures {
		return cur
	}
	return nil
}

func liveLocks(in []accounts.Lock, now time.Time) []accounts.Lock {
	var out []accounts.Lock
	for _, l := range in {
		if l.Until.After(now) {
			out = append(out, l)
		}
	}
	return out
}

// incWindow raises a counter that counts within a window that starts at its first failure.
func incWindow(n *int, start *time.Time, now time.Time, length time.Duration) {
	if start.IsZero() || !now.Before(start.Add(length)) {
		*n, *start = 0, now.UTC()
	}
	*n++
}

func totpAfter(a *accounts.Account, set config.SignInSettings, now time.Time) int {
	if a.TOTPWindowStart.IsZero() || !now.Before(a.TOTPWindowStart.Add(24*time.Hour)) {
		return 1
	}
	return a.TOTPFailures + 1
}

// stateForCount is the state an account is in after count consecutive failed password checks (8.4): restricted at cap-1,
// passkey_only at cap. The state only moves forward.
func stateForCount(state string, count, cap int) string {
	switch {
	case state == accounts.StatePasskeyOnly:
		return state
	case count >= cap:
		return accounts.StatePasskeyOnly
	case count >= cap-1:
		return accounts.StateRestricted
	}
	return state
}

func itoa(n int) string { return strconv.Itoa(n) }

// rehash stores a new hash of a password whose stored hash is under older parameters (4.2), as an audited change.
func (s *Service) rehash(ctx context.Context, name, password, old string) {
	nh, err := s.hasher.Hash(ctx, accounts.ClassPriority, password)
	if err != nil {
		return
	}
	ev := audit.Event{Event: "password_changed", Identity: "local:" + name, Method: "local", Code: "rehash"}
	if _, err := s.store.Change(ev, func(st *accounts.State) error {
		if a := st.Accounts[name]; a != nil && a.Password == old {
			a.Password = nh
		}
		return nil
	}); err != nil {
		s.log.Warn("could not store the rehashed password", "err", err)
	}
}
