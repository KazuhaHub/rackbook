package localauth

import (
	"time"

	"github.com/kazuhahub/rackbook/internal/accounts"
	"github.com/kazuhahub/rackbook/internal/config"
)

// Reservations of an account's attempt counters (docs/design-local-accounts.md, 8.4, 8.6). The counters are in memory and authoritative
// (accounts/cells.go): a counter that is checked before the work and written after the answer would let a burst of parallel requests all
// pass the check against the same old value, so an attempt reserves its place in the account's cell before it hashes or verifies anything,
// and its failure moves the place to the settled count in one critical section of the cells' mutex, which is the only lock the request takes.
// A success gives its place back (and zeroes the cell in its own write); nothing here waits for a write of the store.

// resv is what one attempt holds.
type resv struct {
	s                     *Service
	name                  string
	pwd, totp, pk, reauth bool
}

// give returns the places this attempt holds, inside the cell's critical section. The caller holds it.
func (r *resv) give(c *accounts.Cell) {
	if r.pwd {
		c.InPwd--
	}
	if r.totp {
		c.InTOTP--
	}
	if r.pk {
		c.InPasskey--
	}
	if r.reauth {
		c.InReauth--
	}
	r.pwd, r.totp, r.pk, r.reauth = false, false, false, false
}

// release gives back the places this attempt holds. It does nothing twice.
func (r *resv) release() {
	if r == nil {
		return
	}
	r.s.store.Counters(r.name, func(_ *accounts.Account, c *accounts.Cell) { r.give(c) })
}

// releasePassword gives back the place of the password check (the password was right, so it was no failure).
func (r *resv) releasePassword() {
	if r == nil {
		return
	}
	r.s.store.Counters(r.name, func(_ *accounts.Account, c *accounts.Cell) {
		if r.pwd {
			c.InPwd--
		}
		if r.pk {
			c.InPasskey--
		}
		r.pwd, r.pk = false, false
	})
}

func totpCount(a *accounts.Account, now time.Time) int {
	if a.TOTPWindowStart.IsZero() || !now.Before(a.TOTPWindowStart.Add(24*time.Hour)) {
		return 0
	}
	return a.TOTPFailures
}

func passkeyCount(a *accounts.Account, now time.Time) int {
	if a.PasskeyWindowStart.IsZero() || !now.Before(a.PasskeyWindowStart.Add(time.Hour)) {
		return 0
	}
	return a.PasskeyPathFailures
}

// reservePassword decides whether a password check may run for the account and, if so, reserves its place. A reason says why
// not (and nothing is reserved): the answer is the dead end of 5.6. The account is read in the cell's critical section, so the state,
// the known networks and the limits are the ones this very attempt is counted against. A name that is no account updates the dummy cell in
// the same critical section, so that the two do the same thing.
//
// reauth is a re-authentication (5.7): it also reserves a place against the three failures that end the sessions.
func (s *Service) reservePassword(name, bucket string, passkeyOK, code, reauth bool, set config.SignInSettings) (*accounts.Account, *resv, string) {
	now := s.now()
	var acct *accounts.Account
	var r *resv
	reason := ""
	s.store.Counters(name, func(a *accounts.Account, c *accounts.Cell) {
		acct = a
		if a == nil {
			c.Fails++ // the dummy cell: nobody reads it
			reason = "unknown_account"
			return
		}
		eff := *a
		eff.ConsecutiveFailures += c.InPwd
		eff.State = accounts.StateForCount(a.State, eff.ConsecutiveFailures, set.NISTCap) // the state the failures in flight lead to
		switch {
		case passkeyOK && passkeyCount(a, now)+c.InPasskey >= set.PasskeyPathPerHour:
			reason = "passkey_path_limit"
		default:
			reason = s.cannotSignIn(&eff, signInRequest{Code: codeMark(code)}, passkeyOK, bucket, set, now, totpCount(a, now)+c.InTOTP)
		}
		if reason != "" {
			return
		}
		if reauth && a.ReauthFailures+c.InReauth >= MaxReauthFailures {
			reason = "reauth_exhausted"
			return
		}
		r = &resv{s: s, name: name, pwd: true, pk: passkeyOK, reauth: reauth}
		c.InPwd++
		if passkeyOK {
			c.InPasskey++
		}
		if reauth {
			c.InReauth++
		}
	})
	return acct, r, reason
}

func codeMark(code bool) string {
	if code {
		return "x"
	}
	return ""
}

// reserveTOTP reserves one wrong-code place of the account's limit before a code is checked. False: the limit is spent (the
// settled count and the codes in flight), so no code is checked. r may be nil (an account that is not signing in: a reset link's proof).
func (s *Service) reserveTOTP(name string, r *resv, set config.SignInSettings) (*resv, bool) {
	held := false
	now := s.now()
	s.store.Counters(name, func(a *accounts.Account, c *accounts.Cell) {
		if a == nil {
			return
		}
		if totpCount(a, now)+c.InTOTP >= set.TOTPPerDay {
			return
		}
		if r == nil {
			r = &resv{s: s, name: name}
		}
		r.totp = true
		c.InTOTP++
		held = true
	})
	return r, held
}

// reserveProofPassword reserves one wrong-password place of the account's persistent counter (consecutive_failures, bounded by the
// NIST cap) before the current password is checked as the proof of a second-factor reset (5.8). The account is waiting for its
// setup, so there is no state to restrict: the cap is the limit. False: it is spent, and no password is checked.
func (s *Service) reserveProofPassword(name string, set config.SignInSettings) (*resv, bool) {
	var r *resv
	s.store.Counters(name, func(a *accounts.Account, c *accounts.Cell) {
		if a == nil || a.ConsecutiveFailures+c.InPwd >= set.NISTCap {
			return
		}
		r = &resv{s: s, name: name, pwd: true}
		c.InPwd++
	})
	return r, r != nil
}
