package accounts

import (
	"slices"
	"sync"
	"time"
)

// The failure counters in memory (docs/design-local-accounts.md, 8.6 and 4.3). A failed sign-in changes counters, and a write of the
// store for it would be work that only the names that exist cause. So the counters live in memory and are authoritative: one Cell per
// account, made when the store is loaded and when a change makes an account, and a single Dummy cell that every name that is no account
// updates in its place, under the same mutex, so that nothing a refusal does grows a long-lived map. The decisions (may this password be
// tried, is this account restricted, is the second factor's limit spent) read the cells. The cells go to the store once per tick
// (FlushCounters): all of them, absolute values, in one write that happens whether or not anything moved; a sign-in, an unlock or a
// reset writes the store itself and zeroes the cells in the same step (the epochs of the account, below). A crash loses at most the
// failures of the last interval.
//
// The lock order is always the writer (wmu) and then the cells' mutex. A request takes only the cells' mutex.

// Cell is the failure counters of one account. The settled values are what FlushCounters writes; the in-flight ones are the places of
// attempts that have not been answered yet (reserved before a hash is run, so that a burst of parallel attempts is counted
// attempt by attempt), and are never written.
type Cell struct {
	Fails, TOTPFails, PasskeyFails, ReauthFails int
	TOTPStart, PasskeyStart                     time.Time
	Locks                                       []Lock
	LastFactorFailure                           *Seen

	InPwd, InTOTP, InPasskey, InReauth int

	epoch, reauthEpoch int64
}

type cellSet struct {
	mu    sync.Mutex
	m     map[string]*Cell
	dummy Cell
}

// overlay copies the settled counters of the cell into a copy of the account.
func (c *Cell) overlay(a *Account) {
	a.ConsecutiveFailures, a.TOTPFailures, a.PasskeyPathFailures, a.ReauthFailures = c.Fails, c.TOTPFails, c.PasskeyFails, c.ReauthFails
	a.TOTPWindowStart, a.PasskeyWindowStart = c.TOTPStart, c.PasskeyStart
	a.Locks = slices.Clone(c.Locks)
	a.LastSecondFactorFailure = c.LastFactorFailure
}

func (c *Cell) loadFrom(a *Account) {
	c.Fails, c.TOTPFails, c.PasskeyFails, c.ReauthFails = a.ConsecutiveFailures, a.TOTPFailures, a.PasskeyPathFailures, a.ReauthFailures
	c.TOTPStart, c.PasskeyStart = a.TOTPWindowStart, a.PasskeyWindowStart
	c.Locks = slices.Clone(a.Locks)
	c.LastFactorFailure = a.LastSecondFactorFailure
	c.epoch, c.reauthEpoch = a.CounterEpoch, a.ReauthEpoch
}

// Counters runs fn with the account (a copy of the committed account whose failure counters are the cell's settled ones; nil when there is
// no such account) and its cell (the Dummy cell for a name that is no account), under the cells' mutex and nothing else: it never waits for
// a write. fn may change the cell, which is how a failure is counted; it must not change a.
func (s *Store) Counters(name string, fn func(a *Account, c *Cell)) {
	s.cells.mu.Lock()
	defer s.cells.mu.Unlock()
	s.eng.mu.RLock()
	a := s.eng.cur.Account(name)
	s.eng.mu.RUnlock()
	c := s.cells.m[name]
	if a == nil || c == nil {
		fn(nil, &s.cells.dummy)
		return
	}
	c.overlay(a)
	fn(a, c)
}

// apply makes d current and follows it in the cells in one step (under the writer): a request reads the document and the cell under the
// cells' mutex (Counters), so it never sees a document whose counters were zeroed with the cell of the old one, nor the other way round,
// and a failure counted just then is neither lost nor taken for the old epoch's.
func (s *Store) apply(d *State, publish func()) {
	s.cells.mu.Lock()
	publish()
	nets := s.followLocked(d)
	s.cells.mu.Unlock()
	s.nets.Store(nets)
}

// reconcile follows a document that has just become current (under the writer): it makes the cell of every new account, and moves the
// cell of an account whose write zeroed the counters (its epoch moved). It also rebuilds the set of known networks.
func (s *Store) reconcile(d *State) {
	s.cells.mu.Lock()
	nets := s.followLocked(d)
	s.cells.mu.Unlock()
	s.nets.Store(nets)
}

// followLocked is reconcile with the cells' mutex held; it returns the known networks to publish.
func (s *Store) followLocked(d *State) *map[string]time.Time {
	if s.cells.m == nil {
		s.cells.m = map[string]*Cell{}
	}
	nets := map[string]time.Time{}
	for name, a := range d.Accounts {
		c := s.cells.m[name]
		if c == nil {
			c = &Cell{}
			c.loadFrom(a)
			s.cells.m[name] = c
		} else {
			if c.epoch != a.CounterEpoch {
				in := *c
				c.loadFrom(a)
				c.InPwd, c.InTOTP, c.InPasskey, c.InReauth = in.InPwd, in.InTOTP, in.InPasskey, in.InReauth
			} else if c.reauthEpoch != a.ReauthEpoch {
				c.ReauthFails, c.reauthEpoch = a.ReauthFailures, a.ReauthEpoch
			}
		}
		if a.Live() { // a disabled or removed account stops contributing its networks
			for i, g := range a.GoodBuckets {
				if i >= maxGoodBuckets {
					break
				}
				if g.Last.After(nets[g.Bucket]) {
					nets[g.Bucket] = g.Last
				}
			}
		}
	}
	return &nets
}

// maxGoodBuckets is the number of known networks one account contributes.
const maxGoodBuckets = 10

// goodNetworkAge is how long a network stays known after the last successful sign-in from it.
const goodNetworkAge = 30 * 24 * time.Hour

// KnownNetwork says the network has had a successful sign-in of an account that still exists and can sign in, within thirty days: the union
// of the live accounts' good_buckets (at most ten each). It is read without any lock, from a set that is rebuilt whenever a document
// becomes current, so it grows only by a success and shrinks by an administrator's change or by the holder's own authenticated change that ends the sessions (a new password, a changed factor, sign out everywhere: they keep only the network the request comes from, self.go). Both are made by an authenticated request of an account that exists, never by what a name typed at the sign-in does, so the set stays a function of the network alone as far as an unauthenticated request can tell. The reserved hashing slot is its networks' (8.8).
func (s *Store) KnownNetwork(bucket string, now time.Time) bool {
	m := s.nets.Load()
	if m == nil {
		return false
	}
	t, ok := (*m)[bucket]
	return ok && now.Sub(t) < goodNetworkAge
}

// StateForCount is the state an account is in after count consecutive failed password checks (8.4): restricted at cap-1,
// passkey_only at cap. The state only moves forward.
func StateForCount(state string, count, cap int) string {
	switch {
	case state == StatePasskeyOnly:
		return state
	case count >= cap:
		return StatePasskeyOnly
	case count >= cap-1:
		return StateRestricted
	}
	return state
}

// FlushCounters writes the store with the settled counters of every cell, as absolute values (the restriction states they drive with
// them, under cap). It always writes, whether or not a counter moved: the cadence of the store's writes must not say whether anything
// was refused, or whether the names refused exist. It is the tick of the sign-in (design 8.6) and runs under the writer; the cells are
// read inside it, so that a write that zeroes them (a sign-in, an unlock) and a flush never interleave.
func (s *Store) FlushCounters(cap int) error {
	s.eng.lockW()
	defer s.eng.wmu.Unlock()
	if err := s.checkpointIfNewMonth(); err != nil { // as Counter does: the pin moves to the month the log is in (4.6)
		return err
	}
	return s.eng.counter(nil, func(next *State) error {
		s.cells.mu.Lock()
		defer s.cells.mu.Unlock()
		for name, a := range next.Accounts {
			c := s.cells.m[name]
			if c == nil {
				continue
			}
			c.overlay(a)
			switch a.State {
			case StateActive, StateRestricted, StatePasskeyOnly:
				a.State = StateForCount(a.State, c.Fails, cap)
			}
		}
		return nil
	}, counterFieldsOnly(s.eng))
}
