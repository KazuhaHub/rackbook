package accounts

import (
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"
	"time"
)

func (s *Store) cellFails(name string) (fails, totp, passkey int) {
	s.Counters(name, func(_ *Account, c *Cell) { fails, totp, passkey = c.Fails, c.TOTPFails, c.PasskeyFails })
	return
}

func bump(s *Store, name string, n int) {
	s.Counters(name, func(a *Account, c *Cell) {
		if a == nil {
			return
		}
		c.Fails += n
		c.TOTPFails += n
		c.PasskeyFails += n
	})
}

// A refusal for a name that is no account lands in the one Dummy cell, however many names are tried (design 8.6).
func TestCellsDoNotGrowWithNamesThatAreNoAccounts(t *testing.T) {
	e := newEnv(t)
	s := e.mustOpen()
	e.setupActive(s, "alice")
	before := len(s.cells.m)
	for i := 0; i < 100_000; i++ {
		name := fmt.Sprintf("n%016x", rand.Uint64())
		s.Counters(name, func(a *Account, c *Cell) {
			if a != nil {
				t.Fatal("a random name is an account")
			}
			c.Fails++
			c.InPwd++
			c.InPwd--
		})
	}
	if got := len(s.cells.m); got != before || got != 1 {
		t.Fatalf("%d cells after 10^5 random names, %d before", got, before)
	}
}

// Every flush is one the store accepts (counterFieldsOnly, counterMovesForward), in every state the counters can drive an account to.
func TestEveryFlushIsAccepted(t *testing.T) {
	e := newEnv(t)
	s := e.mustOpen()
	e.setupActive(s, "alice")
	const cap = 10
	flush := func(label string) {
		t.Helper()
		if err := s.FlushCounters(cap); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
	}
	flush("nothing moved")
	for i := 1; i <= cap+2; i++ { // restricted at cap-1, passkey_only at cap, and beyond
		bump(s, "alice", 1)
		flush(fmt.Sprintf("after %d failures", i))
	}
	if got := s.Lookup("alice").State; got != StatePasskeyOnly {
		t.Fatalf("state %s", got)
	}
	// the window moves, locks come and go
	s.Counters("alice", func(a *Account, c *Cell) {
		c.TOTPStart = e.clk.Now()
		c.Locks = append(c.Locks, Lock{Scope: "account", Until: e.clk.Now().Add(time.Hour)})
	})
	flush("a lock")
	e.clk.Set(e.clk.Now().Add(2 * time.Hour))
	flush("later")
	// a flush after the store was reopened, and after an unlock
	s2 := e.mustOpen()
	if err := s2.FlushCounters(cap); err != nil {
		t.Fatalf("reopened: %v", err)
	}
	if err := s2.Unlock(rootActor, "alice", e.clk.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s2.FlushCounters(cap); err != nil {
		t.Fatalf("after the unlock: %v", err)
	}
	bump(s2, "alice", 1)
	if err := s2.FlushCounters(cap); err != nil {
		t.Fatalf("a failure after the unlock: %v", err)
	}
}

// An unlock (and any other write that zeroes the counters) wins against a flush that follows it, and against counts that were in the
// cell when it landed: the counter ends at zero, in the cell and in the file, however the epochs fall.
func TestUnlockZeroesTheCountersAndAFlushDoesNotBringThemBack(t *testing.T) {
	e := newEnv(t)
	s := e.mustOpen()
	e.setupActive(s, "alice")
	const cap = 10
	for round := 0; round < 3; round++ {
		bump(s, "alice", 3)
		if round%2 == 1 { // sometimes the failures reached the file before the unlock, sometimes not
			if err := s.FlushCounters(cap); err != nil {
				t.Fatal(err)
			}
			if got := s.Lookup("alice").ConsecutiveFailures; got == 0 {
				t.Fatal("the flush did not store the counters")
			}
		}
		if err := s.Unlock(rootActor, "alice", e.clk.Now()); err != nil {
			t.Fatal(err)
		}
		if f, tf, pf := s.cellFails("alice"); f+tf+pf != 0 {
			t.Fatalf("round %d: the cell after the unlock: %d %d %d", round, f, tf, pf)
		}
		if err := s.FlushCounters(cap); err != nil {
			t.Fatal(err)
		}
		if f, tf, pf := s.cellFails("alice"); f+tf+pf != 0 {
			t.Fatalf("round %d: the cell after the flush: %d %d %d", round, f, tf, pf)
		}
		a := e.mustOpen().Lookup("alice") // what a restart would load
		if a.ConsecutiveFailures+a.TOTPFailures+a.PasskeyPathFailures != 0 {
			t.Fatalf("round %d: stored after the unlock and a flush: %d %d %d", round, a.ConsecutiveFailures, a.TOTPFailures, a.PasskeyPathFailures)
		}
	}
}

// Failures counted while unlocks and flushes run at the same moment: every flush is accepted, and once the failures stop, one more
// unlock and one more flush leave zero everywhere. Run with -race.
func TestUnlockFlushAndFailuresRace(t *testing.T) {
	e := newEnv(t)
	s := e.mustOpen()
	e.setupActive(s, "alice")
	var wg sync.WaitGroup
	stop := make(chan struct{})
	errs := make(chan error, 1000)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				bump(s, "alice", 1)
			}
		}
	}()
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if err := s.FlushCounters(10); err != nil {
					errs <- err
				}
			}
		}()
	}
	for j := 0; j < 10; j++ {
		if err := s.Unlock(rootActor, "alice", e.clk.Now()); err != nil {
			t.Error(err)
		}
	}
	close(stop)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("a flush was refused: %v", err)
	}
	if err := s.Unlock(rootActor, "alice", e.clk.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.FlushCounters(10); err != nil {
		t.Fatal(err)
	}
	a := e.mustOpen().Lookup("alice")
	f, tf, pf := s.cellFails("alice")
	if f+tf+pf+a.ConsecutiveFailures+a.TOTPFailures+a.PasskeyPathFailures != 0 {
		t.Fatalf("cell %d %d %d, stored %d %d %d", f, tf, pf, a.ConsecutiveFailures, a.TOTPFailures, a.PasskeyPathFailures)
	}
}

// The tick's flush does what a counter write does when the month turns: it checkpoints the store, which moves the retention pin (4.6).
func TestFlushCheckpointsWhenTheMonthTurns(t *testing.T) {
	e := newEnv(t)
	s := e.mustOpen()
	e.setupActive(s, "alice")
	before := len(e.eventsNamed("account_store_checkpoint"))
	e.clk.Set(e.clk.Now().Add(40 * 24 * time.Hour))
	if err := s.FlushCounters(10); err != nil {
		t.Fatal(err)
	}
	if got := len(e.eventsNamed("account_store_checkpoint")); got != before+1 {
		t.Fatalf("%d checkpoint events, want %d", got, before+1)
	}
}
