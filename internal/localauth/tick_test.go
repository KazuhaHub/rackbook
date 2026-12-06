package localauth

import (
	"fmt"
	"math/rand/v2"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/accounts"
	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/testutil"
)

// Everything the memory of a refusal can hold is bounded, whatever the names (design 8.6): the throttle's tables by their fixed caps, the
// aggregators by 100 networks, the events waiting for the tick by pendingCap, and the store's cells by the number of accounts.
func TestRetainedMemoryIsBounded(t *testing.T) {
	if testing.Short() {
		t.Skip("10^5 requests")
	}
	e := newEnv(t, envOpts{auth: "  throttle: {max: 20}\n"})
	for _, n := range []string{"alice", "bob", "carol"} {
		e.addAccount(n)
	}
	const requests = 100_000
	const networks = 40
	bs := make([]*browser, networks)
	for i := range bs {
		bs[i] = e.browser(netOf("10.30", i))
	}
	for i := 0; i < requests; i++ {
		b := bs[i%networks]
		e.login1(b, &person{name: fmt.Sprintf("n%016x", rand.Uint64())}, "wrong wrong wrong", "")
		if i%20_000 == 0 { // a tick now and then, as the timer would
			e.svc.Tick()
		}
	}
	tb := e.svc.tables
	tb.mu.Lock()
	pairs, names, bucks, flood := len(tb.pair), len(tb.name), len(tb.buck), len(tb.flood)
	over := 0
	for b, n := range tb.pairsOf {
		if n > maxPairRowsPerBucket {
			over++
			t.Errorf("bucket %s has %d pair rows", b, n)
		}
	}
	for b, n := range tb.newNames {
		if n.n > 200 {
			t.Errorf("bucket %s made %d name rows in an hour", b, n.n)
		}
	}
	tb.mu.Unlock()
	if pairs > maxPairRows || names > maxNameRows || bucks > maxBucketRows || flood > maxBucketRows || over > 0 {
		t.Errorf("tables: %d pairs, %d names, %d buckets, %d flood rows", pairs, names, bucks, flood)
	}
	if pairs == 0 || names == 0 {
		t.Errorf("the test measured nothing: %d pairs, %d names", pairs, names)
	}
	if pairs > networks*maxPairRowsPerBucket || names > networks*200 {
		t.Errorf("rows beyond what %d networks may make: %d pairs, %d names", networks, pairs, names)
	}
	e.svc.pmu.Lock()
	pend := len(e.svc.pending)
	e.svc.pmu.Unlock()
	if pend > pendingCap {
		t.Errorf("%d events waiting", pend)
	}
	// the aggregators, fed from far more networks than they keep
	a := newAggregator("login_refused")
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < requests; i++ {
		a.Note(now, fmt.Sprintf("b%d", i), "x", fmt.Sprintf("r%d", i%7))
	}
	if len(a.by) > maxAggBuckets {
		t.Errorf("%d networks in an aggregator", len(a.by))
	}
	if got := len(a.Drain()); got > maxAggBuckets+1 {
		t.Errorf("%d summaries", got)
	}
	// the queue of events
	for i := 0; i < 3*pendingCap; i++ {
		e.svc.queue(audit.Event{Event: "account_locked"})
	}
	e.svc.pmu.Lock()
	pend = len(e.svc.pending)
	e.svc.pmu.Unlock()
	if pend > pendingCap {
		t.Errorf("%d events waiting after a burst", pend)
	}
	// the known networks and the cells did not move: only the three accounts, none of whom signed in
	if e.store.KnownNetwork(netOf("10.30", 1), e.clk.Now()) {
		t.Error("a refusal made a network known")
	}
}

// reopen is a restart after a crash: the old service is dropped (no Close, so no last tick), and the store, the audit log and the
// service are opened again on the same directory.
func (e *env) reopen() *Service {
	e.t.Helper()
	pin := accounts.NewPin(e.dir, e.key)
	lg, err := audit.Open(e.dir+"/audit", audit.Options{Now: e.clk.Now, Pin: pin, Addr: audit.AddrFull})
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(lg.Close)
	st, err := accounts.Open(accounts.Options{StateDir: e.dir, Key: e.key, Log: lg, Pin: pin, Now: e.clk.Now})
	if err != nil {
		e.t.Fatal(err)
	}
	so := e.svc.o
	so.Store, so.Audit = st, lg
	s, err := New(so)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(s.Close)
	return s
}

// A crash between ticks loses at most the failures of the interval, and never invents one.
func TestACrashBetweenTicksLosesAtMostOneInterval(t *testing.T) {
	e := newEnv(t, envOpts{auth: "  throttle: {max: 1000}\n"})
	alice := e.addAccount("alice")
	for i := 0; i < 3; i++ {
		e.login1(e.browser(netOf("10.31", i)), alice, "wrong wrong wrong", "")
	}
	e.svc.Tick() // three failures are in the file now
	for i := 3; i < 5; i++ {
		e.login1(e.browser(netOf("10.31", i)), alice, "wrong wrong wrong", "")
	}
	if got := e.account("alice").ConsecutiveFailures; got != 5 {
		t.Fatalf("before the crash: %d", got)
	}
	s2 := e.reopen() // the old service is dropped here without Close
	got := s2.account("alice").ConsecutiveFailures
	if got < 3 || got > 5 {
		t.Fatalf("after the crash: %d failures, want between the 3 flushed and the 5 made", got)
	}
	if got != 3 {
		t.Fatalf("after the crash: %d; the interval's two failures were never written, so exactly 3 are expected", got)
	}
	// nothing was locked or restricted by a count that was never made
	if st := s2.account("alice").State; st != accounts.StateActive {
		t.Fatalf("state %s", st)
	}
}

// A success zeroes every counter and a later flush does not bring them back, whether or not the failures had reached the file.
func TestSuccessZeroesTheCountersAndAFlushKeepsThemZero(t *testing.T) {
	for _, flushedFirst := range []bool{false, true} {
		e := newEnv(t, envOpts{auth: "  throttle: {max: 1000}\n"})
		alice := e.addAccount("alice")
		for i := 0; i < 3; i++ {
			e.login1(e.browser(netOf("10.32", i)), alice, "wrong wrong wrong", "")
		}
		e.login1(e.browser(netOf("10.32", 4)), alice, goodPassword, "000000") // a wrong code: the second factor's counter
		if flushedFirst {
			e.svc.Tick()
		}
		if a := e.account("alice"); a.ConsecutiveFailures == 0 || a.TOTPFailures == 0 {
			t.Fatalf("flushedFirst=%v: nothing was counted: %+v", flushedFirst, a)
		}
		if r := e.login1(e.browser(netOf("10.32", 5)), alice, goodPassword, e.code(alice)); r.Status != 200 {
			t.Fatalf("%d %s", r.Status, r.Body)
		}
		for i := 0; i < 2; i++ {
			e.svc.Tick()
			a := e.account("alice")
			if a.ConsecutiveFailures != 0 || a.TOTPFailures != 0 || a.PasskeyPathFailures != 0 || a.State != accounts.StateActive {
				t.Fatalf("flushedFirst=%v, tick %d: %+v", flushedFirst, i, a)
			}
		}
		s2 := e.reopen() // what the file holds
		if a := s2.account("alice"); a.ConsecutiveFailures != 0 || a.TOTPFailures != 0 {
			t.Fatalf("flushedFirst=%v: the file holds %d, %d", flushedFirst, a.ConsecutiveFailures, a.TOTPFailures)
		}
	}
}

// Twelve requests with the same right code at once: exactly one gets through, for the sign-in, the re-authentication and the proof of a
// reset (the step of the code is recorded in the write that succeeds, and refused when it is not newer, 8.6).
func TestTOTPReplayUnderConcurrency(t *testing.T) {
	const n = 12
	t.Run("sign-in", func(t *testing.T) {
		e := newEnv(t, envOpts{auth: "  throttle: {max: 1000}\n"})
		alice := e.addAccount("alice")
		code := e.code(alice)
		rs := parallel(n, func(i int) resp { return e.login1(e.browser(netOf("10.33", i)), alice, goodPassword, code) })
		if got := count(rs, 200); got != 1 {
			t.Fatalf("%d of %d concurrent sign-ins with one code got through", got, n)
		}
	})
	t.Run("reauth", func(t *testing.T) {
		e := newEnv(t, envOpts{auth: "  throttle: {max: 1000}\n"})
		alice := e.addAccount("alice")
		b := e.browser(addrA)
		if r := e.login1(b, alice, goodPassword, e.code(alice)); r.Status != 200 {
			t.Fatalf("%d %s", r.Status, r.Body)
		}
		code := e.code(alice)
		var mu sync.Mutex
		rs := parallel(n, func(i int) resp {
			mu.Lock()
			bb := e.browser(addrA)
			for k, v := range b.cookies {
				bb.cookies[k] = v
			}
			mu.Unlock()
			return bb.post("/auth/local/reauth", map[string]string{"password": goodPassword, "code": code})
		})
		if got := count(rs, 200); got != 1 {
			t.Fatalf("%d of %d concurrent re-authentications with one code got through: %v", got, n, statuses(rs))
		}
	})
	t.Run("reset", func(t *testing.T) {
		e := newEnv(t, envOpts{auth: "  throttle: {max: 1000}\n"})
		bob := e.addAccount("bob")
		tok, err := e.store.Reset(accounts.CLI("t"), "bob", accounts.ResetOptions{Scope: accounts.ScopePassword, TTL: 24 * time.Hour}, e.clk.Now())
		if err != nil {
			t.Fatal(err)
		}
		b := e.browser(addrA)
		e.open(b, tok)
		code := e.code(bob)
		rs := parallel(n, func(i int) resp {
			bb := e.browser(addrA)
			bb.cookies = map[string]string{HoldCookie: b.cookies[HoldCookie]}
			return bb.post("/auth/local/setup/finish", map[string]any{"token": tok, "password": newPassword, "proof": map[string]any{"code": code}})
		})
		if got := count(rs, 200); got != 1 {
			t.Fatalf("%d of %d concurrent reset proofs with one code finished: %v", got, n, statuses(rs))
		}
	})
}

func statuses(rs []resp) []int {
	out := make([]int, len(rs))
	for i, r := range rs {
		out[i] = r.Status
	}
	return out
}

// The audit log goes first at the tick, then the store: in the trace of a tick every audit operation comes before the first store one, so
// the store can never hold a transition that the log does not (design 4.3).
func TestTheTickWritesTheAuditLogBeforeTheStore(t *testing.T) {
	e := newEnv(t, envOpts{auth: "  nist_cap: 10\n  throttle: {max: 1000}\n"})
	alice := e.addAccount("alice")
	for i := 0; i < 12; i++ { // a transition is in the interval
		e.login1(e.browser(netOf("10.34", i)), alice, "wrong wrong wrong", "")
	}
	e.trace()
	e.svc.Tick()
	ops := e.trace()
	firstStore, lastAudit := -1, -1
	for i, op := range ops {
		if strings.HasPrefix(op, "store.") && firstStore < 0 {
			firstStore = i
		}
		if strings.HasPrefix(op, "audit.") {
			lastAudit = i
		}
	}
	if firstStore < 0 || lastAudit < 0 || lastAudit > firstStore {
		t.Fatalf("the tick wrote the store before the log was done: %v", ops)
	}
}

// A log that cannot take the batch: the events stay queued, the store is not written, the service is degraded, and the next tick that can
// write puts everything out and clears the latch.
func TestAFailedAuditBatchIsRequeuedAndTheStoreIsNotWritten(t *testing.T) {
	e := newEnv(t, envOpts{auth: "  throttle: {max: 1000}\n"})
	alice := e.addAccount("alice")
	e.clk.Advance(40 * 24 * time.Hour) // the next month's file cannot be made once the directory is read-only
	testutil.SkipOnWindows(t, "a read-only directory does not stop files being created in it on Windows")
	if err := os.Chmod(e.dir+"/audit", 0o500); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.Chmod(e.dir+"/audit", 0o700) })
	e.login1(e.browser(addrA), alice, "wrong wrong wrong", "")
	e.trace()
	e.svc.Tick()
	for _, op := range e.trace() {
		if strings.HasPrefix(op, "store.write") {
			t.Fatal("the store was written although the log refused the batch")
		}
	}
	if !e.svc.degraded.Load() {
		t.Fatal("a failed batch must latch the service")
	}
	e.svc.pmu.Lock()
	queued := len(e.svc.pending)
	e.svc.pmu.Unlock()
	if queued == 0 {
		t.Fatal("the events of the interval were lost with the failed batch")
	}
	os.Chmod(e.dir+"/audit", 0o700)
	e.svc.Tick()
	if e.svc.degraded.Load() {
		t.Fatal("a tick that wrote both must clear the latch")
	}
	found := false
	for _, ev := range e.events("login_refused") {
		found = found || ev.Code == "summary"
	}
	if !found {
		t.Fatal("the summary of the failed interval never reached the log")
	}
}

// More events than the queue holds are counted, and the count is an event of the next batch.
func TestEventsPastTheQueueCapAreCountedAndSaid(t *testing.T) {
	e := newEnv(t, envOpts{})
	for i := 0; i < 3*pendingCap; i++ {
		e.svc.queue(audit.Event{Event: "account_locked", Method: "local"})
	}
	ev := e.events("sign_in_events_dropped")
	if len(ev) != 1 || len(ev[0].Detail) != 1 || ev[0].Detail[0] != fmt.Sprintf("count:%d", 2*pendingCap) {
		t.Fatalf("%+v", ev)
	}
	if got := len(e.events("account_locked")); got != pendingCap {
		t.Fatalf("%d events kept, want %d", got, pendingCap)
	}
	if len(e.events("sign_in_events_dropped")) != 1 {
		t.Fatal("the count is said once")
	}
}

// A batch whose lines are written and fsynced but whose file or directory could not be synced (audit.ErrNotDurable) is not written again:
// the events are not requeued, the store is not written, the service is degraded, and the next tick that works clears the latch.
func TestANotDurableBatchIsNotRequeued(t *testing.T) {
	e := newEnv(t, envOpts{auth: "  throttle: {max: 1000}\n"})
	alice := e.addAccount("alice")
	real := e.svc.recordBatch
	fail := true
	e.svc.recordBatch = func(es []audit.Event) (int64, string, error) {
		seq, month, err := real(es) // the lines are written
		if fail && err == nil {
			err = fmt.Errorf("%w: close failed", audit.ErrNotDurable)
		}
		return seq, month, err
	}
	e.login1(e.browser(addrA), alice, "wrong wrong wrong", "")
	e.trace()
	e.svc.Tick()
	for _, op := range e.trace() {
		if strings.HasPrefix(op, "store.write") {
			t.Fatal("the store was written after a batch that is not durable")
		}
	}
	if !e.svc.degraded.Load() {
		t.Fatal("a batch that is not durable must degrade the service")
	}
	e.svc.pmu.Lock()
	queued := len(e.svc.pending)
	e.svc.pmu.Unlock()
	if queued != 0 {
		t.Fatalf("%d events requeued although their lines are in the log", queued)
	}
	fail = false
	e.svc.Tick()
	if e.svc.degraded.Load() {
		t.Fatal("a tick that wrote both must clear the latch")
	}
	sums := 0
	for _, ev := range e.events("login_refused") {
		if ev.Code == "summary" {
			sums++
		}
	}
	if sums != 1 {
		t.Fatalf("%d summaries of the one refusal: it was written %d times", sums, sums)
	}
}
