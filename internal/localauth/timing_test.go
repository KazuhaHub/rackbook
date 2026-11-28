package localauth

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"math/rand/v2"

	"github.com/kazuhahub/rackbook/internal/accounts"
)

// The timing of the sleepers (docs/design-local-accounts.md, 8.6). Past the dummy-hash budget an unknown name is answered after sleeping, not
// hashing. What is guaranteed is that the answer's time is a real check's: its own wait for a slot plus a service time drawn from the ring of
// recent real checks (what a real check took from the end of its body to its answer, less its wait for a slot).
//
// timingRun is the measurement, shared by the strict test (timing_strict_test.go, without the race detector) and the light one
// (timing_light_test.go, with it): three populations, two of real wrong-password checks and one of sleepers, interleaved in random order and
// run by more workers than there are hashing slots (so the wait for a slot is in every sample).
type timingRun struct {
	e                   *env
	realA, realB, ghost []float64
}

// newTimingEnv makes the environment for a run of n requests per population: enough accounts that none fails more than 80 times.
func newTimingEnv(t *testing.T, n int) (*env, []*person) {
	e := newEnv(t, envOpts{auth: "  throttle: {max: 1000}\n", mutate: func(o *Options) {
		o.Sleep = time.Sleep
		o.Hasher = accounts.NewHasherCost(accounts.NewSlots(3, 30*time.Second), 4096, 2, 1)
	}})
	// the real checks are spread over accounts: one account that fails a hundred times is restricted (8.4) and is then answered like a name
	// that is none, which would make the "real" population sleepers too
	var accts []*person
	for i := 0; i < (2*n+150)/80+1; i++ {
		accts = append(accts, e.addAccount(fmt.Sprintf("acct%d", i)))
	}
	e.svc.sample = &sample{}
	e.svc.e2e = &sample{perBucket: ringPerBucket}
	for i := 0; i < 64; i++ { // the hash-only sample, from real runs of this hasher
		d, err := e.svc.hasher.DummyTimed(t.Context(), accounts.ClassNormal, "x")
		if err != nil {
			t.Fatal(err)
		}
		e.svc.sample.Add(d, fmt.Sprintf("seed%d", i), "")
	}
	e.svc.calibrateRing(t.Context())      // the ring, as a start fills it (calibrateRing is what runs then)
	for i := 0; i < dummyPerMinute; i++ { // the budget of this minute is spent for the whole server
		e.svc.budget.Take(fmt.Sprintf("x%d", i))
	}
	return e, accts
}

func measureTiming(t *testing.T, n int) timingRun {
	e, accts := newTimingEnv(t, n)
	const workers = 6 // twice the hashing slots: requests queue, as they do under load
	run := func(kind, i int) float64 {
		b := e.browser(fmt.Sprintf("10.%d.%d.%d", kind+1, i/200, i%200+1)) // a network of its own for each request: no quota is in play
		who := accts[(i+kind)%len(accts)]
		if kind == 2 {
			who = &person{name: "ghost"}
		}
		return float64(e.login1(b, who, "wrong wrong wrong", "").Elapsed)
	}
	// the ring is filled as on a server that has been up a while, under the concurrency of the measurement
	var warm sync.WaitGroup
	for w := 0; w < workers; w++ {
		warm.Add(1)
		go func() {
			defer warm.Done()
			for i := 0; i < 24; i++ {
				run(0, 900+w*24+i)
			}
		}()
	}
	warm.Wait()
	type job struct{ kind, i int }
	var jobs []job
	for k := 0; k < 3; k++ { // 0 and 1: real checks, 2: sleepers
		for i := 0; i < n; i++ {
			jobs = append(jobs, job{k, i})
		}
	}
	rand.New(rand.NewPCG(7, 11)).Shuffle(len(jobs), func(i, j int) { jobs[i], jobs[j] = jobs[j], jobs[i] })
	var mu sync.Mutex
	var got [3][]float64
	next := 0
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				mu.Lock()
				if next >= len(jobs) {
					mu.Unlock()
					return
				}
				j := jobs[next]
				next++
				mu.Unlock()
				d := run(j.kind, j.i)
				mu.Lock()
				got[j.kind] = append(got[j.kind], d)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return timingRun{e: e, realA: got[0], realB: got[1], ghost: got[2]}
}

func (r timingRun) pooled() []float64 { return append(append([]float64(nil), r.realA...), r.realB...) }

// postSlow is a POST whose body takes delay to arrive: a client that sends it slowly.
func (b *browser) postSlow(path string, body any, delay time.Duration) resp {
	b.e.t.Helper()
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", path, &slowBody{r: bytes.NewReader(raw), delay: delay})
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = b.addr + ":4000"
	w := &timedRecorder{ResponseRecorder: httptest.NewRecorder()}
	start := time.Now()
	b.e.mux.ServeHTTP(w, r)
	return resp{Status: w.Code, Body: w.Body.String(), Header: w.Header(), Elapsed: time.Since(start)}
}

// slowBody makes the first read wait.
type slowBody struct {
	r     io.Reader
	delay time.Duration
	once  sync.Once
}

func (s *slowBody) Read(p []byte) (int, error) {
	s.once.Do(func() { time.Sleep(s.delay) })
	return s.r.Read(p)
}

func medianOf(x []time.Duration) time.Duration {
	f := make([]float64, len(x))
	for i, d := range x {
		f[i] = float64(d)
	}
	return time.Duration(median(f))
}

// A client that sends its body slowly must not teach the sleepers to be slow. The clock starts when the body has been read, for real
// checks and sleepers alike, so a body that takes 300 ms is in no sample; and what is recorded is capped and limited per network besides.
func TestSlowBodiesDoNotPoisonTheSleepers(t *testing.T) {
	e, accts := newTimingEnv(t, 40)
	ghost := func(i int) time.Duration {
		return e.login1(e.browser(fmt.Sprintf("10.9.%d.%d", i/200, i%200+1)), &person{name: "ghost"}, "wrong wrong wrong", "").Elapsed
	}
	var before []time.Duration
	for i := 0; i < 30; i++ {
		before = append(before, ghost(i))
	}
	normal := medianOf(before)

	// forty networks (so that no network's share of the ring is what protects) send real wrong-password checks whose bodies take 150 ms
	const delay = 150 * time.Millisecond
	ringBefore := e.svc.e2e.Median()
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			time.Sleep(time.Duration(i) * delay / 3) // about three in flight at a time (the hashing slots), their bodies arriving one by one
			e.browser(fmt.Sprintf("198.51.100.%d", i+1)).postSlow("/auth/local/login", map[string]string{"username": accts[i%len(accts)].name, "password": "wrong wrong wrong", "code": "000000"}, delay)
		}()
	}
	wg.Wait()

	var after []time.Duration
	for i := 0; i < 30; i++ {
		after = append(after, ghost(100+i))
	}
	poisoned := medianOf(after)
	t.Logf("a sleeper's median: %v before, %v after 40 requests with 150 ms bodies", normal, poisoned)
	if poisoned > 3*normal+20*time.Millisecond || poisoned > delay/2 {
		t.Fatalf("the sleepers wait %v after slow bodies, against %v before: the ring was poisoned", poisoned, normal)
	}
	// what these checks put into the ring is what the server did for them (the same as any real check), not what the client took
	if raceDetector {
		return // under the race detector a check's service time is several times its normal and uneven: the sleepers' own bound above is what is claimed
	}
	var slow []time.Duration
	for _, en := range e.svc.e2e.entries {
		if len(en.bucket) > 11 && en.bucket[:11] == "198.51.100." {
			slow = append(slow, en.d)
		}
	}
	if len(slow) == 0 {
		t.Fatal("the slow-body checks left nothing in the ring: the test measures nothing")
	}
	if m := medianOf(slow); m > ringBefore*3/2+2*time.Millisecond {
		t.Fatalf("the slow-body checks were recorded at a median of %v, a normal check at %v", m, ringBefore)
	}
	// the slow body itself was not timed: no entry is anywhere near it
	for _, en := range e.svc.e2e.entries {
		if en.d >= delay/2 {
			t.Fatalf("an entry of %v is in the ring", en.d)
		}
	}
}

func TestServiceRingIsClampedAndLimitedPerNetwork(t *testing.T) {
	e, _ := newTimingEnv(t, 1)
	med := e.svc.sample.Median()
	if med <= 0 {
		t.Fatal("no hash-only sample")
	}
	e.svc.e2e = &sample{perBucket: ringPerBucket}
	for i := 0; i < 20; i++ {
		e.svc.recordService(time.Hour, 0, "198.51.100.1", fmt.Sprintf("a%d", i)) // far above anything a check takes
	}
	for _, en := range e.svc.e2e.entries {
		if en.d > serviceCap*med {
			t.Fatalf("an entry of %v is above %d x the hash-only median %v", en.d, serviceCap, med)
		}
	}
	if n := e.svc.e2e.Len(); n != ringPerBucket {
		t.Fatalf("20 entries from one network leave %d in the ring, want its share %d", n, ringPerBucket)
	}
	// the oldest of the same network goes first
	for i := 0; i < 4; i++ {
		e.svc.recordService(time.Duration(i+1)*time.Microsecond, 0, "198.51.100.2", "x")
	}
	for i := 0; i < ringPerBucket; i++ {
		e.svc.recordService(time.Duration(100+i)*time.Microsecond, 0, "198.51.100.2", fmt.Sprintf("y%d", i))
	}
	for _, en := range e.svc.e2e.entries {
		if en.bucket == "198.51.100.2" && en.d < 100*time.Microsecond {
			t.Fatalf("an older entry of the network stayed: %v", en.d)
		}
	}
	// other networks have their own share
	e.svc.recordService(time.Millisecond, 0, "198.51.100.3", "z")
	if e.svc.e2e.Len() != 2*ringPerBucket+1 {
		t.Fatalf("%d", e.svc.e2e.Len())
	}
}

// The ring is filled by internal end-to-end checks before local sign-in opens, and those leave nothing else behind.
func TestRingIsCalibratedAtStart(t *testing.T) {
	e := newEnv(t, envOpts{mutate: func(o *Options) {
		o.SkipCalibration = false
		o.Hasher = accounts.NewHasherCost(accounts.NewSlots(3, 30*time.Second), 4096, 2, 1)
	}})
	deadline := time.Now().Add(30 * time.Second)
	for !e.svc.calibrated.Load() {
		if time.Now().After(deadline) {
			t.Fatal("the calibration did not finish")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !e.svc.e2e.Ready() || e.svc.e2e.Len() < ringCalibrationRuns {
		t.Fatalf("the ring holds %d entries after the start", e.svc.e2e.Len())
	}
	med, hash := e.svc.e2e.Median(), e.svc.sample.Median()
	if med <= 0 || med > serviceCap*hash {
		t.Fatalf("a calibrated service time of %v against a hash of %v", med, hash)
	}
	// the dummy checks were counted nowhere: no audit line, no table row left
	for _, ev := range []string{"login_refused", "login", "account_locked"} {
		if len(e.events(ev)) != 0 {
			t.Fatalf("calibration wrote %s", ev)
		}
	}
	for b, row := range e.svc.tables.buck {
		if row.fails != 0 {
			t.Fatalf("calibration left %d failures in the table of %s", row.fails, b)
		}
	}
	// and while it was not finished the endpoints were closed with a retry, never open without a ring
	e2 := newEnv(t, envOpts{mutate: func(o *Options) { o.SkipCalibration = false }})
	e2.svc.calibrated.Store(false)
	r := e2.browser(addrA).post("/auth/local/login", map[string]string{"username": "x", "password": "y"})
	if r.Status != 503 || r.code() != "busy" || r.Header.Get("Retry-After") == "" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
}
