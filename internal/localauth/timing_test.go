package localauth

import (
	"fmt"
	"math"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/accounts"
)

// The timing of a name that cannot sign in (docs/design-local-accounts.md, 8.6 and 8.8). Nothing imitates timing: such a name is answered
// after a real argon2id run, in the same slot and with the same parameters as a real check, so that load cannot separate the two. These
// tests measure it in three phases, in each of which the two must not be told apart: quiet, under a concurrent load from many networks that
// an attacker shapes, and quiet again right after the load.
//
// The measurement is PAIRED: each job sends a candidate request and a baseline request one after the other from the same worker, in
// alternating order, so that both meet the same load; the statistic is the median of the paired differences (candidate minus baseline). The
// bound is fixed, never widened by the data: 3% of the baseline median or 0.5 ms, whichever is larger. A phase that fails is measured again,
// up to three times, and the test fails only if every attempt fails: a leak of the size the bound guards against shows in every attempt, a
// burst of load from outside does not.

type phaseData struct {
	name             string
	base, cand, diff []float64 // nanoseconds
	baseA, baseB     []float64 // the baseline, in two halves, for the shape
}

var timingPhases = []struct {
	name string
	load bool
}{{"quiet", false}, {"under load", true}, {"quiet right after the load", false}}

// scenario is what a three-phase comparison measures. run(kind, seq) sends one request of the population kind (0 baseline, 1 candidate) and
// returns its elapsed time; seq is unique and says which network it comes from. attack(seq) is one request of the load, from a network of
// its own. prepare is called before every attempt of every phase (a scenario may need fresh accounts); check runs when all is done.
type scenario struct {
	run     func(kind, seq int) float64
	attack  func(seq int)
	prepare func(phase, attempt int)
	check   func()
}

// measurePhase runs n pairs, with the load on when the phase has one.
func measurePhase(ph struct {
	name string
	load bool
}, n, workers, attackers int, seq *atomic.Int64, sc scenario, salt uint64) phaseData {
	stop := make(chan struct{})
	var load sync.WaitGroup
	if ph.load {
		for k := 0; k < attackers; k++ {
			load.Add(1)
			go func() {
				defer load.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					sc.attack(int(seq.Add(1)))
				}
			}()
		}
		time.Sleep(200 * time.Millisecond) // the load is at full strength when the first sample is taken
	}
	order := make([]int, n)
	for i := range order {
		order[i] = i
	}
	rand.New(rand.NewPCG(salt, 11)).Shuffle(n, func(i, j int) { order[i], order[j] = order[j], order[i] })
	var mu sync.Mutex
	pd := phaseData{name: ph.name}
	next := 0
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				mu.Lock()
				if next >= n {
					mu.Unlock()
					return
				}
				i := order[next]
				next++
				mu.Unlock()
				var b, c float64
				if i%2 == 0 { // the order alternates, so neither population is always the one that meets the other's leftovers
					c = sc.run(1, int(seq.Add(1)))
					b = sc.run(0, int(seq.Add(1)))
				} else {
					b = sc.run(0, int(seq.Add(1)))
					c = sc.run(1, int(seq.Add(1)))
				}
				mu.Lock()
				pd.base, pd.cand, pd.diff = append(pd.base, b), append(pd.cand, c), append(pd.diff, c-b)
				if (i/2)%2 == 0 {
					pd.baseA = append(pd.baseA, b)
				} else {
					pd.baseB = append(pd.baseB, b)
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	close(stop)
	load.Wait() // the next phase starts the moment the load has ended
	return pd
}

func shiftBy(x []float64, by float64) []float64 {
	out := make([]float64, len(x))
	for i, v := range x {
		out[i] = v - by
	}
	return out
}

// judge returns what is wrong with a phase. The strict claim: the median of the paired differences within max(3%, 0.5 ms) of the baseline
// median, and the shape (location taken out) within the baseline's own two halves plus 0.05. The light claim (under the race detector): the
// same order of magnitude.
func judge(p phaseData, strict bool) (problems []string, line string) {
	mb, mc, md := median(p.base), median(p.cand), median(p.diff)
	bound := math.Max(0.03*mb, 0.5e6)
	dBase := ks(shiftBy(p.baseA, median(p.baseA)), shiftBy(p.baseB, median(p.baseB)))
	dCand := ks(shiftBy(p.cand, mc), shiftBy(p.base, mb))
	line = fmt.Sprintf("%s: baseline median %.3fms, candidate %.3fms, median of the paired differences %+.3fms (%+.1f%%), bound %.3fms; shape: baseline halves D = %.3f, candidate D = %.3f (%d pairs)",
		p.name, mb/1e6, mc/1e6, md/1e6, md/mb*100, bound/1e6, dBase, dCand, len(p.diff))
	if !strict {
		if mc < mb/2 || mc > mb*2 {
			problems = append(problems, "the candidate and the baseline are not of the same order")
		}
		return
	}
	if math.Abs(md) > bound {
		problems = append(problems, fmt.Sprintf("the median paired difference is %+.3fms: more than %.3fms", md/1e6, bound/1e6))
	}
	if dCand > dBase+0.05 {
		problems = append(problems, fmt.Sprintf("the shape differs: D = %.3f against a baseline of %.3f (margin 0.05)", dCand, dBase))
	}
	return
}

// runThreePhases measures the scenario in the three phases, each up to three times (see above), and reports every attempt.
func runThreePhases(t *testing.T, label string, sc scenario, n, workers, attackers int, strict bool) {
	t.Helper()
	var seq atomic.Int64
	for pi, ph := range timingPhases {
		var last []string
		passed := false
		for attempt := 0; attempt < 3 && !passed; attempt++ {
			if sc.prepare != nil {
				sc.prepare(pi, attempt)
			}
			pd := measurePhase(ph, n, workers, attackers, &seq, sc, uint64(7+pi*3+attempt))
			problems, line := judge(pd, strict)
			t.Logf("%s, %s (attempt %d)", label, line, attempt+1)
			if len(problems) == 0 {
				passed = true
			}
			last = problems
		}
		if !passed {
			t.Errorf("%s, %s: failed in every one of three attempts: %v", label, ph.name, last)
		}
	}
	if sc.check != nil {
		sc.check()
	}
}

// netOf is a network of its own for a sequence number (the throttle and the quotas are not in play).
func netOf(prefix string, seq int) string {
	return fmt.Sprintf("%s.%d.%d", prefix, (seq/250)%250, seq%250+1)
}

// unknownVsWrongPassword is the scenario of the main comparison: a wrong password on a real account (baseline) against an unknown name.
func unknownVsWrongPassword(t *testing.T, requests int) scenario {
	e := newEnv(t, envOpts{auth: "  throttle: {max: 1000}\n", mutate: func(o *Options) {
		o.Sleep = time.Sleep
		o.Hasher = accounts.NewHasherCost(accounts.NewSlots(3, 30*time.Second), 4096, 2, 1)
	}})
	// spread over accounts, none failing more than 80 times (one that fails a hundred times is restricted (8.4) and is then answered like
	// a name that is none, which would make the baseline a dead end too)
	var accts []*person
	for i := 0; i < requests/80+2; i++ {
		accts = append(accts, e.addAccount(fmt.Sprintf("acct%d", i)))
	}
	before := e.svc.hashed.Load()
	var sent atomic.Int64
	return scenario{
		run: func(kind, seq int) float64 {
			sent.Add(1)
			who := accts[seq%len(accts)]
			if kind == 1 {
				who = &person{name: "ghost"}
			}
			return float64(e.login1(e.browser(netOf("10.1", seq)), who, "wrong wrong wrong", "").Elapsed)
		},
		attack: func(seq int) {
			sent.Add(1)
			e.login1(e.browser(netOf("10.2", seq)), &person{name: fmt.Sprintf("attacker%d", seq)}, "x", "")
		},
		check: func() {
			// every request, real or not, hashed exactly once
			if got := e.svc.hashed.Load() - before; got != uint64(sent.Load()) {
				t.Fatalf("%d hashes for %d attempts", got, sent.Load())
			}
		},
	}
}

// ssoOnlyRefusals is the scenario of the sso_only comparison: an administrator's right password with a wrong code (baseline) against a
// non-administrator's right password with a wrong code. Both are refused with the same 403, and both do the same real work (8.8).
func ssoOnlyRefusals(t *testing.T, pairs int) scenario {
	perAttempt := pairs/15 + 2 // an administrator's wrong codes are limited to 20 a day: each attempt of each phase has administrators of its own
	total := 3 * 3 * perAttempt
	var roles string
	for i := 0; i < total; i++ {
		roles += fmt.Sprintf("%q, ", fmt.Sprintf("local:adm%d", i))
	}
	e := newEnv(t, envOpts{sso: true, noRoles: true, auth: "  login: {sso_only: true}\n  throttle: {max: 1000}\n  twofa_limits: {totp_per_day: 20}\n  roles:\n    admin: [" + roles + "\"root@example.com\"]\n    viewer: [\"local:*\"]\n", mutate: func(o *Options) {
		o.Sleep = time.Sleep
		o.Hasher = accounts.NewHasherCost(accounts.NewSlots(3, 30*time.Second), 4096, 2, 1)
	}})
	// the non-administrators are spread over accounts too, as the administrators are: many requests at one account queue behind its own
	// lock, which would be a difference of the test and not of the code
	var users []*person
	for i := 0; i < 40; i++ {
		users = append(users, e.addAccount(fmt.Sprintf("usr%d", i)))
	}
	var adm []*person // made as the attempts need them (an account costs a few writes)
	made := func(upTo int) {
		for len(adm) < upTo {
			adm = append(adm, e.addAccount(fmt.Sprintf("adm%d", len(adm))))
		}
	}
	made(1)
	if !e.svc.isAdmin("adm0") || e.svc.isAdmin("usr0") || !e.svc.ssoOnly(e.svc.settings()) {
		t.Fatal("the setup is wrong: adm0 must be an administrator, usr0 not, and sso_only in force")
	}
	wrong := func(p *person) string { return accounts.TOTPCode(p.secret, accounts.TOTPStep(e.clk.Now())-1000) } // a step long past: never right
	var bad, slot atomic.Int64
	slot.Store(int64(-perAttempt))
	return scenario{
		prepare: func(phase, attempt int) {
			slot.Add(int64(perAttempt))
			made(int(slot.Load()) + perAttempt)
		},
		run: func(kind, seq int) float64 {
			who := adm[int(slot.Load())+seq%perAttempt]
			if kind == 1 {
				who = users[seq%len(users)]
			}
			r := e.login1(e.browser(netOf("10.3", seq)), who, goodPassword, wrong(who))
			if r.Status != 403 || r.code() != "sso_required" {
				bad.Add(1)
			}
			return float64(r.Elapsed)
		},
		attack: func(seq int) {
			e.login1(e.browser(netOf("10.4", seq)), &person{name: fmt.Sprintf("attacker%d", seq)}, "x", "000000")
		},
		check: func() {
			if bad.Load() != 0 {
				t.Fatalf("%d requests were not refused with 403 sso_required", bad.Load())
			}
		},
	}
}
