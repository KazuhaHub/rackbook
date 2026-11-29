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

type phaseData struct {
	name       string
	a, b, cand []float64 // two halves of the baseline population, and the one under test (nanoseconds)
}

var timingPhases = []struct {
	name string
	load bool
}{{"quiet", false}, {"under load", true}, {"quiet right after the load", false}}

// measurePhases runs the three phases. run(kind, seq) sends one request of the population kind (0 and 1 are the baseline, 2 the candidate)
// and returns its elapsed time; seq is unique and says which network it comes from. attack(seq) is one request of the load, from a network of
// its own. In every phase the three populations are interleaved in random order and run by more workers than there are hashing slots.
func measurePhases(n, workers, attackers int, before func(), run func(kind, seq int) float64, attack func(seq int)) []phaseData {
	var seq atomic.Int64
	var out []phaseData
	for pi, ph := range timingPhases {
		if before != nil {
			before()
		}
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
						attack(int(seq.Add(1)))
					}
				}()
			}
			time.Sleep(200 * time.Millisecond) // the load is at full strength when the first sample is taken
		}
		type job struct{ kind int }
		var jobs []job
		for k := 0; k < 3; k++ {
			for i := 0; i < n; i++ {
				jobs = append(jobs, job{k})
			}
		}
		rand.New(rand.NewPCG(uint64(7+pi), 11)).Shuffle(len(jobs), func(i, j int) { jobs[i], jobs[j] = jobs[j], jobs[i] })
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
					d := run(j.kind, int(seq.Add(1)))
					mu.Lock()
					got[j.kind] = append(got[j.kind], d)
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		close(stop)
		load.Wait() // the next phase starts the moment the load has ended
		out = append(out, phaseData{name: ph.name, a: got[0], b: got[1], cand: got[2]})
	}
	return out
}

// netOf is a network of its own for a sequence number (the throttle and the quotas are not in play).
func netOf(prefix string, seq int) string {
	return fmt.Sprintf("%s.%d.%d", prefix, (seq/250)%250, seq%250+1)
}

// timingEnv is an environment with real accounts, enough of them that none fails more than 80 times (one that fails a hundred times is
// restricted (8.4), and is then answered like a name that is none, which would make the "real" population dead ends too).
func timingEnv(t *testing.T, realRequests int) (*env, []*person) {
	e := newEnv(t, envOpts{auth: "  throttle: {max: 1000}\n", mutate: func(o *Options) {
		o.Sleep = time.Sleep
		o.Hasher = accounts.NewHasherCost(accounts.NewSlots(3, 30*time.Second), 4096, 2, 1)
	}})
	var accts []*person
	for i := 0; i < realRequests/80+2; i++ {
		accts = append(accts, e.addAccount(fmt.Sprintf("acct%d", i)))
	}
	return e, accts
}

// unknownVsWrongPassword runs the three phases of the main comparison: a wrong password on a real account against an unknown name.
func unknownVsWrongPassword(t *testing.T, n, workers, attackers int) []phaseData {
	e, accts := timingEnv(t, 3*2*n)
	before := e.svc.hashed.Load()
	var sent atomic.Int64
	run := func(kind, seq int) float64 {
		sent.Add(1)
		b := e.browser(netOf("10.1", seq))
		who := accts[seq%len(accts)]
		if kind == 2 {
			who = &person{name: "ghost"}
		}
		return float64(e.login1(b, who, "wrong wrong wrong", "").Elapsed)
	}
	attack := func(seq int) {
		sent.Add(1)
		e.login1(e.browser(netOf("10.2", seq)), &person{name: fmt.Sprintf("attacker%d", seq)}, "x", "")
	}
	out := measurePhases(n, workers, attackers, nil, run, attack)
	// every request, real or not, hashed exactly once
	if got := e.svc.hashed.Load() - before; got != uint64(sent.Load()) {
		t.Fatalf("%d hashes for %d attempts", got, sent.Load())
	}
	return out
}

// ssoOnlyRefusals runs the three phases of the sso_only comparison: a non-administrator's right password with a wrong code against an
// administrator's right password with a wrong code. Both are refused with the same 403, and both do the same real work (8.8).
func ssoOnlyRefusals(t *testing.T, n, workers, attackers int) []phaseData {
	perPhase := (2*n)/15 + 2 // an administrator's wrong codes are limited to 20 a day (the limit's own path is another test), so each phase has administrators of its own
	admins := 3 * perPhase
	var roles string
	for i := 0; i < admins; i++ {
		roles += fmt.Sprintf("%q, ", fmt.Sprintf("local:adm%d", i))
	}
	e := newEnv(t, envOpts{sso: true, noRoles: true, auth: "  login: {sso_only: true}\n  throttle: {max: 1000}\n  twofa_limits: {totp_per_day: 20}\n  roles:\n    admin: [" + roles + "\"root@example.com\"]\n    viewer: [\"local:*\"]\n", mutate: func(o *Options) {
		o.Sleep = time.Sleep
		o.Hasher = accounts.NewHasherCost(accounts.NewSlots(3, 30*time.Second), 4096, 2, 1)
	}})
	var adm []*person
	for i := 0; i < admins; i++ {
		adm = append(adm, e.addAccount(fmt.Sprintf("adm%d", i)))
	}
	// the non-administrators are spread over accounts too, as the administrators are: many requests at one account queue behind its own
	// lock, which would be a difference of the test and not of the code
	var users []*person
	for i := 0; i < 40; i++ {
		users = append(users, e.addAccount(fmt.Sprintf("usr%d", i)))
	}
	if !e.svc.isAdmin("adm0") || e.svc.isAdmin("usr0") || !e.svc.ssoOnly(e.svc.settings()) {
		t.Fatal("the setup is wrong: adm0 must be an administrator, bob not, and sso_only in force")
	}
	// codes that are never right: the code of a step long past
	wrong := func(p *person) string { return accounts.TOTPCode(p.secret, accounts.TOTPStep(e.clk.Now())-1000) }
	var phase atomic.Int64
	phase.Store(-1)
	var bad atomic.Int64
	run := func(kind, seq int) float64 {
		b := e.browser(netOf("10.3", seq))
		who := users[seq%len(users)]
		if kind != 2 {
			who = adm[int(phase.Load())*perPhase+seq%perPhase]
		}
		r := e.login1(b, who, goodPassword, wrong(who))
		if r.Status != 403 || r.code() != "sso_required" {
			bad.Add(1)
		}
		return float64(r.Elapsed)
	}
	attack := func(seq int) {
		e.login1(e.browser(netOf("10.4", seq)), &person{name: fmt.Sprintf("attacker%d", seq)}, "x", "000000")
	}
	out := measurePhases(n, workers, attackers, func() { phase.Add(1) }, run, attack)
	if bad.Load() != 0 {
		t.Fatalf("%d requests were not refused with 403 sso_required", bad.Load())
	}
	return out
}

func shiftBy(x []float64, by float64) []float64 {
	out := make([]float64, len(x))
	for i, v := range x {
		out[i] = v - by
	}
	return out
}

// report logs the numbers of every phase and checks the strict claim: the median not shifted within max(3%, 0.5 ms, twice the baseline
// halves' own difference), and the shape (location taken out) within the baseline plus 0.05.
func report(t *testing.T, label string, ps []phaseData, strict bool) {
	t.Helper()
	for _, p := range ps {
		pooled := append(append([]float64(nil), p.a...), p.b...)
		mr, mc := median(pooled), median(p.cand)
		// the claim cannot be finer than the measurement: the baseline's own two halves differ by some amount, and a difference of the
		// candidate beyond twice that (and beyond 3% or 0.5 ms) is not noise
		bound := math.Max(math.Max(0.03*mr, 0.5e6), 2*math.Abs(median(p.a)-median(p.b)))
		dBase := ks(shiftBy(p.a, median(p.a)), shiftBy(p.b, median(p.b)))
		dCand := ks(shiftBy(p.cand, mc), shiftBy(pooled, mr))
		t.Logf("%s, %s: baseline median %.3fms (%.3f and %.3f), candidate %.3fms, difference %+.3fms (%+.1f%%), bound %.3fms; shape: baseline D = %.3f, candidate D = %.3f",
			label, p.name, mr/1e6, median(p.a)/1e6, median(p.b)/1e6, mc/1e6, (mc-mr)/1e6, (mc-mr)/mr*100, bound/1e6, dBase, dCand)
		if !strict {
			if mc < mr/2 || mc > mr*2 {
				t.Errorf("%s, %s: the candidate takes %.3fms, the baseline %.3fms: not of the same order", label, p.name, mc/1e6, mr/1e6)
			}
			continue
		}
		if math.Abs(mr-mc) > bound {
			t.Errorf("%s, %s: the medians are %.3fms apart (%.3fms and %.3fms): more than %.3fms", label, p.name, math.Abs(mr-mc)/1e6, mr/1e6, mc/1e6, bound/1e6)
		}
		if dCand > dBase+0.05 {
			t.Errorf("%s, %s: the shape differs: D = %.3f against a baseline of %.3f (margin 0.05)", label, p.name, dCand, dBase)
		}
	}
}
