package localauth

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// answeredThen runs do (a request on b) in the background and returns when its answer has been sent, which is before the writes it makes
// afterwards; the returned function waits for the request to finish.
func answeredThen(b *browser, do func(b *browser) resp) (r resp, wait func()) {
	answered := make(chan struct{})
	var once sync.Once
	b.onAnswer = func() { once.Do(func() { close(answered) }) }
	done := make(chan resp, 1)
	go func() { done <- do(b) }()
	<-answered
	return resp{}, func() { r = <-done }
}

// No step before an answer shares a lock with any write after an answer (docs/design-local-accounts.md, 8.6, 8.8). A failed attempt on a
// live account writes its counters after its answer, under the writer, the account's write lock and the audit log; a dead end writes nothing.
// If the next request waited for any of them, its time would say whether the previous one was an account. The store here is slowed
// (SlowWrite), so that the write after an answer is long enough to see. A request that waited for that write would take about slow; the
// bound is half of it, which leaves room for a real password hash on a slow shared runner (one took 125 ms on macOS amd64 against an
// earlier bound of 100 ms, while the write it would have waited for was 250 ms).
func TestNoStepBeforeAnAnswerWaitsForAnAfterAnswerWrite(t *testing.T) {
	const slow = 500 * time.Millisecond
	const fast = slow / 2
	for _, sso := range []bool{false, true} {
		auth := "  throttle: {max: 1000}\n"
		if sso {
			auth += "  login: {sso_only: true}\n"
		}
		e := newEnv(t, envOpts{sso: sso, auth: auth, slowWrite: slow})
		alice, bob := e.addAccount("alice"), e.addAccount("bob") // alice is an administrator, bob is not
		type second struct {
			name string
			do   func(b *browser) resp
		}
		seconds := []second{
			{"an unknown name with a code", func(b *browser) resp { return e.login1(b, &person{name: "ghost"}, goodPassword, "123456") }},
			{"the same account, wrong password, with a code", func(b *browser) resp { return e.login1(b, alice, "wrong wrong wrong", "123456") }},
			{"the same account, right password, wrong code", func(b *browser) resp { return e.login1(b, alice, goodPassword, "123456") }},
			{"another account, wrong password, with a code", func(b *browser) resp { return e.login1(b, bob, "wrong wrong wrong", "123456") }},
			{"another account, right password, with a code", func(b *browser) resp { return e.login1(b, bob, goodPassword, "123456") }},
		}
		firsts := []second{
			{"a wrong password on a live account", func(b *browser) resp { return e.login1(b, alice, "wrong wrong wrong", "123456") }},
			{"a wrong code on a live account", func(b *browser) resp { return e.login1(b, alice, goodPassword, "123456") }},
		}
		n := 0
		for _, f := range firsts {
			for _, s := range seconds {
				n++
				// the first answer comes before its write, which now runs for 250 ms in the background
				begin := time.Now()
				_, wait := answeredThen(e.browser(netOf("10.5", n)), f.do)
				if took := time.Since(begin); took > fast {
					t.Fatalf("sso_only=%v, first (%s): the answer itself took %v", sso, f.name, took)
				}
				r2 := s.do(e.browser(netOf("10.6", n)))
				if r2.Elapsed > fast {
					t.Errorf("sso_only=%v: %s, right after %s, waited %v: something before its answer shares a lock with the write after the previous answer", sso, s.name, f.name, r2.Elapsed)
				}
				wait() // the write ends
			}
		}
	}
}

// The same, as a statistic, in the shape of the reviewer's probe: pairs of requests, a first one X and then a second one with a code, and
// the second one's time must not depend on X. X is an unknown name (writes nothing), a wrong password on a real account (writes its
// counters after its answer) or, under sso_only, a non-administrator's right password (writes nothing). The store is slowed by 20 ms, so
// a dependence would show as milliseconds; the bound is a quarter of that.
func TestTheSecondRequestOfAPairDoesNotDependOnTheFirst(t *testing.T) {
	const slow = 20 * time.Millisecond
	for _, sso := range []bool{false, true} {
		auth := "  throttle: {max: 1000}\n"
		if sso {
			auth += "  login: {sso_only: true}\n"
		}
		e := newEnv(t, envOpts{sso: sso, auth: auth, slowWrite: slow})
		var accts []*person
		for i := 0; i < 4; i++ {
			accts = append(accts, e.addAccount(fmt.Sprintf("u%d", i)))
		}
		// u0 is an administrator under the default roles of the harness only for "alice"; the others are not: for sso_only, the first
		// kinds are: unknown; wrong password on a real account; non-administrator's right password
		type kind struct {
			name string
			do   func(b *browser, i int) resp
		}
		kinds := []kind{
			{"unknown name", func(b *browser, i int) resp { return e.login1(b, &person{name: "ghost"}, goodPassword, "") }},
			{"wrong password on a real account", func(b *browser, i int) resp { return e.login1(b, accts[i%4], "wrong wrong wrong", "") }},
		}
		if sso {
			kinds = append(kinds, kind{"non-administrator's right password", func(b *browser, i int) resp { return e.login1(b, accts[i%4], goodPassword, "") }})
		}
		var seq atomic.Int64
		measure := func() []float64 {
			// 160 pairs of each kind, the kinds rotating, so that nothing drifts with the order
			t2 := make([][]float64, len(kinds))
			for i := 0; i < 160; i++ {
				for k := range kinds {
					k = (k + i) % len(kinds)
					s := int(seq.Add(1))
					_, wait := answeredThen(e.browser(netOf("10.7", s)), func(b *browser) resp { return kinds[k].do(b, s) })
					r2 := e.login1(e.browser(netOf("10.8", s)), &person{name: "ghost2"}, goodPassword, "123456") // the second request carries a code
					t2[k] = append(t2[k], float64(r2.Elapsed))
					wait() // the write of the first ends before the next pair
				}
			}
			out := make([]float64, len(kinds))
			for k := range kinds {
				out[k] = median(t2[k])
			}
			return out
		}
		var worst string
		ok := false
		for attempt := 0; attempt < 3 && !ok; attempt++ {
			m := measure()
			ok, worst = true, ""
			for k := 1; k < len(kinds); k++ {
				if d := m[k] - m[0]; d > float64(slow)/4 || d < -float64(slow)/4 {
					ok, worst = false, fmt.Sprintf("sso_only=%v: after %s the second request takes %.3fms, after %s %.3fms", sso, kinds[k].name, m[k]/1e6, kinds[0].name, m[0]/1e6)
				}
			}
			t.Logf("sso_only=%v, attempt %d: medians of the second request after each first one: %v ms", sso, attempt+1, fmtMs(m))
		}
		if !ok {
			t.Errorf("the second request depends on the first in every one of three attempts: %s", worst)
		}
	}
}

func fmtMs(x []float64) []string {
	out := make([]string, len(x))
	for i, v := range x {
		out[i] = fmt.Sprintf("%.3f", v/1e6)
	}
	return out
}

// The used step of a code is checked against the committed state before the answer and recorded, atomically, in the success write: of
// many sign-ins that carry the same right code at once, exactly one gets in, and the rest are refused like a wrong code (and counted as
// one).
func TestTheSameCodeAtOnceSignsInOnce(t *testing.T) {
	e := newEnv(t, envOpts{auth: "  throttle: {max: 1000}\n"})
	alice := e.addAccount("alice")
	code := e.code(alice)
	var wg sync.WaitGroup
	var ok, refused atomic.Int64
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := e.browser(netOf("10.9", i)).post("/auth/local/login", map[string]string{"username": "alice", "password": goodPassword, "code": code})
			switch {
			case r.Status == 200:
				ok.Add(1)
			case r.Status == 401 && r.code() == "sign_in_failed":
				refused.Add(1)
			default:
				t.Errorf("%d %s", r.Status, r.Body)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 || refused.Load() != 11 {
		t.Fatalf("%d signed in and %d were refused", ok.Load(), refused.Load())
	}
	// the step is used for good: a later sign-in with it is refused too
	if r := e.login1(e.browser(addrB), alice, goodPassword, code); r.Status != 401 {
		t.Fatalf("a used step must stay used: %d %s", r.Status, r.Body)
	}
}
