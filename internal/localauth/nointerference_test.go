package localauth

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/accounts"
)

// The Non-interference rule (docs/design-local-accounts.md, 8.8): for requests that differ only in the typed name, every shared-resource
// operation is the same in kind and number, before the answer, after it and at the later ticks; a refusal does no I/O at all. The
// operations are what the audit log and the account store report through their Meter (lock, append, fsync, write, rename ...).

// refusals sends the same shapes of refusal with names chosen by pick: wrong passwords, a right password with a wrong code, and a
// password and code for a name that cannot sign in.
func refusals(e *env, names []*person, bucket int) {
	for i, p := range names {
		b := e.browser(netOf("10.9", bucket*10+i))
		e.login1(b, p, "wrong wrong wrong", "")
		e.login1(b, p, "wrong wrong wrong", "123456")
		e.login1(b, p, goodPassword, "123456")
		e.login1(b, p, goodPassword, "")
	}
}

func TestRefusalsDoNoIO(t *testing.T) {
	for _, sso := range []bool{false, true} {
		auth := "  throttle: {max: 1000}\n"
		if sso {
			auth += "  login: {sso_only: true}\n"
		}
		e := newEnv(t, envOpts{sso: sso, auth: auth})
		alice, bob := e.addAccount("alice"), e.addAccount("bob")
		e.trace()
		refusals(e, []*person{{name: "ghost"}, alice, bob, {name: "nobody"}}, 1)
		if got := e.trace(); len(got) != 0 {
			t.Errorf("sso_only=%v: refusals did I/O before the tick: %v", sso, got)
		}
	}
}

// TestTraceDoesNotSayWhichNamesExist runs the same refusals once for names that exist and once for names that do not (each in its own
// service), through the tick and a second, idle tick, and compares the whole trace of operations.
func TestTraceDoesNotSayWhichNamesExist(t *testing.T) {
	for _, sso := range []bool{false, true} {
		auth := "  throttle: {max: 1000}\n"
		if sso {
			auth += "  login: {sso_only: true}\n"
		}
		run := func(live bool) string {
			e := newEnv(t, envOpts{sso: sso, auth: auth})
			var names []*person
			if live {
				names = []*person{e.addAccount("alice"), e.addAccount("bob"), e.addAccount("carol"), e.addAccount("dave")}
			} else {
				e.addAccount("alice")
				names = []*person{{name: "ghost"}, {name: "nobody"}, {name: "nemo"}, {name: "noone"}}
			}
			e.trace()
			var out []string
			mark := func(label string) { out = append(out, label+": "+strings.Join(e.trace(), " ")) }
			refusals(e, names, 2)
			mark("requests")
			e.svc.Tick()
			mark("tick")
			e.svc.Tick()
			mark("idle tick")
			return strings.Join(out, "\n")
		}
		live, dead := run(true), run(false)
		if live != dead {
			t.Errorf("sso_only=%v: the I/O depends on whether the names exist\nlive:\n%s\ndead:\n%s", sso, live, dead)
		}
		if !strings.Contains(live, "audit.fsync") {
			t.Errorf("sso_only=%v: the tick wrote no audit record: %s", sso, live)
		}
	}
}

// TestTickCostIsFixed: a tick writes the store once and the audit log once (one append, one fsync), whether the interval saw one
// refusal or hundreds, and an interval without a refusal costs the same store write.
func TestTickCostIsFixed(t *testing.T) {
	e := newEnv(t, envOpts{auth: "  throttle: {max: 1000}\n"})
	alice := e.addAccount("alice")
	count := func(ops []string, op string) (n int) {
		for _, o := range ops {
			if o == op {
				n++
			}
		}
		return
	}
	e.trace()
	e.login1(e.browser(netOf("10.8", 1)), alice, "wrong wrong wrong", "")
	e.svc.Tick()
	one := e.trace()
	for i := 0; i < 300; i++ {
		e.login1(e.browser(netOf("10.8", 2+i%7)), &person{name: fmt.Sprintf("ghost%d", i)}, "x", "")
	}
	if got := e.trace(); len(got) != 0 {
		t.Fatalf("refusals did I/O: %v", got)
	}
	e.svc.Tick()
	many := e.trace()
	e.svc.Tick()
	idle := e.trace()
	// whatever one store write costs (a file fsync and a directory fsync), it is the same for all three intervals
	for _, op := range []string{"store.write", "store.fsync", "store.rename"} {
		if a, b, c := count(one, op), count(many, op), count(idle, op); a == 0 || a != b || b != c {
			t.Errorf("%s: %d for one refusal, %d for 300, %d idle; want the same non-zero count", op, a, b, c)
		}
	}
	for _, op := range []string{"audit.append", "audit.fsync"} {
		if a, b := count(one, op), count(many, op); a != 1 || b != 1 {
			t.Errorf("%s: %d for one refusal, %d for 300; want 1 each", op, a, b)
		}
	}
	if count(idle, "audit.fsync") != 0 {
		t.Errorf("an idle tick wrote the audit log: %v", idle)
	}
}

// traceScenario is a script of refusals that is run twice, once with names that are accounts and once with names that are not (or, where the
// traceScenario says so, with the other kind of dead end); who(i) is the i-th typed name, mark records the operations so far under a label.
type traceScenario struct {
	name   string
	auth   string
	sso    bool
	cap    bool // an image CAPTCHA, always required
	accts  []string
	script func(e *env, who func(i int) *person, mark func(label string))
}

var plainAccounts = []string{"bob", "carol", "dave", "erin"} // none of them an administrator

func (sc traceScenario) run(t *testing.T, live bool) string { return sc.runLines(t, live, false) }

// runLines is run with the lines of the batches in the trace when lines is set.
func (sc traceScenario) runLines(t *testing.T, live, lines bool) string {
	t.Helper()
	var e *env
	if sc.cap {
		e = newCapEnv(t, sc.auth, nil).env
	} else {
		e = newEnv(t, envOpts{sso: sc.sso, auth: sc.auth})
	}
	var people []*person
	for _, n := range sc.accts {
		p := e.addAccount(n)
		if live {
			people = append(people, p)
		}
	}
	who := func(i int) *person {
		if live {
			return people[i%len(people)]
		}
		return &person{name: fmt.Sprintf("ghost%d", i)}
	}
	e.keepLines = lines
	e.trace()
	var out []string
	mark := func(label string) { out = append(out, label+": "+strings.Join(e.trace(), " ")) }
	sc.script(e, who, mark)
	mark("requests")
	e.svc.Tick()
	mark("tick")
	e.svc.Tick()
	mark("idle tick")
	return strings.Join(out, "\n")
}

var traceScenarios = []traceScenario{
	{name: "many names in one bucket", auth: "  throttle: {max: 1000}\n", accts: plainAccounts,
		script: func(e *env, who func(int) *person, mark func(string)) {
			b := e.browser(addrA)
			for i := 0; i < 80; i++ {
				e.login1(b, who(i), "wrong wrong wrong", "")
				e.login1(b, who(i), goodPassword, "123456")
			}
		}},
	{name: "minute and tick boundaries", auth: "  throttle: {max: 1000}\n", accts: plainAccounts,
		script: func(e *env, who func(int) *person, mark func(string)) {
			n := 0
			burst := func() {
				for i := 0; i < 6; i++ {
					n++
					e.login1(e.browser(netOf("10.41", n%5)), who(n), "wrong wrong wrong", "")
				}
			}
			burst()
			mark("first minute")
			e.clk.Advance(59 * time.Second)
			burst()
			e.clk.Advance(2 * time.Second) // the minute turns
			burst()
			e.svc.Tick()
			mark("a tick between the minutes")
			e.clk.Advance(5 * time.Second)
			e.svc.Tick() // an idle tick right after
			mark("an idle tick")
			burst()
			e.clk.Advance(time.Hour) // the hour turns, the windows end
			burst()
		}},
	{name: "wrong and junk captcha answers", auth: imageAlways + "  throttle: {max: 1000}\n", cap: true, accts: plainAccounts,
		script: func(e *env, who func(int) *person, mark func(string)) {
			for i := 0; i < 12; i++ {
				b := e.browser(netOf("10.42", i%4))
				tok, _, _ := b.attempt("login")
				p := who(i)
				e.signInWith(b, p, "wrong wrong wrong", tok, "zzzz")        // a wrong answer
				e.signInWith(b, p, goodPassword, tok, e.imageAnswer(tok))   // the right answer to a spent attempt
				e.signInWith(b, p, goodPassword, "junk.attempt.token", "x") // an attempt that was never minted
				e.signInWith(b, p, goodPassword, "", "")                    // no attempt at all
				tok2, _, _ := b.attempt("login")
				e.signInWith(b, p, "wrong wrong wrong", tok2, e.imageAnswer(tok2)) // a solved attempt, a wrong password
			}
		}},
	{name: "throttled and locked refusals", auth: "  throttle: {max: 3, window: 1m}\n  lock: {enabled: true, duration: 30m, scope: ip_account}\n", accts: plainAccounts,
		script: func(e *env, who func(int) *person, mark func(string)) {
			for i := 0; i < 24; i++ {
				e.login1(e.browser(netOf("10.43", i%3)), who(i%2), "wrong wrong wrong", "")
			}
			mark("over the throttle")
			e.clk.Advance(2 * time.Minute)
			for i := 0; i < 8; i++ { // the window ended, the ip_account locks still hold
				e.login1(e.browser(netOf("10.43", i%3)), who(i%2), goodPassword, "123456")
			}
		}},
	{name: "transitions", auth: "  nist_cap: 10\n  twofa_limits: {totp_per_day: 3}\n  throttle: {max: 1000}\n", accts: plainAccounts,
		script: func(e *env, who func(int) *person, mark func(string)) {
			for i := 0; i < 14; i++ { // restricted, then passkey_only
				e.login1(e.browser(netOf("10.44", i)), who(0), "wrong wrong wrong", "")
			}
			mark("the cap")
			for i := 0; i < 6; i++ { // the second factor's limit
				e.login1(e.browser(netOf("10.45", i)), who(1), goodPassword, "000000")
			}
		}},
	{name: "sso_only, a non-admin's right and wrong password", sso: true, auth: "  login: {sso_only: true}\n  throttle: {max: 1000}\n", accts: plainAccounts,
		script: func(e *env, who func(int) *person, mark func(string)) {
			for i := 0; i < 12; i++ {
				b := e.browser(netOf("10.46", i))
				p := who(i)
				e.login1(b, p, goodPassword, "")
				e.login1(b, p, goodPassword, "123456")
				e.login1(b, p, "wrong wrong wrong", "123456")
			}
		}},
}

func TestTraceEquivalenceOverTheScripts(t *testing.T) {
	for _, sc := range traceScenarios {
		t.Run(sc.name, func(t *testing.T) {
			live, dead := sc.run(t, true), sc.run(t, false)
			if live != dead {
				t.Errorf("the I/O depends on whether the names exist\nlive:\n%s\ndead:\n%s", live, dead)
			}
			if !strings.Contains(live, "audit.fsync") {
				t.Errorf("the traceScenario wrote no audit record, so it proves nothing: %s", live)
			}
		})
	}
}

// Every state in which a name cannot sign in leaves the trace of an unknown name, through the tick.
func TestTraceIsTheSameForEveryDeadEndState(t *testing.T) {
	for _, sso := range []bool{false, true} {
		auth := "  throttle: {max: 1000}\n"
		if sso {
			auth += "  login: {sso_only: true}\n"
		}
		e := newEnv(t, envOpts{sso: sso, auth: auth})
		ps := e.makeStates(t)
		var want string
		for i, name := range []string{"nobody", "wrongpw", "disabled", "removed", "resetting", "invited", "restricted", "passkeyonly"} {
			p := ps[name]
			e.trace()
			for j := 0; j < 5; j++ {
				b := e.browser(netOf("10.47", i*10+j))
				e.login1(b, p, "wrong wrong wrong", "")
				e.login1(b, p, goodPassword, "123456")
				e.login1(b, p, goodPassword, "")
			}
			e.svc.Tick()
			got := strings.Join(e.trace(), " ")
			if i == 0 {
				want = got
				continue
			}
			if got != want {
				t.Errorf("sso_only=%v, %s: the operations differ from an unknown name's\n got: %s\nwant: %s", sso, name, got, want)
			}
		}
	}
}

// Busy: with the general slots held, a new network is answered 503 after the queue, for an account and for an unknown name alike, and the
// operations around it are the same.
func TestTraceIsTheSameForBusyRefusals(t *testing.T) {
	run := func(live bool) string {
		slots := accounts.NewSlots(3, 150*time.Millisecond)
		e := newEnv(t, envOpts{auth: "  throttle: {max: 1000}\n", mutate: func(o *Options) {
			o.Hasher = accounts.NewHasherCost(slots, 4096, 2, 1)
		}})
		alice := e.addAccount("alice")
		who := &person{name: "ghost"}
		if live {
			who = alice
		}
		heavy := accounts.NewHasherCost(slots, 131072, 16, 1)
		ctx, cancel := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); heavy.Hash(ctx, accounts.ClassNormal, "x") }()
		}
		time.Sleep(100 * time.Millisecond) // both hold a general slot now
		e.trace()
		for i := 0; i < 4; i++ {
			if r := e.login1(e.browser(netOf("198.51.100", i+1)), who, "wrong wrong wrong", ""); r.Status != 503 {
				cancel()
				wg.Wait()
				t.Fatalf("not busy: %d %s", r.Status, r.Body)
			}
		}
		var out []string
		out = append(out, "requests: "+strings.Join(e.trace(), " "))
		cancel()
		wg.Wait()
		e.svc.Tick()
		out = append(out, "tick: "+strings.Join(e.trace(), " "))
		return strings.Join(out, "\n")
	}
	if live, dead := run(true), run(false); live != dead {
		t.Errorf("the I/O of a busy refusal depends on the name\nlive:\n%s\ndead:\n%s", live, dead)
	}
}

// The scenarios that reach a transition (the cap, the second factor's limit, a lock) differ in one thing only: the number of lines inside the
// one batch that the tick appends with one fsync. Everything else, the locks, the appends, the fsyncs, the head, the store's write, is the
// same, and so is the number of fsyncs.
func TestTransitionsDifferOnlyInTheLinesOfTheSameBatch(t *testing.T) {
	scripts := map[string]traceScenario{
		"the NIST cap": {auth: "  nist_cap: 10\n  throttle: {max: 1000}\n", accts: plainAccounts,
			script: func(e *env, who func(int) *person, mark func(string)) {
				for i := 0; i < 14; i++ {
					e.login1(e.browser(netOf("10.48", i)), who(0), "wrong wrong wrong", "")
				}
			}},
		"the second factor's limit": {auth: "  twofa_limits: {totp_per_day: 3}\n  throttle: {max: 1000}\n", accts: plainAccounts,
			script: func(e *env, who func(int) *person, mark func(string)) {
				for i := 0; i < 6; i++ {
					e.login1(e.browser(netOf("10.49", i)), who(1), goodPassword, "000000")
				}
			}},
		"an account lock": {auth: "  throttle: {max: 3, window: 1m}\n  lock: {enabled: true, duration: 30m, scope: account}\n", accts: plainAccounts,
			script: func(e *env, who func(int) *person, mark func(string)) {
				for i := 0; i < 12; i++ {
					e.login1(e.browser(netOf("10.50", i%2)), who(0), "wrong wrong wrong", "")
				}
			}},
	}
	lineCount := func(trace string) (n int) { return strings.Count(trace, "audit.line") }
	for name, sc := range scripts {
		t.Run(name, func(t *testing.T) {
			liveL, deadL := sc.runLines(t, true, true), sc.runLines(t, false, true)
			if live, dead := sc.run(t, true), sc.run(t, false); live != dead {
				t.Fatalf("without the line counts the traces differ\nlive:\n%s\ndead:\n%s", live, dead)
			}
			strip := func(s string) string { return strings.ReplaceAll(s, " audit.line", "") }
			if strip(liveL) != strip(deadL) {
				t.Fatalf("the traces differ by more than lines\nlive:\n%s\ndead:\n%s", liveL, deadL)
			}
			if got, want := strings.Count(liveL, "audit.fsync"), strings.Count(deadL, "audit.fsync"); got != want || got != 1 {
				t.Errorf("fsyncs: %d for accounts, %d for names that are none (one batch, one fsync, in the tick)", got, want)
			}
			if lineCount(liveL) <= lineCount(deadL) {
				t.Errorf("the scenario reached no transition: %d lines against %d", lineCount(liveL), lineCount(deadL))
			}
		})
	}
}
