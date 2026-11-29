package localauth

import (
	"fmt"
	"strings"
	"testing"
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
