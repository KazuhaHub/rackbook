package localauth

import (
	"fmt"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/accounts"
)

// The number of argon2id runs is the number of attempts that reach the hashing step (docs/design-local-accounts.md, 8.6): a name that
// cannot sign in is answered after a real hash every time, whatever came before, whatever the server is doing, and from one network or
// many. There is no budget that makes it cheaper, so an attacker has no switch to flip.
func TestEveryDeadEndAttemptHashesExactlyOnce(t *testing.T) {
	e := newEnv(t, envOpts{auth: "  throttle: {max: 1000}\n"})
	alice := e.addAccount("alice")
	before := e.svc.hashed.Load()
	// 150 unknown names from 150 networks: more than the 60 a minute the budget of the first version allowed the server
	for i := 0; i < 150; i++ {
		r := e.login1(e.browser(fmt.Sprintf("198.18.%d.%d", i/200, i%200+1)), &person{name: fmt.Sprintf("ghost%d", i)}, goodPassword, "123456")
		if r.Status != 401 {
			t.Fatalf("%d: %d %s", i, r.Status, r.Body)
		}
	}
	// 30 from one network, which the budget allowed two a minute
	for i := 0; i < 30; i++ {
		e.login1(e.browser("203.0.113.7"), &person{name: "ghost"}, goodPassword, "123456")
	}
	// and real wrong passwords, with and without a code
	for i := 0; i < 20; i++ {
		e.login1(e.browser(fmt.Sprintf("203.0.114.%d", i+1)), alice, "wrong wrong wrong", []string{"", "123456"}[i%2])
	}
	if got := e.svc.hashed.Load() - before; got != 150+30+20 {
		t.Fatalf("%d argon2id runs for 200 attempts", got)
	}
	// a minute later nothing is different
	e.clk.Advance(2 * time.Minute)
	before = e.svc.hashed.Load()
	e.login1(e.browser("203.0.113.8"), &person{name: "ghost"}, goodPassword, "123456")
	if e.svc.hashed.Load()-before != 1 {
		t.Fatal("one attempt, one hash")
	}
	// refusals before the name is looked up take no hash at all (8.1): the count is of the hashing step, not of requests
	before = e.svc.hashed.Load()
	for i := 0; i < 5; i++ {
		e.login1(e.browser("203.0.113.9"), &person{name: "ghost"}, goodPassword, "") // nine more than the throttle's max allows is not needed:
	}
	if got := e.svc.hashed.Load() - before; got != 5 {
		t.Fatalf("%d", got)
	}
}

// The rule of 8.8: no state may be changed only by dead-end names if that state later changes what any request sees. After attempts with
// an unknown name and after wrong passwords of a real account, every counter and set that decides later answers is the same: the
// throttle's rows for the network, the pair and the name, the locks, the flood count, the CAPTCHA trigger, the used-attempts registry, the
// hash count, the answers, and what the audit log says per network. The real account has state of its own (its consecutive failures),
// which is the account's, and the unknown name has none: it is not created anywhere.
func TestDeadEndsAndWrongPasswordsLeaveTheSameState(t *testing.T) {
	e := newEnv(t, envOpts{auth: "  throttle: {max: 10, window: 15m}\n"})
	alice := e.addAccount("alice")
	ghost := &person{name: "ghost"}
	namesBefore := e.store.Snapshot().Names()
	bucketA, bucketB := "203.0.113.10", "203.0.113.20"
	a, b := e.browser(bucketA), e.browser(bucketB)
	spentBefore, hashedBefore := e.svc.spent.Len(), e.svc.hashed.Load()
	var ra, rb []resp
	for i := 0; i < 10; i++ { // up to the throttle's max
		ra = append(ra, e.login1(a, ghost, goodPassword, "123456"))
		rb = append(rb, e.login1(b, alice, "wrong wrong wrong", "123456"))
	}
	e.svc.Tick()
	for i := range ra {
		if ra[i].Status != rb[i].Status || ra[i].Body != rb[i].Body {
			t.Fatalf("attempt %d: %d %q against %d %q", i, ra[i].Status, ra[i].Body, rb[i].Status, rb[i].Body)
		}
	}
	tb := e.svc.tables
	tb.mu.Lock()
	rowA, rowB := *tb.buck[bucketA], *tb.buck[bucketB]
	pa, pb := *tb.pair[pairKey{tb.nameKey("ghost"), bucketA}], *tb.pair[pairKey{tb.nameKey("alice"), bucketB}]
	na, nb := *tb.name[tb.nameKey("ghost")], *tb.name[tb.nameKey("alice")]
	floodA, floodB := tb.flood[bucketA].n, tb.flood[bucketB].n
	tb.mu.Unlock()
	same := func(what string, x, y row) {
		if x.fails != y.fails || x.junk != y.junk || !x.lockUntil.Equal(y.lockUntil) || x.fails != 10 {
			t.Errorf("%s: %+v against %+v", what, x, y)
		}
	}
	same("the network's row", rowA, rowB)
	same("the pair's row", pa, pb)
	same("the name's row", na, nb)
	if floodA != floodB {
		t.Errorf("flood count %d against %d", floodA, floodB)
	}
	// what decides later answers: the throttle refuses both at the same count, the CAPTCHA trigger is the same
	if x, y := tb.CaptchaOver(bucketA, "ghost", 3, 10, 15*time.Minute), tb.CaptchaOver(bucketB, "alice", 3, 10, 15*time.Minute); x != y || !x {
		t.Errorf("the CAPTCHA trigger: %v against %v", x, y)
	}
	if x, y := e.login1(a, ghost, goodPassword, "123456"), e.login1(b, alice, goodPassword, e.code(alice)); x.Status != 429 || y.Status != 429 || x.Body != y.Body {
		t.Errorf("the throttle: %d %q against %d %q", x.Status, x.Body, y.Status, y.Body)
	}
	// the registry of used attempts and the number of hashes
	if e.svc.spent.Len() != spentBefore {
		t.Error("a dead end changed the registry of used attempts")
	}
	if got := e.svc.hashed.Load() - hashedBefore; got != 20 {
		t.Errorf("%d hashes for 20 attempts", got)
	}
	// the audit log, per network: the same number of events, and the unknown name is nowhere
	count := func(addr string) (full, summary int) {
		for _, ev := range e.events("login_refused") {
			if ev.Addr != addr {
				continue
			}
			if ev.Code == "summary" {
				summary++
			} else {
				full++
			}
		}
		return
	}
	fa, sa := count(bucketA)
	fb, sb := count(bucketB)
	if fa != fb || sa != sb || fa != 0 || sa == 0 {
		t.Errorf("audit lines per network: %d+%d against %d+%d", fa, sa, fb, sb)
	}
	// no account state was made for the unknown name, and the real one's own counters are its own
	if got := e.store.Snapshot().Names(); fmt.Sprint(got) != fmt.Sprint(namesBefore) || e.store.Lookup("ghost") != nil {
		t.Errorf("the store has new names: %v", got)
	}
	if got := e.account("alice"); got.ConsecutiveFailures != 10 {
		t.Errorf("alice's own counter: %d", got.ConsecutiveFailures)
	}
}

// When the general slots are full, a network that is not known gets busy, after the queue time, and the reserved slot still serves a
// network the account signs in from: the one hash a flood cannot take away. (8.6, "Hashing capacity under attack".)
func TestSaturatedGeneralSlotsAreBusyForNewNetworksAndTheReservedSlotServes(t *testing.T) {
	// The queue is long enough that a slow runner cannot be mistaken for the queue: a check that is served at once is
	// far inside the time a refused one waits.
	const queue = 2 * time.Second
	slots := accounts.NewSlots(3, queue) // two general slots and one reserved
	e := newEnv(t, envOpts{auth: "  throttle: {max: 1000}\n", mutate: func(o *Options) {
		o.Hasher = accounts.NewHasherCost(slots, 4096, 2, 1)
	}})
	alice := e.addAccount("alice")
	if r := e.login1(e.browser(addrA), alice, goodPassword, e.code(alice)); r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	// Fill the two general slots. They are held, not used by real hashes: two 128 MiB hashes at once starve a small
	// runner (the checks below then take longer than the bound for reasons that have nothing to do with the slots), and
	// a hash cannot be stopped when the test ends.
	for i := 0; i < 2; i++ {
		release, err := slots.Hold(t.Context(), accounts.ClassNormal)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
	}
	hashed := e.svc.hashed.Load()
	// networks it does not know: unknown names and real accounts alike are busy after the queue time, and no hash ran for them
	for i, who := range []*person{{name: "ghost"}, alice} {
		begin := time.Now()
		r := e.login1(e.browser(fmt.Sprintf("198.51.100.%d", i+1)), who, "wrong wrong wrong", "")
		if r.Status != 503 || r.code() != "busy" || r.Header.Get("Retry-After") == "" || time.Since(begin) < queue*4/5 {
			t.Fatalf("a new network, %s: %d %s after %v", who.name, r.Status, r.Body, time.Since(begin))
		}
	}
	if e.svc.hashed.Load() != hashed {
		t.Fatal("a busy answer is not a hash")
	}
	// the network alice signed in from has the reserved slot, and it is the network's, not the name's: an account and an unknown name from
	// it get the same real answer at once
	var want resp
	for i, who := range []*person{alice, {name: "ghost"}, {name: "another ghost"}} {
		begin := time.Now()
		r := e.login1(e.browser(addrA), who, "wrong wrong wrong", "")
		// A check that waited in the queue would be refused busy after the queue time; one served at once answers in
		// well under half of it. The gap to the busy threshold above (4/5) keeps the two apart, and the 2 s queue leaves
		// room for slow runners: a macOS runner has taken 0.5 s for one small hash under the package's parallel load.
		if r.Status != 401 || r.code() != "sign_in_failed" || time.Since(begin) >= queue/2 {
			t.Fatalf("the reserved slot, %s: %d %s after %v", who.name, r.Status, r.Body, time.Since(begin))
		}
		if i == 0 {
			want = r
		} else if r.Status != want.Status || r.Body != want.Body {
			t.Fatalf("%s: %d %q, an account gets %d %q", who.name, r.Status, r.Body, want.Status, want.Body)
		}
	}
	if e.svc.hashed.Load() != hashed+3 {
		t.Fatal("each reserved check hashed once")
	}
}
