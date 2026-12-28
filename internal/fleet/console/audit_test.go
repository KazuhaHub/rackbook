//go:build linux

package console

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestWitness(t *testing.T, hubs ...*hubClient) *witness {
	t.Helper()
	g := newGuard(context.Background())
	t.Cleanup(func() { g.cancel(); g.wait(30 * time.Second) })
	return &witness{hubs: hubs, g: g, host: testHost, stop: context.Background(), base: context.Background(), timeout: 30 * time.Second, retry: 100 * time.Millisecond}
}

func TestWitnessTellsEveryHub(t *testing.T) {
	id, rec := newHostIdentity(t)
	h1, h2 := newFakeHub(t, rec), newFakeHub(t, rec)
	w := newTestWitness(t, newTestHubClient(t, h1, id), newTestHubClient(t, h2, id))
	w.send(wireEvent{Kind: "start", Session: strings.Repeat("a", 32), Who: "alice", Ref: "r"}, 0)
	for _, h := range []*fakeHub{h1, h2} {
		evs := h.waitEvents(1)
		if evs[0]["kind"] != "start" || evs[0]["time"] == "" {
			t.Errorf("%v", evs[0])
		}
		if _, err := time.Parse(time.RFC3339, evs[0]["time"].(string)); err != nil {
			t.Errorf("time %v", evs[0]["time"])
		}
	}
}

func TestWitnessWaitsWhenAsked(t *testing.T) {
	id, rec := newHostIdentity(t)
	hub := newFakeHub(t, rec)
	w := newTestWitness(t, newTestHubClient(t, hub, id))
	w.send(wireEvent{Kind: "end", Reason: "reboot"}, 30*time.Second)
	if n := len(hub.eventList()); n != 1 {
		t.Errorf("%d events when send returned", n)
	}
}

func TestWitnessWaitIsBounded(t *testing.T) {
	id, rec := newHostIdentity(t)
	hub := newFakeHub(t, rec)
	// The hub never answers until the test is over. The cleanup that lets its handlers go is registered after the witness, so
	// that it runs first: the witness's own cleanup waits for its sends, and would wait for this one until its timeout.
	stuck := make(chan struct{})
	hub.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-stuck })
	w := newTestWitness(t, newTestHubClient(t, hub, id))
	t.Cleanup(func() { close(stuck) })
	start := time.Now()
	w.send(wireEvent{Kind: "end"}, 300*time.Millisecond)
	// It returns after the 300 ms it was given and not when the hub answers (never): any end that comes before the cleanup
	// proves it; a slow runner is given a long time to come back.
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("waited %v", d)
	}
}

func TestWitnessRetriesOnce(t *testing.T) {
	id, rec := newHostIdentity(t)
	hub := newFakeHub(t, rec)
	hub.setEventStatus(http.StatusInternalServerError)
	logs := logCapture(t, slog.LevelWarn)
	w := newTestWitness(t, newTestHubClient(t, hub, id))
	w.send(wireEvent{Kind: "start"}, 0)
	waitFor(t, 30*time.Second, "two events attempts", func() bool { return hub.challengeCount() >= 2 })
	time.Sleep(400 * time.Millisecond) // a third attempt, which must not come, is given time to
	n := hub.challengeCount()
	if n != 2 {
		t.Errorf("%d attempts, want 2", n)
	}
	waitFor(t, 30*time.Second, "the warning", func() bool { return strings.Contains(logs.text(), "console event not sent") })
	// A second try that works is delivered.
	hub2 := newFakeHub(t, rec)
	hub2.setEventStatus(http.StatusInternalServerError)
	w2 := newTestWitness(t, newTestHubClient(t, hub2, id))
	w2.send(wireEvent{Kind: "start"}, 0)
	waitFor(t, 30*time.Second, "the first attempt", func() bool { return hub2.challengeCount() >= 1 })
	hub2.setEventStatus(0)
	hub2.waitEvents(1)
}

func TestWitnessDropsAnEventForAnOldHub(t *testing.T) {
	id, rec := newHostIdentity(t)
	hub := newFakeHub(t, rec)
	hub.setNoConsole(true)
	logs := logCapture(t, slog.LevelInfo)
	w := newTestWitness(t, newTestHubClient(t, hub, id))
	w.send(wireEvent{Kind: "start"}, 30*time.Second) // returns when the one attempt is over
	time.Sleep(300 * time.Millisecond)               // and a retry, which must not come, is given time to
	n := hub.challengeCount()
	if n != 1 {
		t.Errorf("%d attempts for an old hub, want 1", n)
	}
	if logs.text() != "" {
		t.Errorf("an old hub is logged above debug level: %s", logs.text())
	}
}

func TestWitnessStopsRetryingWhenTheAgentStops(t *testing.T) {
	id, rec := newHostIdentity(t)
	hub := newFakeHub(t, rec)
	hub.setEventStatus(http.StatusInternalServerError)
	logCapture(t, slog.LevelError)
	w := newTestWitness(t, newTestHubClient(t, hub, id))
	stop, cancel := context.WithCancel(context.Background())
	w.stop, w.retry = stop, time.Hour
	w.send(wireEvent{Kind: "start"}, 0)
	waitFor(t, 30*time.Second, "the first attempt", func() bool { return hub.challengeCount() >= 1 })
	cancel()
	if !w.g.wait(30 * time.Second) {
		t.Error("the sender is still waiting to retry")
	}
}

func TestAuditorLineKeys(t *testing.T) {
	buf := &syncBuf{}
	a := &auditor{log: slog.New(slog.NewJSONHandler(buf, nil)), hub: "https://h:1"}
	a.line(evAction, "sid", "who", "ref", "id", 3, "action", "unit.status")
	l := buf.lines(t)[0]
	if l["msg"] != "console" || l["event"] != "action" || l["session"] != "sid" || l["who"] != "who" || l["ref"] != "ref" || l["hub"] != "https://h:1" || l["id"] != 3.0 {
		t.Errorf("%v", l)
	}
	(&auditor{}).line(evStart, "", "", "") // no logger: nothing happens
	var nilAuditor *auditor
	nilAuditor.line(evStart, "", "", "")
}

func TestGoSafeRecoversAndMarksTheGuard(t *testing.T) {
	logs := logCapture(t, slog.LevelError)
	g := newGuard(context.Background())
	goSafe(g, func() { panic("boom") })
	if !g.wait(30 * time.Second) {
		t.Fatal("the goroutine did not end")
	}
	if !g.faulted.Load() || g.ctx.Err() == nil {
		t.Error("the fault is not recorded")
	}
	if !strings.Contains(logs.text(), "console stopped by a fault") {
		t.Errorf("log %q", logs.text())
	}
	// Without a guard the panic is still recovered.
	done := make(chan struct{})
	goSafe(nil, func() { defer close(done); panic("again") })
	<-done
	time.Sleep(50 * time.Millisecond)
}

// TestNoGoroutineOutsideGoSafe: every goroutine of the console is started by goSafe, which recovers a panic. A bare go
// statement could take the agent down.
func TestNoGoroutineOutsideGoSafe(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("%v %v", files, err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}
			ast.Inspect(fd, func(n ast.Node) bool {
				if gs, ok := n.(*ast.GoStmt); ok && fd.Name.Name != "goSafe" {
					t.Errorf("%s: a go statement in %s (use goSafe)", fset.Position(gs.Pos()), fd.Name.Name)
				}
				return true
			})
		}
	}
}

// A send that waits (a reboot) also waits for a send still on its way from before, and hurries its retry: the start
// event of the session is at the hubs before the host goes down even when its first try failed, with the retry interval
// of the field (30 seconds) far longer than the wait.
func TestWitnessWaitCoversEarlierSends(t *testing.T) {
	id, rec := newHostIdentity(t)
	hub := newFakeHub(t, rec)
	hub.failNextEvents(1)
	w := newTestWitness(t, newTestHubClient(t, hub, id))
	w.retry = 30 * time.Second
	w.send(wireEvent{Kind: "start", Session: strings.Repeat("a", 32), Who: "alice", Ref: "r"}, 0)
	waitFor(t, 10*time.Second, "the failed first try of the start event", func() bool { return hub.failedEventCount() == 1 })
	begin := time.Now()
	w.send(wireEvent{Kind: "end", Session: strings.Repeat("a", 32), Reason: "reboot"}, 5*time.Second)
	if kinds := hub.eventKinds(); len(kinds) != 2 {
		t.Errorf("events when the waiting send returned: %v, want start and end", kinds)
	}
	if d := time.Since(begin); d > 4*time.Second {
		t.Errorf("the waiting send took %v: the retry was not hurried", d)
	}
}

// After the waiting send, retries wait for their interval again.
func TestWitnessHurryEndsWithTheWait(t *testing.T) {
	id, rec := newHostIdentity(t)
	hub := newFakeHub(t, rec)
	w := newTestWitness(t, newTestHubClient(t, hub, id))
	w.send(wireEvent{Kind: "end", Reason: "reboot"}, 5*time.Second)
	select {
	case <-w.hurried():
		t.Error("still hurried after the wait")
	default:
	}
}
