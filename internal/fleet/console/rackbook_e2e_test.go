//go:build linux

package console

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/fleet/agent"
	"github.com/kazuhahub/rackbook/internal/fleet/agenttest"
	"github.com/kazuhahub/rackbook/internal/infraconsole"
)

// These tests drive the real hubs and the real console loop of the agent with Rackbook's own client, internal/infraconsole,
// in place of consoletest. It is the one package of the module that the fleet's tests may import (modules/boundary_test.go),
// and it is what makes a change on either side of docs/fleet/console.md that the other does not follow fail here.

const rbRef = "rb-17"

// rackbookClient makes a Rackbook client with a key of its own and puts the pin of that key in console.json, which
// writeSettings writes after this.
func (e *e2eEnv) rackbookClient() *infraconsole.Client {
	e.t.Helper()
	key, err := infraconsole.GenerateKey()
	if err != nil {
		e.t.Fatal(err)
	}
	e.pin = infraconsole.Pin(key.Public().(ed25519.PublicKey))
	return &infraconsole.Client{Socket: e.socket, Key: key}
}

// rackbookListening waits for the agent to listen at the hub, as the client sees it.
func (e *e2eEnv) rackbookListening(c *infraconsole.Client) {
	e.t.Helper()
	waitFor(e.t, 60*time.Second, "the agent to listen at the hub", func() bool {
		hosts, err := c.Hosts(context.Background())
		return err == nil && contains(hosts, agenttest.Host)
	})
}

// rackbookOpen waits for the agent to listen and opens a session with the client.
func (e *e2eEnv) rackbookOpen(c *infraconsole.Client) *infraconsole.Session {
	e.t.Helper()
	e.rackbookListening(c)
	var s *infraconsole.Session
	var err error
	// The agent listens again after each hold, and is not listed for a moment between two: a connect that comes then is told
	// not_listening, and tries again.
	for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		s, err = c.Open(ctx, agenttest.Host, e.w.AgeID.Recipient(), e2eWho, rbRef)
		cancel()
		var se *infraconsole.SocketError
		if err == nil || !errors.As(err, &se) || se.Code != "not_listening" {
			break
		}
	}
	if err != nil {
		e.t.Fatalf("open: %v", err)
	}
	e.t.Cleanup(func() { s.End("test over") })
	return s
}

func rbRun(t *testing.T, s *infraconsole.Session, action string, args any) (infraconsole.Done, string) {
	t.Helper()
	var raw json.RawMessage
	if args != nil {
		b, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		raw = b
	}
	var out strings.Builder
	started := false
	d, err := s.Run(context.Background(), action, raw, func(ev infraconsole.Event) {
		switch ev.Type {
		case "started":
			started = true
		case "output":
			out.WriteString(ev.Data)
		}
	})
	if err != nil {
		t.Fatalf("%s: %v", action, err)
	}
	if !started {
		t.Errorf("%s: no started event", action)
	}
	return d, out.String()
}

// Hosts: the socket lists the host once its agent listens, and does not before.
func TestRackbookClientHosts(t *testing.T) {
	e := newE2E(t, agent.ModeVerify, consoleHubs)
	c := e.rackbookClient()
	if hosts, err := c.Hosts(context.Background()); err != nil || len(hosts) != 0 {
		t.Errorf("before the agent listens: %v %v", hosts, err)
	}
	e.writeSettings()
	e.startConsole()
	e.rackbookListening(c)
	hosts, err := c.Hosts(context.Background())
	if err != nil || len(hosts) != 1 || hosts[0] != agenttest.Host {
		t.Errorf("%v %v", hosts, err)
	}
}

// A whole session with the client: the challenge, the pin, hello and ready, one action, and the agent's journal lines.
func TestRackbookClientRunsUnitStatus(t *testing.T) {
	e := newE2E(t, agent.ModeVerify, consoleHubs)
	c := e.rackbookClient()
	e.writeSettings()
	e.startConsole()
	s := e.rackbookOpen(c)
	if s.HubSession() == "" || !s.Offers("unit.status") || !s.Offers("system.reboot") || s.Ready().SessionSeconds != 1800 {
		t.Errorf("ready %+v", s.Ready())
	}
	// every action of the catalog is one the agent offers
	for _, a := range infraconsole.Catalog() {
		if !s.Offers(a.Name) {
			t.Errorf("the agent does not offer %s", a.Name)
		}
	}
	d, out := rbRun(t, s, "unit.status", map[string]any{"unit": "nginx.service"})
	if !d.OK || d.Exit != 0 || !strings.Contains(out, "stub systemctl ok") {
		t.Errorf("unit.status: %+v %q", d, out)
	}
	s.End("done")
	waitFor(t, 30*time.Second, "the end line", func() bool { return len(e.audit.events(t, "end")) == 1 })
	for _, ev := range []string{"start", "action", "result", "end"} {
		lines := e.audit.events(t, ev)
		if len(lines) != 1 || lines[0]["who"] != e2eWho || lines[0]["ref"] != rbRef || lines[0]["session"] != s.HubSession() {
			t.Errorf("%q lines %v", ev, lines)
		}
	}
	if r := e.audit.events(t, "end")[0]["reason"]; r != "ended by rackbook" {
		t.Errorf("end reason %v", r)
	}
	if a := e.audit.events(t, "action")[0]; a["action"] != "unit.status" || a["args"] != `{"unit":"nginx.service"}` {
		t.Errorf("action line %v", a)
	}
}

// A key that is not the pinned one is refused by the agent.
func TestRackbookClientWithAnotherKeyIsRefused(t *testing.T) {
	e := newE2E(t, agent.ModeVerify, consoleHubs)
	c := e.rackbookClient()
	e.writeSettings()
	e.startConsole()
	e.rackbookListening(c)
	other, err := infraconsole.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	c2 := &infraconsole.Client{Socket: e.socket, Key: other}
	var lastErr error
	for end := time.Now().Add(60 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		_, lastErr = c2.Open(context.Background(), agenttest.Host, e.w.AgeID.Recipient(), e2eWho, rbRef)
		var se *infraconsole.SocketError
		if !errors.As(lastErr, &se) { // not_listening between two holds: again
			break
		}
	}
	if reason, ok := infraconsole.AgentReason(lastErr); !ok || reason != "tls" {
		t.Errorf("%v", lastErr)
	}
	waitEvents(t, e.hubs[0], "refused")
}

// An action that needs the infra lock is refused while a configuration run holds it, and the session goes on.
func TestRackbookClientRefusedWhileTheInfraLockIsHeld(t *testing.T) {
	e := newE2E(t, agent.ModeVerify, consoleHubs)
	c := e.rackbookClient()
	e.writeSettings()
	e.startConsole()
	lock, err := agent.LockFile(context.Background(), e.lockPath(), 0)
	if err != nil {
		t.Fatal(err)
	}
	released := false
	release := func() {
		if !released {
			released = true
			lock.Close()
		}
	}
	defer release()
	s := e.rackbookOpen(c)
	d, _ := rbRun(t, s, "unit.restart", map[string]any{"unit": "nginx.service"})
	if d.OK || d.Error == nil || d.Error.Code != "refused" || !strings.Contains(d.Error.Message, "a configuration run is in progress") {
		t.Errorf("the restart: %+v", d)
	}
	for _, c := range e.st.calls() {
		if c.Prog == "systemctl" && contains(c.Args, "restart") {
			t.Errorf("the restart ran while the lock was held: %v", c.Args)
		}
	}
	// an action that takes no lock still works, and so does the restart once the lock is let go
	if d, _ := rbRun(t, s, "unit.status", map[string]any{"unit": "nginx.service"}); !d.OK {
		t.Errorf("unit.status during the configuration run: %+v", d)
	}
	release()
	if d, _ := rbRun(t, s, "unit.restart", map[string]any{"unit": "nginx.service"}); !d.OK {
		t.Errorf("the restart after the lock was let go: %+v", d)
	}
	s.End("done")
}

// A second connect to a host that has a session is answered busy at once.
func TestRackbookClientSecondConnectIsBusy(t *testing.T) {
	e := newE2E(t, agent.ModeVerify, consoleHubs)
	c := e.rackbookClient()
	e.writeSettings()
	e.startConsole()
	s := e.rackbookOpen(c)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err := c.Open(ctx, agenttest.Host, e.w.AgeID.Recipient(), e2eWho, "rb-18")
	var se *infraconsole.SocketError
	if !errors.As(err, &se) || se.Code != "busy" {
		t.Errorf("%v", err)
	}
	// the first session is not disturbed
	if d, _ := rbRun(t, s, "unit.status", map[string]any{"unit": "nginx.service"}); !d.OK {
		t.Errorf("%+v", d)
	}
	s.End("done")
}

// An upgrade cannot be cancelled: the agent answers the cancel with not_cancellable and the action runs to its end.
func TestRackbookClientCancelOfAnUpgradeIsRefused(t *testing.T) {
	e := newE2E(t, agent.ModeVerify, consoleHubs)
	c := e.rackbookClient()
	gate := filepath.Join(e.se.dir, "gate")
	// only the real upgrade (--yes) waits; the simulation does not
	e.st.ctrl("apt-get", `case "$*" in *--yes*) while [ ! -e '`+gate+`' ]; do sleep 0.05; done;; esac`)
	e.writeSettings()
	e.startConsole()
	s := e.rackbookOpen(c)

	type result struct {
		d   infraconsole.Done
		err error
	}
	res := make(chan result, 1)
	refused := make(chan infraconsole.Event, 1)
	cancelErr := make(chan error, 1)
	go func() {
		d, err := s.Run(context.Background(), "apt.upgrade", nil, func(ev infraconsole.Event) {
			switch ev.Type {
			case "started":
				if err := s.Cancel(1); err != nil {
					cancelErr <- err
				}
			case "error":
				refused <- ev
			}
		})
		res <- result{d, err}
	}()
	select {
	case ev := <-refused:
		if ev.Code != "not_cancellable" {
			t.Errorf("the answer to the cancel: %+v", ev)
		}
	case err := <-cancelErr:
		t.Fatalf("the cancel was not sent: %v", err)
	case <-time.After(60 * time.Second):
		t.Fatal("no answer to the cancel")
	}
	// the upgrade has not been stopped
	waitFor(t, 30*time.Second, "the upgrade to run", func() bool {
		for _, c := range e.st.calls() {
			if c.Prog == "apt-get" && contains(c.Args, "--yes") {
				return true
			}
		}
		return false
	})
	select {
	case r := <-res:
		t.Fatalf("the upgrade ended after a cancel: %+v %v", r.d, r.err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := os.WriteFile(gate, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-res:
		if r.err != nil || !r.d.OK {
			t.Errorf("the upgrade: %+v %v", r.d, r.err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the upgrade did not finish")
	}
	s.End("done")
}
