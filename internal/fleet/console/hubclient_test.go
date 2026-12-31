//go:build linux

package console

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/fleet/agent"
)

func newTestHubClient(t *testing.T, hub *fakeHub, id *agent.Identity) *hubClient {
	t.Helper()
	h, err := newHubClient(hub.URL, []string{hub.Pin}, testHost, id)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func ctxT(t *testing.T, d time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func TestChallengeAsksForFormatTwoAndReturnsTheNonce(t *testing.T) {
	id, rec := newHostIdentity(t)
	hub := newFakeHub(t, rec)
	h := newTestHubClient(t, hub, id)
	n1, err := h.challenge(ctxT(t, 10*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	n2, _ := h.challenge(ctxT(t, 10*time.Second))
	if len(n1) != 64 || n1 == n2 {
		t.Errorf("nonces %q %q", n1, n2)
	}
	if !hub.issued(n1) {
		t.Error("the nonce is not one the hub issued")
	}
}

func TestChallengeRefusesWhatIsNotFormatTwo(t *testing.T) {
	id, rec := newHostIdentity(t)
	hub := newFakeHub(t, rec)
	hub.setPlain(func(nonce []byte) []byte { return nonce }) // a bare 32 byte plaintext: the old, unsafe form
	h := newTestHubClient(t, hub, id)
	if n, err := h.challenge(ctxT(t, 10*time.Second)); err == nil {
		t.Fatalf("accepted a bare challenge: %q", n)
	}
}

func TestAttachNoContent(t *testing.T) {
	id, rec := newHostIdentity(t)
	hub := newFakeHub(t, rec)
	h := newTestHubClient(t, hub, id)
	ctx := ctxT(t, 20*time.Second)
	nonce, err := h.challenge(ctx)
	if err != nil {
		t.Fatal(err)
	}
	res, err := h.attach(ctx, nonce)
	if err != nil || res.Paired {
		t.Fatalf("%+v %v", res, err)
	}
	attaches := hub.attachList()
	if len(attaches) != 1 {
		t.Fatalf("%d attaches", len(attaches))
	}
	a := attaches[0]
	if a.Proto != 2 || a.Nonce != nonce || a.ContentType != "application/octet-stream" || a.Path != "/v1/console/attach/"+testHost || a.UserAgent != "infra-agent" {
		t.Errorf("%+v", a)
	}
}

func TestAttachPairedCarriesBytesBothWays(t *testing.T) {
	id, rec := newHostIdentity(t)
	hub := newFakeHub(t, rec)
	streams := hub.pairWith("0123456789abcdef0123456789abcdef")
	h := newTestHubClient(t, hub, id)
	ctx := ctxT(t, 20*time.Second)
	nonce, _ := h.challenge(ctx)
	res, err := h.attach(ctx, nonce)
	if err != nil || !res.Paired || res.Session != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("%+v %v", res, err)
	}
	defer res.Conn.Close()
	ps := <-streams
	defer ps.close()
	// Agent to Rackbook.
	if _, err := res.Conn.Write([]byte("hello hub\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 10)
	if _, err := io.ReadFull(ps.r, buf); err != nil || string(buf) != "hello hub\n" {
		t.Fatalf("%q %v", buf, err)
	}
	// Rackbook to agent, flushed at once.
	ps.w.Write([]byte("hello agent\n"))
	ps.flush()
	buf = make([]byte, 12)
	if _, err := io.ReadFull(res.Conn, buf); err != nil || string(buf) != "hello agent\n" {
		t.Fatalf("%q %v", buf, err)
	}
	// Closing the agent's end ends the stream: the hub's read of the request body returns (at the end or with an error).
	res.Conn.Close()
	io.ReadAll(ps.r)
}

func TestAttachAnswers(t *testing.T) {
	id, rec := newHostIdentity(t)
	for _, c := range []struct {
		name   string
		fn     func(w http.ResponseWriter, r *http.Request)
		noCons bool
		check  func(t *testing.T, err error)
	}{
		{"old hub", nil, true, func(t *testing.T, err error) {
			if !errors.Is(err, errNoConsole) {
				t.Errorf("%v", err)
			}
		}},
		{"404 without a code", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }, false, func(t *testing.T, err error) {
			if !errors.Is(err, errNoConsole) {
				t.Errorf("%v", err)
			}
		}},
		{"404 with another code", func(w http.ResponseWriter, r *http.Request) { errJSON(w, 404, "unknown_host") }, false, func(t *testing.T, err error) {
			var he *agent.HubError
			if errors.Is(err, errNoConsole) || !errors.As(err, &he) || he.Status != 404 || he.Code != "unknown_host" {
				t.Errorf("%v", err)
			}
		}},
		{"429", func(w http.ResponseWriter, r *http.Request) { errJSON(w, 429, "rate_limited") }, false, func(t *testing.T, err error) {
			var he *agent.HubError
			if !errors.As(err, &he) || he.Status != 429 {
				t.Errorf("%v", err)
			}
		}},
		{"session id too short", func(w http.ResponseWriter, r *http.Request) { w.Header().Set(SessionHeader, "abc"); w.WriteHeader(200) }, false, func(t *testing.T, err error) {
			if err == nil || !strings.Contains(err.Error(), "session id") {
				t.Errorf("%v", err)
			}
		}},
		{"session id not hex", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set(SessionHeader, strings.Repeat("z", 32))
			w.WriteHeader(200)
		}, false, func(t *testing.T, err error) {
			if err == nil {
				t.Error("accepted")
			}
		}},
		{"no session id", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }, false, func(t *testing.T, err error) {
			if err == nil {
				t.Error("accepted")
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			hub := newFakeHub(t, rec)
			hub.setAttachFn(c.fn)
			hub.setNoConsole(c.noCons)
			h := newTestHubClient(t, hub, id)
			ctx := ctxT(t, 20*time.Second)
			nonce, _ := h.challenge(ctx)
			_, err := h.attach(ctx, nonce)
			c.check(t, err)
		})
	}
}

func TestAttachWithABadNonceIsRefused(t *testing.T) {
	id, rec := newHostIdentity(t)
	hub := newFakeHub(t, rec)
	h := newTestHubClient(t, hub, id)
	_, err := h.attach(ctxT(t, 10*time.Second), strings.Repeat("0", 64))
	var he *agent.HubError
	if !errors.As(err, &he) || he.Status != 401 || he.Code != "bad_nonce" {
		t.Errorf("%v", err)
	}
}

func TestAttachWatchdogEndsAHoldThatNeverAnswers(t *testing.T) {
	id, rec := newHostIdentity(t)
	hub := newFakeHub(t, rec)
	hub.setAttachFn(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	h := newTestHubClient(t, hub, id)
	h.watchdog = 300 * time.Millisecond
	ctx := ctxT(t, 20*time.Second)
	nonce, _ := h.challenge(ctx)
	start := time.Now()
	_, err := h.attach(ctx, nonce)
	if err == nil || !strings.Contains(err.Error(), "no answer") {
		t.Fatalf("%v", err)
	}
	if time.Since(start) > 30*time.Second {
		t.Errorf("took %v", time.Since(start))
	}
}

func TestAttachEndsWithItsContext(t *testing.T) {
	id, rec := newHostIdentity(t)
	hub := newFakeHub(t, rec)
	hub.setAttachFn(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	h := newTestHubClient(t, hub, id)
	ctx, cancel := context.WithCancel(context.Background())
	nonce, _ := h.challenge(ctxT(t, 10*time.Second))
	go func() { time.Sleep(200 * time.Millisecond); cancel() }()
	if _, err := h.attach(ctx, nonce); err == nil {
		t.Fatal("no error")
	}
}

func TestHubClientRefusesAWrongPin(t *testing.T) {
	id, rec := newHostIdentity(t)
	hub := newFakeHub(t, rec)
	h, _ := newHubClient(hub.URL, []string{testPin(9)}, testHost, id)
	if _, err := h.challenge(ctxT(t, 10*time.Second)); err == nil || !strings.Contains(err.Error(), "pin") {
		t.Errorf("%v", err)
	}
}

func TestEventSendsTheEventWithANonce(t *testing.T) {
	id, rec := newHostIdentity(t)
	hub := newFakeHub(t, rec)
	h := newTestHubClient(t, hub, id)
	ev := wireEvent{Kind: "end", Session: strings.Repeat("a", 32), Who: "alice@example.org", Ref: "r1", Time: "2026-12-11T10:00:00Z", Reason: "idle", Actions: []string{"unit.status"}}
	if err := h.event(ctxT(t, 10*time.Second), ev); err != nil {
		t.Fatal(err)
	}
	got := hub.eventList()
	if len(got) != 1 || got[0]["kind"] != "end" || got[0]["who"] != "alice@example.org" || got[0]["reason"] != "idle" || got[0]["host"] != testHost {
		t.Errorf("%v", got)
	}
	if a, _ := got[0]["actions"].([]any); len(a) != 1 || a[0] != "unit.status" {
		t.Errorf("actions %v", got[0]["actions"])
	}
	// Empty optional fields are left out.
	if err := h.event(ctxT(t, 10*time.Second), wireEvent{Kind: "start", Time: "2026-12-11T10:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	if e := hub.eventList()[1]; e["reason"] != nil || e["actions"] != nil {
		t.Errorf("%v", e)
	}
}

func TestEventToAnOldHub(t *testing.T) {
	id, rec := newHostIdentity(t)
	hub := newFakeHub(t, rec)
	hub.setEventStatus(http.StatusNotFound)
	h := newTestHubClient(t, hub, id)
	if err := h.event(ctxT(t, 10*time.Second), wireEvent{Kind: "start", Time: "2026-12-11T10:00:00Z"}); !errors.Is(err, errNoConsole) {
		t.Errorf("%v", err)
	}
	hub.setEventStatus(http.StatusTooManyRequests)
	err := h.event(ctxT(t, 10*time.Second), wireEvent{Kind: "start", Time: "2026-12-11T10:00:00Z"})
	var he *agent.HubError
	if !errors.As(err, &he) || he.Status != 429 {
		t.Errorf("%v", err)
	}
}

func TestSuspend(t *testing.T) {
	h := &hubClient{}
	now := time.Now()
	if h.suspended(now) {
		t.Error("suspended at the start")
	}
	// a minute, then twice as long each time, never more than the most
	for i, want := range []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 5 * time.Minute, 5 * time.Minute} {
		if got := h.suspend(now, time.Minute, 5*time.Minute); got != want {
			t.Errorf("suspension %d: %v, want %v", i, got, want)
		}
		if !h.suspended(now.Add(want-time.Second)) || h.suspended(now.Add(want)) {
			t.Errorf("suspension %d: window", i)
		}
	}
	// an attach that the hub accepted starts the count again
	h.accepted()
	if got := h.suspend(now, time.Minute, 5*time.Minute); got != time.Minute {
		t.Errorf("after an accepted attach: %v", got)
	}
}
