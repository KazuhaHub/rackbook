//go:build linux

package console

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/kazuhahub/rackbook/internal/fleet/agent"
	"github.com/kazuhahub/rackbook/internal/fleet/hubtrust"
	"github.com/kazuhahub/rackbook/internal/fleet/logx"
)

const (
	// holdWatchdog cancels an attach that has no answer: the hub holds for 4 minutes, and answers 204 at the end.
	holdWatchdog = 5*time.Minute + 30*time.Second
	maxSmall     = 64 << 10
	// SessionHeader carries the hub's session id in the answer of a paired attach.
	SessionHeader = "X-Infra-Console-Session"
	nonceHeader   = "X-Infra-Nonce"
)

// errNoConsole means the hub has no console endpoints (an older hub): it answered 404 without an error code of its own.
var errNoConsole = errors.New("the hub has no console endpoints")

// hubClient talks to one hub for the console. It has its own transport: nothing is shared with the clients of the apply
// cycle. HTTP/2 only (the attach is a full duplex stream), pings to keep the path alive during a long idle stretch, no
// proxy, no redirects.
type hubClient struct {
	url    string
	host   string
	id     *agent.Identity
	client *http.Client

	mu             sync.Mutex
	noConsoleUntil time.Time
	noConsoleWait  time.Duration // how long the last 404 suspended this hub; 0 after an attach it accepted
	watchdog       time.Duration
}

func newHubClient(rawURL string, pins []string, host string, id *agent.Identity) (*hubClient, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	var protos http.Protocols
	protos.SetHTTP2(true)
	tr := &http.Transport{
		TLSClientConfig:     hubtrust.Verifier{Pins: pins, Host: u.Hostname()}.TLSConfig(),
		Proxy:               nil,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 20 * time.Second,
		ForceAttemptHTTP2:   true,
		Protocols:           &protos,
		HTTP2:               &http.HTTP2Config{SendPingTimeout: 45 * time.Second, PingTimeout: 15 * time.Second},
	}
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &hubClient{url: rawURL, host: host, id: id, watchdog: holdWatchdog,
		client: &http.Client{Transport: tr, CheckRedirect: noRedirect}}, nil
}

func (h *hubClient) suspended(now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return now.Before(h.noConsoleUntil)
}

// suspend leaves this hub alone after a 404: first for first, then twice as long each time, up to most. It returns how long.
// The count is this hub's own: another hub that the settings name later starts at first.
func (h *hubClient) suspend(now time.Time, first, most time.Duration) time.Duration {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.noConsoleWait <= 0 {
		h.noConsoleWait = first
	} else {
		h.noConsoleWait = min(h.noConsoleWait*2, most)
	}
	h.noConsoleUntil = now.Add(h.noConsoleWait)
	return h.noConsoleWait
}

// accepted says that the hub took an attach: the next 404 starts the count again.
func (h *hubClient) accepted() {
	h.mu.Lock()
	h.noConsoleWait = 0
	h.mu.Unlock()
}

// hubErr turns an error answer into a HubError, or errNoConsole for a 404 that is not the hub's own.
func hubErr(status int, data []byte, console bool) error {
	var doc struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(data, &doc)
	if console && status == http.StatusNotFound && (doc.Error.Code == "" || doc.Error.Code == "not_found") {
		return errNoConsole
	}
	return &agent.HubError{Status: status, Code: doc.Error.Code}
}

// small makes a request whose answer is short, and returns the answer for any status.
func (h *hubClient) small(ctx context.Context, path, contentType string, hdr map[string]string, body []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "infra-agent")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSmall+1))
	if err != nil {
		return 0, nil, err
	}
	if len(data) > maxSmall {
		return 0, nil, errors.New("the answer is too large")
	}
	return resp.StatusCode, data, nil
}

// challenge asks the hub for a challenge (format 2) and returns the nonce, decrypted with the host's age key.
func (h *hubClient) challenge(ctx context.Context) (string, error) {
	body, _ := json.Marshal(map[string]any{"host": h.host, "format": 2})
	status, data, err := h.small(ctx, "/v1/challenge", "application/json", nil, body)
	if err != nil {
		return "", fmt.Errorf("challenge: %w", err)
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("challenge: %w", hubErr(status, data, false))
	}
	var ch struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(data, &ch); err != nil || ch.Challenge == "" {
		return "", errors.New("challenge: the answer has no challenge")
	}
	nonce, err := agent.DecryptChallenge(h.id, ch.Challenge)
	if err != nil {
		return "", err
	}
	logx.AddRecent(nonce)
	return nonce, nil
}

// attachResult is what a held attach request ended with.
type attachResult struct {
	// Paired is false for a 204: nobody asked for this host before the hold ended.
	Paired  bool
	Session string
	// Conn carries the inner channel (valid when Paired); closing it ends the request.
	Conn net.Conn
}

// attach opens POST /v1/console/attach/<host> with the nonce and waits for the hub's answer. A 204 means no pairing; a
// 200 means paired, and the bodies are the stream. The request ends when ctx ends.
func (h *hubClient) attach(ctx context.Context, nonce string) (*attachResult, error) {
	actx, cancel := context.WithCancel(ctx)
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(actx, http.MethodPost, h.url+"/v1/console/attach/"+url.PathEscape(h.host), pr)
	if err != nil {
		cancel()
		pr.Close()
		return nil, err
	}
	req.ContentLength = -1
	req.Header.Set(nonceHeader, nonce)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("User-Agent", "infra-agent")
	wd := time.AfterFunc(h.watchdog, cancel)
	resp, err := h.client.Do(req)
	timedOut := !wd.Stop()
	fail := func(err error) (*attachResult, error) {
		cancel()
		pw.Close()
		return nil, err
	}
	if err != nil {
		if timedOut && ctx.Err() == nil {
			return fail(errors.New("attach: no answer from the hub within the hold time"))
		}
		return fail(fmt.Errorf("attach: %w", err))
	}
	switch resp.StatusCode {
	case http.StatusNoContent:
		resp.Body.Close()
		cancel()
		pw.Close()
		return &attachResult{}, nil
	case http.StatusOK:
		if resp.ProtoMajor != 2 {
			resp.Body.Close()
			return fail(errors.New("attach: the hub did not answer over HTTP/2"))
		}
		sid := resp.Header.Get(SessionHeader)
		if len(sid) != 32 || !hexRe.MatchString(sid) {
			resp.Body.Close()
			return fail(errors.New("attach: the hub's session id is not 32 hex digits"))
		}
		return &attachResult{Paired: true, Session: sid, Conn: newStreamConn(resp.Body, pw, cancel)}, nil
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxSmall))
	resp.Body.Close()
	return fail(hubErr(resp.StatusCode, data, true))
}

// wireEvent is the "event" object of POST /v1/console/event.
type wireEvent struct {
	Kind    string   `json:"kind"`
	Session string   `json:"session"`
	Who     string   `json:"who"`
	Ref     string   `json:"ref"`
	Time    string   `json:"time"`
	Reason  string   `json:"reason,omitempty"`
	Actions []string `json:"actions,omitempty"`
}

// event reports ev to the hub (a witness): a challenge, then the event.
func (h *hubClient) event(ctx context.Context, ev wireEvent) error {
	nonce, err := h.challenge(ctx)
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{"apiVersion": "v1", "host": h.host, "nonce": nonce, "event": ev})
	if err != nil {
		return err
	}
	status, data, err := h.small(ctx, "/v1/console/event", "application/json", nil, body)
	if err != nil {
		return fmt.Errorf("event: %w", err)
	}
	if status != http.StatusOK {
		if e := hubErr(status, data, true); errors.Is(e, errNoConsole) {
			return e
		} else {
			return fmt.Errorf("event: %w", e)
		}
	}
	return nil
}
