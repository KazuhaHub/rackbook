//go:build linux

package console

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/kazuhahub/rackbook/internal/fleet/hubtrust"
)

// fakeHub is a hub with the console endpoints, as plan point 1 specifies them: HTTP/2 only for the attach, a nonce from
// /v1/challenge for the attach and for the event, 204 after the hold, 200 with a session header when paired.
type fakeHub struct {
	t         *testing.T
	srv       *httptest.Server
	URL       string
	Pin       string
	recipient age.Recipient

	mu       sync.Mutex
	nonces   map[string]bool
	requests []string
	events   []map[string]any
	attaches []attachInfo
	// plain builds the plaintext of a challenge from a nonce (default: the format 2 prefix and the nonce).
	plain func(nonce []byte) []byte
	// attachFn answers an attach whose nonce was good (default: 204 at once).
	attachFn func(w http.ResponseWriter, r *http.Request)
	// eventStatus is the status of an event (default 200); 404 answers without a code.
	eventStatus int
	// failEvents answers that many events with 500 before eventStatus applies; failedEvents counts them.
	failEvents   int
	failedEvents int
	challenges   int
	// noConsole makes every console path a plain 404, as an old hub does.
	noConsole bool
}

type attachInfo struct {
	Proto       int
	Nonce       string
	ContentType string
	Path        string
	UserAgent   string
	At          time.Time
}

func newFakeHub(t *testing.T, recipient age.Recipient) *fakeHub {
	t.Helper()
	h := &fakeHub{t: t, recipient: recipient, nonces: map[string]bool{}}
	h.srv = httptest.NewUnstartedServer(http.HandlerFunc(h.serve))
	h.srv.EnableHTTP2 = true
	h.srv.StartTLS()
	t.Cleanup(h.srv.Close)
	h.URL = h.srv.URL
	h.Pin = hubtrust.Pin(h.srv.Certificate())
	return h
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func errJSON(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]any{"apiVersion": "v1", "error": map[string]any{"code": code}})
}

func (h *fakeHub) takeNonce(n string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	ok := h.nonces[n]
	delete(h.nonces, n)
	return ok
}

func (h *fakeHub) serve(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	h.requests = append(h.requests, r.Method+" "+r.URL.Path)
	noConsole := h.noConsole
	h.mu.Unlock()
	switch {
	case r.URL.Path == "/v1/challenge" && r.Method == http.MethodPost:
		var req struct {
			Host   string `json:"host"`
			Format int    `json:"format"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil || req.Format != 2 || req.Host == "" {
			errJSON(w, http.StatusBadRequest, "bad_request")
			return
		}
		nonce := randBytes(32)
		h.mu.Lock()
		h.nonces[hex.EncodeToString(nonce)] = true
		h.challenges++
		plain := h.plain
		h.mu.Unlock()
		pt := append([]byte("infra-hub challenge v2\n"), nonce...)
		if plain != nil {
			pt = plain(nonce)
		}
		writeJSON(w, http.StatusOK, map[string]any{"apiVersion": "v1", "challenge": encryptTo(h.t, h.recipient, pt)})
	case strings.HasPrefix(r.URL.Path, "/v1/console/attach/"):
		if noConsole {
			errJSON(w, http.StatusNotFound, "not_found")
			return
		}
		if r.ProtoMajor != 2 {
			errJSON(w, http.StatusBadRequest, "http2_required")
			return
		}
		nonce := r.Header.Get("X-Infra-Nonce")
		h.mu.Lock()
		h.attaches = append(h.attaches, attachInfo{Proto: r.ProtoMajor, Nonce: nonce, ContentType: r.Header.Get("Content-Type"), Path: r.URL.Path, UserAgent: r.UserAgent(), At: time.Now()})
		fn := h.attachFn
		h.mu.Unlock()
		if !h.takeNonce(nonce) {
			errJSON(w, http.StatusUnauthorized, "bad_nonce")
			return
		}
		if fn == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		fn(w, r)
	case r.URL.Path == "/v1/console/event":
		if noConsole {
			errJSON(w, http.StatusNotFound, "not_found")
			return
		}
		var doc struct {
			APIVersion string         `json:"apiVersion"`
			Host       string         `json:"host"`
			Nonce      string         `json:"nonce"`
			Event      map[string]any `json:"event"`
		}
		dec := json.NewDecoder(io.LimitReader(r.Body, 4096))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&doc); err != nil || doc.APIVersion != "v1" {
			errJSON(w, http.StatusBadRequest, "bad_event")
			return
		}
		if !h.takeNonce(doc.Nonce) {
			errJSON(w, http.StatusUnauthorized, "bad_nonce")
			return
		}
		h.mu.Lock()
		status := h.eventStatus
		if h.failEvents > 0 {
			h.failEvents--
			h.failedEvents++
			status = http.StatusInternalServerError
		}
		if status == 0 || status == http.StatusOK {
			doc.Event["host"] = doc.Host
			doc.Event["_at"] = time.Now().UnixNano() // when the hub got it (tests compare it with other things)
			h.events = append(h.events, doc.Event)
		}
		h.mu.Unlock()
		switch status {
		case 0, http.StatusOK:
			writeJSON(w, http.StatusOK, map[string]any{"apiVersion": "v1", "status": "ok"})
		case http.StatusNotFound:
			http.NotFound(w, r)
		default:
			errJSON(w, status, "bad_event")
		}
	default:
		errJSON(w, http.StatusNotFound, "not_found")
	}
}

// The fields above are written by the server's goroutines under mu, so a test reads and changes them only through
// these methods.
func (h *fakeHub) challengeCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.challenges
}

func (h *fakeHub) requestList() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.requests...)
}

func (h *fakeHub) attachList() []attachInfo {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]attachInfo(nil), h.attaches...)
}

func (h *fakeHub) issued(nonce string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.nonces[nonce]
}

func (h *fakeHub) setAttachFn(fn func(w http.ResponseWriter, r *http.Request)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.attachFn = fn
}

func (h *fakeHub) getAttachFn() func(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.attachFn
}

func (h *fakeHub) setEventStatus(status int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.eventStatus = status
}

func (h *fakeHub) setNoConsole(v bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.noConsole = v
}

func (h *fakeHub) setPlain(fn func(nonce []byte) []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.plain = fn
}

func (h *fakeHub) countRequests(prefix string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, r := range h.requests {
		if strings.Contains(r, prefix) {
			n++
		}
	}
	return n
}

func (h *fakeHub) eventList() []map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]map[string]any(nil), h.events...)
}

// eventKinds are the kinds of the events so far.
func (h *fakeHub) eventKinds() []string {
	var ks []string
	for _, e := range h.eventList() {
		ks = append(ks, e["kind"].(string))
	}
	return ks
}

func (h *fakeHub) waitEvents(n int) []map[string]any {
	h.t.Helper()
	waitFor(h.t, 10*time.Second, "witness events", func() bool { return len(h.eventList()) >= n })
	return h.eventList()
}

// pairedStream is the two bodies of a paired attach, as the hub sees them.
type pairedStream struct {
	Session string
	r       io.Reader
	w       io.Writer
	fl      *http.ResponseController
	done    chan struct{}
	once    sync.Once
	wmu     sync.Mutex // serializes the writes and guards ended
	ended   bool       // the hub's handler has returned
	rdl     time.Time
	mu      sync.Mutex
}

// pairWith makes the hub answer every attach with a pairing, and hands each stream to the returned channel.
func (h *fakeHub) pairWith(session string) <-chan *pairedStream {
	ch := make(chan *pairedStream, 4)
	h.mu.Lock()
	h.attachFn = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(SessionHeader, session)
		w.WriteHeader(http.StatusOK)
		fl := http.NewResponseController(w)
		fl.Flush()
		ps := &pairedStream{Session: session, r: r.Body, w: w, fl: fl, done: make(chan struct{})}
		ch <- ps
		select {
		case <-ps.done:
		case <-r.Context().Done():
		}
		// The ResponseWriter must not be touched once the handler returns (the server flushes it then): from here on a write
		// that is still on its way is refused.
		ps.finish()
	}
	h.mu.Unlock()
	return ch
}

// Conn is the stream as a net.Conn (the Rackbook end of the hub's splice).
func (p *pairedStream) Conn() net.Conn { return &pairedConn{p: p} }

// finish is called by the hub's handler before it returns. It waits for a write in progress, and later writes fail.
func (p *pairedStream) finish() {
	// A write that is blocked on a peer that does not read must not hold the handler (and the test) for ever: a deadline in the
	// past makes it fail, and the lock is then free.
	_ = p.fl.SetWriteDeadline(time.Now())
	p.wmu.Lock()
	p.ended = true
	p.wmu.Unlock()
}

// flush sends what was written, unless the handler has returned.
func (p *pairedStream) flush() {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	if !p.ended {
		p.fl.Flush()
	}
}

func (p *pairedStream) close() { p.once.Do(func() { close(p.done) }) }

type pairedConn struct{ p *pairedStream }

func (c *pairedConn) Read(b []byte) (int, error) {
	c.p.mu.Lock()
	dl := c.p.rdl
	c.p.mu.Unlock()
	if dl.IsZero() {
		return c.p.r.Read(b)
	}
	type res struct {
		n   int
		err error
	}
	ch := make(chan res, 1)
	buf := make([]byte, len(b))
	go func() {
		n, err := c.p.r.Read(buf)
		ch <- res{n, err}
	}()
	select {
	case r := <-ch:
		copy(b, buf[:r.n])
		return r.n, r.err
	case <-time.After(time.Until(dl)):
		return 0, os.ErrDeadlineExceeded
	}
}

func (c *pairedConn) Write(b []byte) (int, error) {
	c.p.wmu.Lock()
	defer c.p.wmu.Unlock()
	if c.p.ended {
		return 0, io.ErrClosedPipe
	}
	n, err := c.p.w.Write(b)
	if err == nil {
		err = c.p.fl.Flush()
	}
	return n, err
}
func (c *pairedConn) Close() error                  { c.p.close(); return nil }
func (c *pairedConn) LocalAddr() net.Addr           { return streamAddr{} }
func (c *pairedConn) RemoteAddr() net.Addr          { return streamAddr{} }
func (c *pairedConn) SetDeadline(t time.Time) error { c.SetReadDeadline(t); return nil }
func (c *pairedConn) SetReadDeadline(t time.Time) error {
	c.p.mu.Lock()
	c.p.rdl = t
	c.p.mu.Unlock()
	return nil
}
func (c *pairedConn) SetWriteDeadline(t time.Time) error { return nil }

func (h *fakeHub) failNextEvents(n int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.failEvents = n
}

func (h *fakeHub) failedEventCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.failedEvents
}
