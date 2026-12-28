//go:build linux

package httpsapi

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/fleet/hubkey"
)

// blockingStore is a store whose Flush waits to be let go: a handler that is still writing the state file.
type blockingStore struct {
	*memStore
	entered  chan struct{}
	release  chan struct{}
	finished atomic.Bool
}

func (b *blockingStore) Flush() error {
	close(b.entered)
	<-b.release
	b.finished.Store(true)
	return nil
}

// Serve must not return while a handler whose client has gone is still running: a test (or a hub) that removes the
// state directory after Serve returns would otherwise find the handler writing into it.
func TestServeWaitsForHandlersOfGoneClients(t *testing.T) {
	h := newHub(t)
	nonce := h.challenge(t, "h1")
	bs := &blockingStore{memStore: h.store, entered: make(chan struct{}), release: make(chan struct{})}
	h.s.Reports = bs

	key, err := hubkey.Generate()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := hubkey.Certificate(key, []string{"127.0.0.1"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = h.s.Serve(ctx, ln, TLSConfig(func() *tls.Certificate { return cert }))
	}()

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true}}
	rctx, abandon := context.WithCancel(context.Background())
	defer abandon()
	req, _ := http.NewRequestWithContext(rctx, http.MethodPost, "https://"+ln.Addr().String()+"/v1/report", strings.NewReader(reportBodyFor("h1", nonce, goodReport)))
	req.Header.Set("Content-Type", "application/json")
	go func() {
		if resp, err := client.Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	select {
	case <-bs.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the report never reached the store")
	}
	abandon() // the client gives up and closes its connection
	client.CloseIdleConnections()
	stop()
	select {
	case <-served:
		t.Fatal("Serve returned while a handler was still running")
	case <-time.After(300 * time.Millisecond):
	}
	close(bs.release)
	select {
	case <-served:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after the handler finished")
	}
	if !bs.finished.Load() {
		t.Error("Serve returned before the handler finished")
	}
}
