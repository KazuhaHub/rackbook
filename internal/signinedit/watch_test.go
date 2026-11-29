package signinedit

import (
	"sync/atomic"
	"testing"
	"time"
)

// Poll's extra work (the check of single sign-on) runs under the lock of the console's own save: it cannot see a commit that
// landed while the client secret that goes with it is not stored yet.
func TestPollsExtraWorkWaitsForASave(t *testing.T) {
	t.Parallel()
	w := &Watcher{}
	var ran atomic.Bool
	inside := make(chan struct{})
	release := make(chan struct{})
	done := make(chan struct{})
	go func() {
		w.Do(func() []Change {
			close(inside)
			<-release
			return nil
		})
		close(done)
	}()
	<-inside
	polled := make(chan struct{})
	go func() {
		w.Poll(func() { ran.Store(true) })
		close(polled)
	}()
	time.Sleep(100 * time.Millisecond)
	if ran.Load() {
		t.Fatal("ran in the middle of a save")
	}
	close(release)
	<-done
	<-polled
	if !ran.Load() {
		t.Fatal("never ran")
	}
}
