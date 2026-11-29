package signinedit

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/config"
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

// A change that was pulled and not yet polled when the console saves is recorded without the console's commit; one a poll sees by
// itself carries the head of the clone.
func TestAPulledChangeIsNotRecordedWithTheConsolesCommit(t *testing.T) {
	cfgA := load(t, baseBlock)
	cfgB := load(t, strings.Replace(baseBlock, "max: 10", "max: 6", 1))
	cfgC := load(t, strings.Replace(strings.Replace(baseBlock, "max: 10", "max: 4", 1), "provider: image", "provider: image\n    threshold: 9", 1))
	cur := cfgA
	var got []audit.Event
	w := &Watcher{Config: func() *config.Config { return cur }, Record: func(e audit.Event) { got = append(got, e) }, Head: func() string { return "HEAD-NOW" }}
	w.Poll()
	// the write took a push in on its way (max 10 -> 6), then the console's own change landed on top (max 6 -> 4)
	w.Do(func() []Change {
		cur = cfgC
		return []Change{{Path: "throttle.max", Area: AreaSecurity, From: "6", To: "4"}}
	})
	_ = cfgB
	if len(got) != 1 || got[0].Cause != "config" || got[0].Hash != "" || got[0].Area != AreaCaptcha || len(got[0].Detail) != 1 || !strings.Contains(got[0].Detail[0], "threshold") {
		t.Fatalf("%+v", got)
	}
	// the console's own value is its own event's business: nothing is recorded for it twice
	// a poll that sees a change by itself gives the head
	got = nil
	cur = cfgA
	w.Poll()
	if len(got) != 2 || got[0].Hash != "HEAD-NOW" || got[1].Hash != "HEAD-NOW" || got[0].Cause != "config" {
		t.Fatalf("%+v", got)
	}
}
