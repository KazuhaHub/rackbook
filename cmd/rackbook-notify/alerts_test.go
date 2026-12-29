package main

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/modsettings"
)

func TestDigestListsAProblemOnceAndOnlyAfterTwentyHours(t *testing.T) {
	e, h := webhookEnv(t)
	e.rb.set()
	since := func(age time.Duration) time.Time { return panelNow.Add(-age) }
	status := func(state string, age time.Duration) {
		e.rb.status = []modsettings.ModuleStatus{{Name: "certs", Type: "certs", Problems: []modsettings.ModuleProblem{{Record: "tls-a", State: state, Since: since(age), Seen: panelNow}}}}
	}
	cycle := func() string {
		t.Helper()
		e.panel(map[string]any{"language": "en-US"}, time.Time{}, "r")
		before := len(h.calls)
		e.cycle(t, options{})
		if len(h.calls) == before {
			return ""
		}
		return h.calls[len(h.calls)-1]["text"].(string)
	}
	status("read_failed", 19*time.Hour)
	if got := cycle(); got != "" {
		t.Fatalf("a fresh problem was mailed:\n%s", got)
	}
	status("read_failed", 20*time.Hour)
	got := cycle()
	for _, want := range []string{"1 certificate needs attention", "These certificates need attention:", "tls-a", "Could not be read", "/modules/certs"} {
		if !strings.Contains(got, want) {
			t.Errorf("digest lacks %q:\n%s", want, got)
		}
	}
	if runs := e.reported(); runs[len(runs)-1].Counts.Sent != 1 {
		t.Errorf("sent %+v", runs[len(runs)-1].Counts)
	}
	if got := cycle(); got != "" {
		t.Fatalf("reported twice:\n%s", got)
	}
	// another state for a short while, then the reported one again: nothing new
	status("timeout_like", time.Hour)
	if got := cycle(); got != "" {
		t.Fatalf("%s", got)
	}
	status("read_failed", 30*time.Hour)
	if got := cycle(); got != "" {
		t.Fatalf("a passing change of state repeated the report:\n%s", got)
	}
	// a new state that stays is reported; an unknown one by its code
	status("something_new", 21*time.Hour)
	if got := cycle(); !strings.Contains(got, "something_new") {
		t.Fatalf("%q", got)
	}
	// resolved: forgotten
	e.rb.status[0].Problems = nil
	cycle()
	if st, _ := loadState(e.stat); len(st.FailedSeen) != 0 {
		t.Fatalf("%v", st.FailedSeen)
	}
}

// A problem is mailed only when a later check found it too: its age alone says
// nothing while the module does not check (paused, stopped, or runs without detail).
func TestDigestWaitsForALaterCheckToConfirmAProblem(t *testing.T) {
	e, h := webhookEnv(t)
	e.rb.set()
	found := panelNow.Add(-21 * time.Hour)
	cycle := func(seen time.Time, paused bool, last string) int {
		t.Helper()
		e.rb.status = []modsettings.ModuleStatus{{Name: "certs", Type: "certs", Paused: paused, LastRun: &modsettings.Run{Status: last, Finished: found},
			Problems: []modsettings.ModuleProblem{{Record: "tls-a", State: "read_failed", Since: found, Seen: seen}}}}
		e.panel(map[string]any{"language": "en-US"}, time.Time{}, "r")
		before := len(h.calls)
		e.cycle(t, options{})
		return len(h.calls) - before
	}
	for name, n := range map[string]int{
		"no later check":            cycle(found, false, modsettings.StatusOK),
		"paused":                    cycle(found, true, modsettings.StatusSkipped),
		"a manual check soon after": cycle(found.Add(time.Hour), false, modsettings.StatusOK),
	} {
		if n != 0 {
			t.Errorf("%s: mailed", name)
		}
	}
	if n := cycle(found, false, modsettings.StatusFailed); n != 1 || strings.Contains(h.calls[len(h.calls)-1]["text"].(string), "tls-a") {
		t.Fatalf("a failed run without detail mails the failure alone: %d %v", n, h.calls)
	}
	if n := cycle(found.Add(24*time.Hour), false, modsettings.StatusOK); n != 1 || !strings.Contains(h.calls[len(h.calls)-1]["text"].(string), "tls-a") {
		t.Fatalf("the next daily check confirms it: %d %v", n, h.calls)
	}
	if n := cycle(found.Add(24*time.Hour), false, modsettings.StatusOK); n != 0 {
		t.Fatal("reported twice")
	}
}

func TestDigestListsAStoppedModuleOnce(t *testing.T) {
	e, h := webhookEnv(t)
	e.rb.set()
	last := panelNow.Add(-50 * time.Hour)
	e.rb.status = []modsettings.ModuleStatus{
		{Name: "certs", Type: "certs", Stale: true, LastOK: last, Problems: []modsettings.ModuleProblem{{Record: "stale", State: "duplicate", Other: "tls-b", Since: last, Seen: panelNow}}},
		{Name: "notify", Type: "notify", Stale: true, LastOK: last},
	}
	// an old state file, from before these keys, still loads
	if err := os.WriteFile(e.stat, []byte(`{"version":1,"items":{},"failed_seen":{"entra":"2026-11-17T04:00:05Z"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		e.panel(map[string]any{"language": "zh-TW"}, time.Time{}, "r")
		e.cycle(t, options{})
	}
	if len(h.calls) != 1 {
		t.Fatalf("calls %d", len(h.calls))
	}
	text := h.calls[0]["text"].(string)
	for _, want := range []string{"1 張憑證需要處理，1 個模組已停止執行", "紀錄 tls-b 已登記這張憑證", "以下模組已有兩天沒有成功執行：", "/modules/certs"} {
		if !strings.Contains(text, want) {
			t.Errorf("digest lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "/modules/notify") {
		t.Errorf("the notify module reports itself:\n%s", text)
	}
	st, _ := loadState(e.stat)
	if st.FailedSeen["certs//stale"] != "duplicate" || st.FailedSeen["certs/stale"] != last.Format(time.RFC3339) {
		t.Fatalf("%v", st.FailedSeen)
	}
}
