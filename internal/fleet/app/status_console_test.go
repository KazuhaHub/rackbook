//go:build linux

package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/fleet/state"
)

func TestStatusShowsConsoleEvents(t *testing.T) {
	h := newHub(t)
	h.markMirrored(t)
	// Without events nothing about the console appears.
	_, plain, _ := run(t, "status", "--config", h.config, "--no-refs", "-o", "json")
	_, plainTable, _ := run(t, "status", "--config", h.config, "--no-refs")
	if strings.Contains(plain, "console") || strings.Contains(plainTable, "console") {
		t.Errorf("a hub without events mentions the console:\n%s\n%s", plain, plainTable)
	}
	st, err := state.LoadState(filepath.Join(h.dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	st.AddConsoleEvent("h1", state.ConsoleEvent{Kind: "start", Who: "alice@example.org", Time: "2026-11-19T08:10:00Z", ReceivedAt: "2026-11-19T08:10:01Z"})
	st.AddConsoleEvent("h1", state.ConsoleEvent{Kind: "end", Who: "alice@example.org", Time: "2026-11-19T08:12:00Z", ReceivedAt: "2026-11-19T08:12:01Z", Reason: "idle"})
	if err := st.Flush(); err != nil {
		t.Fatal(err)
	}
	code, out, errs := run(t, "status", "--config", h.config, "--no-refs", "-o", "json")
	if code != 0 {
		t.Fatalf("%d %s", code, errs)
	}
	var doc struct {
		Hosts []struct {
			Name    string
			Console []state.ConsoleEvent
		}
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Hosts) != 1 || len(doc.Hosts[0].Console) != 2 || doc.Hosts[0].Console[0].Kind != "start" || doc.Hosts[0].Console[1].Reason != "idle" {
		t.Errorf("hosts: %+v", doc.Hosts)
	}
	// The table has one line, from the newest event.
	_, table, _ := run(t, "status", "--config", h.config, "--no-refs")
	if strings.Count(table, "console:") != 1 || !strings.Contains(table, "  console: end 2026-11-19T08:12:00Z alice@example.org\n") {
		t.Errorf("table:\n%s", table)
	}
}

func TestCheckConfigShowsTheConsoleSocket(t *testing.T) {
	h := newHub(t)
	var m map[string]any
	data, _ := os.ReadFile(h.config)
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	if _, out, _ := runCheck(t, h.config); strings.Contains(out, "console") {
		t.Errorf("without a console block: %q", out)
	}
	m["console"] = map[string]any{"socket": "/run/infra-hub-console/console.sock"}
	data, _ = json.Marshal(m)
	if err := os.WriteFile(h.config, data, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runCheck(t, h.config)
	if code != 0 || !strings.Contains(out, "1 ip lists, console socket /run/infra-hub-console/console.sock\n") {
		t.Errorf("code %d stdout %q stderr %q", code, out, errs)
	}
	m["console"] = map[string]any{"socket": "relative.sock"}
	data, _ = json.Marshal(m)
	if err := os.WriteFile(h.config, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCheck(t, h.config); code != 1 {
		t.Errorf("a relative socket path: code %d", code)
	}
}
