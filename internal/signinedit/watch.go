package signinedit

import (
	"slices"
	"sync"

	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/config"
)

// Watcher writes settings_changed with cause config for a change of the sign-in settings that did not come from the
// console: a push that a pull brought in, or a hand edit (docs/design-local-accounts.md, 2.1 and 10). It compares the
// settings in force with the ones it saw last; a save from the console runs inside Do, which takes what the save wrote as seen
// without an event of its own, because the console writes its own.
type Watcher struct {
	// Config is the current rackbook.yml.
	Config func() *config.Config
	// Record writes an event (audit.Log.Record).
	Record func(audit.Event)
	// Head names the commit the clone is at ("" when unknown); optional.
	Head func() string

	mu     sync.Mutex
	last   *Settings
	lastTI []string // the trusted outside issuers (auth.mcp.trusted_issuers), which the console shows and does not edit
}

// TrustedIssuers lists the outside issuers /mcp trusts, one line each ("<issuer> (alias, kind)"), sorted.
func TrustedIssuers(cfg *config.Config) []string {
	var out []string
	for _, t := range cfg.Auth.MCP.TrustedIssuers {
		kind := t.Kind
		if kind == "" {
			kind = config.KindOAuth
		}
		out = append(out, t.Issuer+" ("+t.Name()+", "+kind+")")
	}
	slices.Sort(out)
	return out
}

// Poll compares the settings in force with the last ones seen and records what changed. It reads memory only, apart from
// the audit line, and is meant to be called every few seconds.
func (w *Watcher) Poll() {
	w.mu.Lock()
	defer w.mu.Unlock()
	cfg := w.Config()
	if cfg == nil {
		return
	}
	now, nowTI := FromConfig(cfg), TrustedIssuers(cfg)
	if w.last == nil {
		w.last, w.lastTI = &now, nowTI
		return
	}
	changes := Diff(*w.last, now)
	added, removed := diffLines(w.lastTI, nowTI)
	w.last, w.lastTI = &now, nowTI
	if len(changes) == 0 && len(added)+len(removed) == 0 {
		return
	}
	hash := ""
	if w.Head != nil {
		hash = w.Head()
	}
	base := audit.Event{Cause: audit.CauseConfig, Hash: hash}
	for _, e := range Events(changes, base) {
		w.Record(e)
	}
	if len(added)+len(removed) > 0 {
		e := base
		e.Event, e.Area = "settings_changed", AreaTrustedIssuers
		for _, a := range added {
			e.Detail = append(e.Detail, "auth.mcp.trusted_issuers: + "+a)
		}
		for _, r := range removed {
			e.Detail = append(e.Detail, "auth.mcp.trusted_issuers: - "+r)
		}
		w.Record(e)
	}
}

func diffLines(before, after []string) (added, removed []string) {
	for _, a := range after {
		if !slices.Contains(before, a) {
			added = append(added, a)
		}
	}
	for _, b := range before {
		if !slices.Contains(after, b) {
			removed = append(removed, b)
		}
	}
	return added, removed
}

// Do runs f, which writes the settings, and takes the settings in force afterwards as seen. Poll waits while it runs.
func (w *Watcher) Do(f func()) {
	if w == nil {
		f()
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	f()
	if cfg := w.Config(); cfg != nil {
		s := FromConfig(cfg)
		w.last, w.lastTI = &s, TrustedIssuers(cfg)
	}
}

// maxDetail bounds the keys one event lists.
const maxDetail = 40

// Events makes one settings_changed event per area of the changes, from base (who did it, the cause, the commit).
// Detail lists the keys with old → new; none of the keys holds a secret.
func Events(changes []Change, base audit.Event) []audit.Event {
	var out []audit.Event
	for _, area := range Areas(changes) {
		e := base
		e.Event, e.Area, e.Detail = "settings_changed", area, nil
		for _, c := range changes {
			if c.Area != area {
				continue
			}
			if len(e.Detail) == maxDetail {
				e.Detail = append(e.Detail, "more…")
				break
			}
			e.Detail = append(e.Detail, "auth."+c.Path+": "+c.From+" → "+c.To)
		}
		out = append(out, e)
	}
	return out
}
