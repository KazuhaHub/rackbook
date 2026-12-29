// Package modules holds the server side of the modules panel
// (docs/modules.md, section 7): the run history and "run now" requests kept in
// the state directory, the edit of a module's settings in rackbook.yml, and the
// preview of what a settings change does to the ledger.
package modules

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/kazuhahub/rackbook/internal/fsutil"
	"github.com/kazuhahub/rackbook/modsettings"
)

const stateVersion = 1

// Request is a "run now" request that no run has answered yet.
type Request struct {
	ID        string    `json:"id"`
	Requested time.Time `json:"requested"`
	By        string    `json:"by,omitempty"`
}

type moduleState struct {
	Runs    []modsettings.Run `json:"runs"` // oldest first
	Request *Request          `json:"request,omitempty"`
	// LastOK outlives the kept runs: a module that fails every hour pushes its last success out of them.
	LastOK *time.Time `json:"lastOk,omitempty"`
}

type fileData struct {
	Version int                     `json:"version"`
	Modules map[string]*moduleState `json:"modules"`
}

// State keeps the runs and requests of every module. With a Path it is a JSON
// file (modules.json in serve --state-dir) that is rewritten atomically after
// every change; without one it lives in memory until the server stops. What a
// certs module last found is kept in its own file (module-certs.json) in the
// same directory, so modules.json stays small. Neither file holds secrets.
type State struct {
	// Path is the file; empty = memory only.
	Path string
	// Now is the clock; nil = time.Now.
	Now func() time.Time

	mu     sync.Mutex
	data   fileData
	loaded bool

	certs       certsData
	certsLoaded bool
}

const certsFile = "module-certs.json"

type certsData struct {
	Version int `json:"version"`
	// Modules maps a module name to its last detail. A stored detail is never changed, only replaced.
	Modules map[string]*modsettings.CertsDetail `json:"modules"`
}

func (s *State) certsPath() string { return filepath.Join(filepath.Dir(s.Path), certsFile) }

// loadCerts reads the detail file once, with the rules of load.
func (s *State) loadCerts() {
	if s.certsLoaded {
		return
	}
	s.certsLoaded = true
	s.certs = certsData{Version: stateVersion, Modules: map[string]*modsettings.CertsDetail{}}
	if s.Path == "" {
		return
	}
	b, err := os.ReadFile(s.certsPath())
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err == nil {
		var d certsData
		if err = json.Unmarshal(b, &d); err == nil && d.Version == stateVersion {
			if d.Modules != nil {
				s.certs = d
			}
			return
		} else if err == nil {
			err = fmt.Errorf("unsupported version %d", d.Version)
		}
	}
	slog.Warn("certificate checks not read, starting empty", "file", s.certsPath(), "err", err)
}

func (s *State) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// load reads the file once. A missing file starts empty; an unreadable or
// corrupt one is logged and also starts empty (the history is a convenience,
// and the next change replaces the file).
func (s *State) load() {
	if s.loaded {
		return
	}
	s.loaded = true
	s.data = fileData{Version: stateVersion, Modules: map[string]*moduleState{}}
	if s.Path == "" {
		return
	}
	b, err := os.ReadFile(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err == nil {
		var d fileData
		if err = json.Unmarshal(b, &d); err == nil && d.Version == stateVersion {
			if d.Modules != nil {
				s.data = d
			}
			for _, m := range s.data.Modules {
				seedLastOK(m)
			}
			return
		} else if err == nil {
			err = fmt.Errorf("unsupported version %d", d.Version)
		}
	}
	slog.Warn("module state not read, starting empty", "file", s.Path, "err", err)
}

// noteOK moves LastOK to the start of r if r is a newer success.
func (m *moduleState) noteOK(r modsettings.Run) {
	if r.Status == modsettings.StatusOK && (m.LastOK == nil || r.Started.After(*m.LastOK)) {
		t := r.Started
		m.LastOK = &t
	}
}

// seedLastOK takes LastOK from the kept runs, for a file written before it was
// kept: later runs would push the success out of them.
func seedLastOK(m *moduleState) {
	if m == nil {
		return
	}
	for _, r := range m.Runs {
		m.noteOK(r)
	}
}

func (s *State) mod(name string) *moduleState {
	m := s.data.Modules[name]
	if m == nil {
		m = &moduleState{}
		s.data.Modules[name] = m
	}
	return m
}

// save writes the file atomically.
func (s *State) save() error {
	if s.Path == "" {
		return nil
	}
	b, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(s.Path, append(b, '\n'), 0o600)
}

// Runs returns the kept runs of a module, newest first.
func (s *State) Runs(name string) []modsettings.Run {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	var out []modsettings.Run
	if m := s.data.Modules[name]; m != nil {
		for i := len(m.Runs) - 1; i >= 0; i-- {
			out = append(out, m.Runs[i])
		}
	}
	return out
}

// LastRun is the newest run, or nil.
func (s *State) LastRun(name string) *modsettings.Run {
	if r := s.Runs(name); len(r) > 0 {
		return &r[0]
	}
	return nil
}

// LastOK is when the module last started a successful run (zero = never). It
// is the start, not the end, so a run that spans a daily slot does not use up
// the slot after it.
func (s *State) LastOK(name string) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	if m := s.data.Modules[name]; m != nil && m.LastOK != nil {
		return *m.LastOK
	}
	return time.Time{}
}

// AddRun records a run the module reported. Rules:
//   - only the newest MaxRuns runs are kept;
//   - a skipped run that follows a skipped run replaces it, so a paused module
//     that checks every hour does not push the real history out;
//   - a run that names the pending request clears it.
func (s *State) AddRun(name string, r modsettings.Run) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addRun(name, r)
}

// AddReport records a run as AddRun does and, when the report carries what a
// certs module found, replaces the module's detail with it. A check keeps the
// time it has been in its state (Since, set here) while the state and whether
// it is a problem stay the same. A run without detail leaves the old one.
func (s *State) AddReport(name string, rep modsettings.RunReport) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rep.Certs != nil {
		if err := s.setDetail(name, *rep.Certs); err != nil {
			return err
		}
	}
	return s.addRun(name, rep.Run)
}

func (s *State) setDetail(name string, d modsettings.CertsDetail) error {
	s.loadCerts()
	old := s.certs.Modules[name]
	before := map[string]modsettings.CertCheck{}
	if old != nil {
		for _, c := range old.Checks {
			before[c.Record] = c
		}
	}
	now := s.now().UTC().Truncate(time.Second)
	d.Seen = now // both times are the server's, so they compare
	// the lists are always lists in the answer, never null
	d.Certs = append([]modsettings.CertInfo{}, d.Certs...)
	d.Checks = append([]modsettings.CertCheck{}, d.Checks...)
	for i := range d.Checks {
		c := &d.Checks[i]
		if c.Sources == nil {
			c.Sources = []modsettings.CertSource{}
		}
		c.Since = now
		if p, ok := before[c.Record]; ok && p.State == c.State && p.Problem == c.Problem {
			c.Since = p.Since
		}
	}
	s.certs.Modules[name] = &d
	if s.Path == "" {
		return nil
	}
	b, err := json.Marshal(s.certs)
	if err == nil {
		err = fsutil.WriteFileAtomic(s.certsPath(), append(b, '\n'), 0o600)
	}
	if err != nil { // keep memory and disk the same
		if old == nil {
			delete(s.certs.Modules, name)
		} else {
			s.certs.Modules[name] = old
		}
	}
	return err
}

// Detail returns what the module last reported about its certificates, or nil.
// The result is shared; do not change it.
func (s *State) Detail(name string) *modsettings.CertsDetail {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadCerts()
	return s.certs.Modules[name]
}

// addRun is AddRun with the lock held.
func (s *State) addRun(name string, r modsettings.Run) error {
	s.load()
	m := s.mod(name)
	m.noteOK(r)
	if n := len(m.Runs); n > 0 && r.Status == modsettings.StatusSkipped && m.Runs[n-1].Status == modsettings.StatusSkipped {
		m.Runs[n-1] = r
	} else {
		m.Runs = append(m.Runs, r)
	}
	if len(m.Runs) > modsettings.MaxRuns {
		m.Runs = append([]modsettings.Run(nil), m.Runs[len(m.Runs)-modsettings.MaxRuns:]...)
	}
	if m.Request != nil && r.RunRequest == m.Request.ID && r.Status != modsettings.StatusSkipped {
		m.Request = nil
	}
	return s.save()
}

// Pending returns the waiting "run now" request, or nil.
func (s *State) Pending(name string) *Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	if m := s.data.Modules[name]; m != nil && m.Request != nil {
		r := *m.Request
		return &r
	}
	return nil
}

// Request stores a "run now" request for the module and returns it. A request
// that is already waiting is replaced, with a new id: at most one waits, and a
// run that was in progress when this one was asked for cannot clear it.
func (s *State) Request(name, by string) (Request, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.load()
	m := s.mod(name)
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return Request{}, err
	}
	previous := m.Request
	m.Request = &Request{ID: hex.EncodeToString(b[:]), Requested: s.now().UTC().Truncate(time.Second), By: by}
	if err := s.save(); err != nil {
		m.Request = previous
		return Request{}, err
	}
	return *m.Request, nil
}
