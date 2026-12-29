package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/modsettings"
	"github.com/kazuhahub/rackbook/modules/rbclient"
)

// ledger is a mock of the parts of Rackbook the program calls.
type ledger struct {
	mu       sync.Mutex
	records  []rbclient.Record
	remote   modsettings.Remote
	reports  []modsettings.RunReport
	writes   []map[string]any
	edit     func() // what someone else did to the records when a write met a conflict
	refuse   int    // the status of every write, 0 = accept
	conflict int    // how many writes meet a conflict
	settings int    // the status of the settings call, 0 = 200
	list     int    // the status of the list call, 0 = 200
}

func (l *ledger) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case r.URL.Path == "/api/modules/certs/settings":
		if l.settings != 0 {
			w.WriteHeader(l.settings)
			return
		}
		_ = json.NewEncoder(w).Encode(l.remote)
	case r.URL.Path == "/api/modules/certs/runs":
		var rep modsettings.RunReport
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)) // as the server does
		d.DisallowUnknownFields()
		err := d.Decode(&rep)
		if err == nil && rep.Certs != nil {
			err = rep.Certs.Validate()
		}
		if err == nil {
			err = rep.Run.Validate(time.Now())
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		l.reports = append(l.reports, rep)
		w.WriteHeader(http.StatusCreated)
	case r.Method == http.MethodGet && r.URL.Path == "/api/c/credentials":
		if l.list != 0 {
			w.WriteHeader(l.list)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"records": l.records})
	case r.Method == http.MethodPut:
		var body struct {
			Data map[string]any `json:"data"`
			Hash string         `json:"hash"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if l.conflict > 0 {
			l.conflict--
			if l.edit != nil {
				l.edit()
			}
			w.WriteHeader(http.StatusConflict)
			return
		}
		if l.refuse != 0 {
			w.WriteHeader(l.refuse)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/api/c/credentials/")
		i := slices.IndexFunc(l.records, func(x rbclient.Record) bool { return x.ID == id })
		if i < 0 || l.records[i].Hash != body.Hash {
			w.WriteHeader(http.StatusConflict)
			return
		}
		l.writes = append(l.writes, body.Data)
		l.records[i] = rbclient.Record{ID: id, Hash: body.Hash + "+", Data: body.Data}
		_ = json.NewEncoder(w).Encode(l.records[i])
	default:
		http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusTeapot)
	}
}

func (l *ledger) last(t *testing.T) modsettings.RunReport {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.reports) == 0 {
		t.Fatal("no run was reported")
	}
	return l.reports[len(l.reports)-1]
}

func (l *ledger) set(f func()) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f()
}

// setup is a program configured against a mock ledger: one record handed to the
// module, monitored in a collected file and on a local TLS server.
type setup struct {
	ledger                 *ledger
	config, state, runtime string
	url                    string
	ca, leaf               *testCert
}

const certFile = "/srv/certs/www/fullchain.pem"

func newSetup(t *testing.T) *setup {
	t.Helper()
	now := time.Now()
	s := &setup{state: t.TempDir(), runtime: t.TempDir()}
	s.ca = newCA(t, "Example R1", "Example Trust")
	s.leaf = issue(t, s.ca, certSpec{cn: "example.org", names: []string{"example.org"}, notBefore: now.Add(-time.Hour), notAfter: now.AddDate(0, 3, 0)})
	address, _ := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{s.leaf.served(s.ca)}})
	port, err := strconv.Atoi(address[strings.LastIndex(address, ":")+1:])
	if err != nil {
		t.Fatal(err)
	}
	s.ledger = &ledger{
		records: []rbclient.Record{
			rec("ca-example", map[string]any{"name": "ca-example", "kind": "ca", "subject": "C=US, O=Example Trust, CN=Example R1", "fingerprint": fingerprint(s.ca.cert)}),
			rec("tls-www", map[string]any{"name": "tls-www", "kind": "tls_cert", "subject": "example.org", "issuer": "ca-example", "source": "certs", "expires": "2020-01-01", "notes": "kept"}),
		},
		remote: modsettings.Remote{Name: "certs", Type: modsettings.TypeCerts, Version: "v7", Fields: allFields, Settings: map[string]any{
			"certificates": []any{
				map[string]any{"record": "tls-www", "files": []any{certFile}, "online": []any{map[string]any{"host": "127.0.0.1", "port": port}}},
				map[string]any{"record": "tls-gone", "files": []any{"/etc/other.pem", "/srv/certs/none/fullchain.pem"}},
			},
		}},
	}
	srv := httptest.NewServer(s.ledger)
	t.Cleanup(srv.Close)
	s.url = srv.URL
	dir := t.TempDir()
	token := filepath.Join(dir, "token")
	s.config = filepath.Join(dir, "certs.yml")
	cfg, _ := json.Marshal(map[string]any{"rackbook": map[string]any{"url": srv.URL, "token_file": token}, "files": map[string]any{"allow": []string{"/srv/certs/*/fullchain.pem"}}})
	files, _ := json.Marshal(collected{Collected: time.Now(), Files: []collectedFile{{Path: certFile, Certs: [][]byte{s.leaf.cert.Raw, s.ca.cert.Raw}}}})
	for path, data := range map[string][]byte{token: []byte("rbk_test"), s.config: cfg, filepath.Join(s.runtime, collectedName): files} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("STATE_DIRECTORY", s.state)
	t.Setenv("RUNTIME_DIRECTORY", s.runtime)
	return s
}

// app is the program with the test CA as the system's roots.
func (s *setup) app(t *testing.T) (*app, *bytes.Buffer) {
	t.Helper()
	cfg, err := loadConfig(s.config)
	if err != nil {
		t.Fatal(err)
	}
	out := &bytes.Buffer{}
	a, err := newApp(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), out)
	if err != nil {
		t.Fatal(err)
	}
	a.roots = pool(s.ca)
	return a, out
}

func TestRunUpdatesOnceAndReports(t *testing.T) {
	s := newSetup(t)
	a, _ := s.app(t)
	if a.cycle(context.Background(), options{force: true}) {
		t.Fatalf("failed: %+v", s.ledger.last(t).Run)
	}
	rep := s.ledger.last(t)
	if rep.Status != modsettings.StatusOK || rep.Counts != (modsettings.Counts{Checked: 2, Updated: 1, Problems: 1}) || rep.Certs == nil || rep.Certs.Version != "v7" {
		t.Fatalf("%+v %+v", rep.Run, rep.Certs)
	}
	www, gone := rep.Certs.Checks[0], rep.Certs.Checks[1]
	if www.State != modsettings.CertUpdated || www.Cert == nil || len(www.Sources) != 2 || !*www.Sources[1].Trusted || *www.Sources[1].NameOK {
		t.Fatalf("%+v", www)
	}
	if gone.State != modsettings.CertRecordMissing || gone.Sources[0].Error != modsettings.ErrFileNotAllowed || gone.Sources[1].Error != modsettings.ErrFileMissing {
		t.Fatalf("%+v", gone)
	}
	if len(rep.Certs.Certs) != 1 || len(rep.Certs.Found) != 1 || !slices.Equal(rep.Certs.Found[0].Suggest, []string{"tls-www"}) || len(rep.Certs.Allow) != 1 {
		t.Fatalf("%+v", rep.Certs)
	}
	w := s.ledger.writes
	if len(w) != 1 || w[0]["expires"] != s.leaf.cert.NotAfter.UTC().Format(dateLayout) || w[0]["serial"] != serialHex(s.leaf.cert.SerialNumber) ||
		w[0]["fingerprint"] != fingerprint(s.leaf.cert) || w[0]["notes"] != "kept" || w[0]["source"] != "certs" {
		t.Fatalf("%v", w)
	}
	// a second run writes nothing
	a.cycle(context.Background(), options{force: true})
	if rep = s.ledger.last(t); len(s.ledger.writes) != 1 || rep.Certs.Checks[0].State != modsettings.CertOK || rep.Counts.Updated != 0 {
		t.Fatalf("%d writes, %+v", len(s.ledger.writes), rep.Certs.Checks[0])
	}
}

func TestRunWriteConflictsAndRefusals(t *testing.T) {
	for _, c := range []struct {
		conflict, refuse, writes int
		state, status            string
	}{
		{1, 0, 1, modsettings.CertUpdated, modsettings.StatusOK},
		{2, 0, 0, modsettings.CertWriteRefused, modsettings.StatusOK},
		{0, 403, 0, modsettings.CertWriteRefused, modsettings.StatusOK},
		{0, 500, 0, modsettings.CertWriteRefused, modsettings.StatusFailed},
	} {
		s := newSetup(t)
		s.ledger.conflict, s.ledger.refuse = c.conflict, c.refuse
		a, _ := s.app(t)
		a.cycle(context.Background(), options{force: true})
		rep := s.ledger.last(t)
		if rep.Status != c.status || rep.Certs.Checks[0].State != c.state || len(s.ledger.writes) != c.writes {
			t.Errorf("conflict %d refuse %d: %s %s, %d writes", c.conflict, c.refuse, rep.Status, rep.Certs.Checks[0].State, len(s.ledger.writes))
		}
	}
}

// On a conflict the records are loaded again and the decision is made again:
// what someone else changed in the meantime stays.
func TestRunConflictDecidesAgain(t *testing.T) {
	for _, c := range []struct {
		name  string
		edit  func(*rbclient.Record)
		state string
		write bool
	}{
		{"notes changed", func(r *rbclient.Record) { r.Data["notes"] = "changed meanwhile" }, modsettings.CertUpdated, true},
		{"taken back", func(r *rbclient.Record) { r.Data["source"] = "manual" }, modsettings.CertManual, false},
		{"revoked", func(r *rbclient.Record) { r.Data["revoked"] = "2026-01-01" }, modsettings.CertRevoked, false},
		{"deleted", func(r *rbclient.Record) { r.ID = "gone" }, modsettings.CertRecordMissing, false},
	} {
		s := newSetup(t)
		s.ledger.conflict = 1
		s.ledger.edit = func() {
			r := &s.ledger.records[1]
			r.Data = maps.Clone(r.Data)
			r.Hash = "h-other"
			c.edit(r)
		}
		a, _ := s.app(t)
		a.cycle(context.Background(), options{force: true})
		rep := s.ledger.last(t)
		if rep.Status != modsettings.StatusOK || rep.Certs.Checks[0].State != c.state || (len(s.ledger.writes) == 1) != c.write {
			t.Errorf("%s: %s %s, %d writes", c.name, rep.Status, rep.Certs.Checks[0].State, len(s.ledger.writes))
			continue
		}
		if c.write && (s.ledger.writes[0]["notes"] != "changed meanwhile" || s.ledger.records[1].Hash != "h-other+") {
			t.Errorf("%s: %v, hash %s", c.name, s.ledger.writes[0], s.ledger.records[1].Hash)
		}
	}
}

// Whoever makes a certificate chooses its texts; they must not keep the results
// of the run from the server.
func TestRunReportsOversizedCertificates(t *testing.T) {
	s := newSetup(t)
	huge := issue(t, nil, certSpec{cn: "example.org", org: strings.Repeat("<", 80_000), names: []string{"example.org"}, notAfter: time.Now().AddDate(0, 1, 0), notBefore: time.Now().Add(-time.Hour)})
	address, _ := tlsServer(t, &tls.Config{Certificates: []tls.Certificate{huge.served()}})
	port, err := strconv.Atoi(address[strings.LastIndex(address, ":")+1:])
	if err != nil {
		t.Fatal(err)
	}
	s.ledger.remote.Settings = map[string]any{"certificates": []any{
		map[string]any{"record": "tls-www", "online": []any{map[string]any{"host": "127.0.0.1", "port": port}}},
		map[string]any{"record": "tls-file", "files": []any{certFile}},
	}}
	files, _ := json.Marshal(collected{Collected: time.Now(), Files: []collectedFile{{Path: certFile, Certs: [][]byte{huge.cert.Raw}}}})
	if err := os.WriteFile(filepath.Join(s.runtime, collectedName), files, 0o600); err != nil {
		t.Fatal(err)
	}
	a, _ := s.app(t)
	a.cycle(context.Background(), options{force: true})
	rep := s.ledger.last(t)
	if rep.Certs == nil || len(rep.Certs.Checks) != 2 || len(rep.Certs.Certs) != 1 {
		t.Fatalf("%+v %+v", rep.Run, rep.Certs)
	}
	if c := rep.Certs.Certs[0]; len([]rune(c.Subject)) > maxDNShown+1 || len([]rune(c.Issuer)) > maxDNShown+1 {
		t.Errorf("subject of %d and issuer of %d bytes", len(c.Subject), len(c.Issuer))
	}
}

func TestFitKeepsTheChecks(t *testing.T) {
	long := strings.Repeat("<", maxNameShown)
	for _, c := range []struct {
		found, names, sources int
		dropped               []string
	}{
		{1, 1, 1, nil},
		{500, 2, 1, []string{"found"}},
		{500, modsettings.MaxCertNames, 1, []string{"found", "certificates"}},
		{0, 1, 100, []string{"certificates", "sources"}},
	} {
		d := &modsettings.CertsDetail{Certs: []modsettings.CertInfo{}}
		add := func() *int {
			d.Certs = append(d.Certs, modsettings.CertInfo{Names: slices.Repeat([]string{long}, c.names)})
			i := len(d.Certs) - 1
			return &i
		}
		for range c.found {
			d.Found = append(d.Found, modsettings.CertFound{Path: certFile, Cert: add()})
		}
		for i := range modsettings.MaxCertMonitors {
			cert := add()
			check := modsettings.CertCheck{Record: "r" + strconv.Itoa(i), State: modsettings.CertOK, Cert: cert}
			for range c.sources {
				check.Sources = append(check.Sources, modsettings.CertSource{Kind: modsettings.SourceFile, Target: certFile, Cert: cert})
			}
			d.Checks = append(d.Checks, check)
		}
		rep := modsettings.RunReport{Certs: d}
		dropped := fit(&rep)
		b, err := json.Marshal(rep)
		if err != nil || len(b) > maxReport || len(d.Checks) != modsettings.MaxCertMonitors || !slices.Equal(dropped, c.dropped) {
			t.Errorf("%+v: %d bytes, %d checks, dropped %v, %v", c, len(b), len(d.Checks), dropped, err)
		}
		if err := d.Validate(); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
		if len(dropped) == 1 && (len(d.Certs) != modsettings.MaxCertMonitors || *d.Checks[0].Cert != 0 || *d.Checks[0].Sources[0].Cert != 0) {
			t.Errorf("%+v: %d certificates kept", c, len(d.Certs))
		}
	}
}

func TestInterruptedRunFailsAndKeepsTheRequest(t *testing.T) {
	s := newSetup(t)
	s.ledger.remote.RunRequest = "r1"
	a, _ := s.app(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.checker.dial = func(dctx context.Context, _ string) (net.Conn, error) {
		cancel() // the unit is stopped while an address is read
		return nil, context.Canceled
	}
	if !a.cycle(ctx, options{}) {
		t.Fatal("not failed")
	}
	rep := s.ledger.last(t)
	if rep.Status != modsettings.StatusFailed || !strings.Contains(rep.Error, interrupted) || rep.Certs != nil || rep.RunRequest != "" || rep.Counts != (modsettings.Counts{}) {
		t.Fatalf("%+v %+v", rep.Run, rep.Certs)
	}
}

func TestRunOutOfTimeStillReports(t *testing.T) {
	s := newSetup(t)
	a, _ := s.app(t)
	a.checkBudget = 0
	a.cycle(context.Background(), options{force: true})
	rep := s.ledger.last(t)
	if rep.Certs == nil || rep.Certs.Checks[0].Sources[1].Error != modsettings.ErrNotFinished || rep.Certs.Checks[0].State != modsettings.CertReadFailed {
		t.Fatalf("%+v %+v", rep.Run, rep.Certs)
	}
}

func TestFileReading(t *testing.T) {
	s := newSetup(t)
	a, _ := s.app(t)
	for _, c := range []struct {
		files *collected
		code  string
	}{
		{nil, modsettings.ErrNotCollected},
		{&collected{}, modsettings.ErrFileMissing},
		{&collected{Truncated: true}, modsettings.ErrNotCollected}, // beyond the files that were read
	} {
		if r := a.fileReading(certFile, c.files, map[string]collectedFile{}); r.code != c.code {
			t.Errorf("%+v: %q, want %q", c.files, r.code, c.code)
		}
	}
}

// Output of a collect long ago would hide a renewed file.
func TestRunIgnoresOldCollectorOutput(t *testing.T) {
	s := newSetup(t)
	a, _ := s.app(t)
	a.now = func() time.Time { return time.Now().Add(maxCollectedAge + time.Minute) }
	a.cycle(context.Background(), options{force: true})
	rep := s.ledger.last(t)
	if rep.Status != modsettings.StatusFailed || !strings.Contains(rep.Error, "an hour old") || rep.Certs.Checks[0].Sources[0].Error != modsettings.ErrNotCollected || len(s.ledger.writes) != 0 {
		t.Fatalf("%+v %+v", rep.Run, rep.Certs)
	}
}

// Without the note of the attempt the timer starts a run every minute; the
// failure is reported once, and once more for a request.
func TestUnwritableStateIsReportedOnce(t *testing.T) {
	s := newSetup(t)
	a, _ := s.app(t)
	a.stateDir = filepath.Join(s.state, "missing")
	cycle := func(reports int) {
		t.Helper()
		if !a.cycle(context.Background(), options{}) {
			t.Fatal("not failed")
		}
		if len(s.ledger.reports) != reports {
			t.Fatalf("%d reports, want %d", len(s.ledger.reports), reports)
		}
		last := s.ledger.last(t).Run
		s.ledger.set(func() { s.ledger.remote.LastRun, s.ledger.remote.RunRequest = &last, "" })
	}
	cycle(1)
	cycle(1)
	s.ledger.set(func() { s.ledger.remote.RunRequest = "r1" })
	cycle(2)
}

func TestRunFailures(t *testing.T) {
	// the list does not load
	s := newSetup(t)
	s.ledger.list = 500
	a, _ := s.app(t)
	if !a.cycle(context.Background(), options{force: true}) {
		t.Fatal("not failed")
	}
	if rep := s.ledger.last(t); rep.Status != modsettings.StatusFailed || rep.Certs != nil {
		t.Fatalf("%+v", rep)
	}
	// no collector output: the run fails, the addresses are still checked
	s = newSetup(t)
	if err := os.Remove(filepath.Join(s.runtime, collectedName)); err != nil {
		t.Fatal(err)
	}
	a, _ = s.app(t)
	a.cycle(context.Background(), options{force: true})
	rep := s.ledger.last(t)
	src := rep.Certs.Checks[0].Sources
	if rep.Status != modsettings.StatusFailed || !strings.Contains(rep.Error, "collector") || src[0].Error != modsettings.ErrNotCollected || src[1].Cert == nil || len(s.ledger.writes) != 0 {
		t.Fatalf("%+v %+v", rep.Run, src)
	}
	// no root certificates
	s = newSetup(t)
	a, _ = s.app(t)
	a.roots = pool()
	delete(s.ledger.records[0].Data, "fingerprint") // else the recorded CA would still vouch
	a.cycle(context.Background(), options{force: true})
	if rep = s.ledger.last(t); rep.Status != modsettings.StatusFailed || !strings.Contains(rep.Error, "root certificates") || len(s.ledger.writes) != 0 {
		t.Fatalf("%+v", rep.Run)
	}
}

func TestDryRunWritesAndReportsNothing(t *testing.T) {
	s := newSetup(t)
	a, out := s.app(t)
	if a.cycle(context.Background(), options{dry: true}) {
		t.Fatal(out.String())
	}
	if len(s.ledger.writes)+len(s.ledger.reports) != 0 {
		t.Fatal("a dry run wrote or reported")
	}
	if _, err := os.Stat(filepath.Join(s.state, attemptName)); err == nil {
		t.Fatal("a dry run noted an attempt")
	}
	if !strings.Contains(out.String(), "tls-www: updated") || !strings.Contains(out.String(), "tls-gone: record_missing") {
		t.Fatal(out.String())
	}
}

func TestDueExitCodes(t *testing.T) {
	s := newSetup(t)
	due := func(args ...string) int {
		return run(append([]string{"due", "--config", s.config}, args...), io.Discard, io.Discard)
	}
	expect := func(what string, want int) {
		t.Helper()
		if got := due(); got != want {
			t.Errorf("%s: exit %d, want %d", what, got, want)
		}
	}
	expect("never ran", 0)
	s.ledger.set(func() { s.ledger.remote.LastOK = time.Now() })
	expect("ran since the last time of day", 1)
	s.ledger.set(func() { s.ledger.remote.RunRequest = "r1" })
	expect("asked for", 0)

	// a run that answered r1 and whose report got lost does not start again at once
	a, _ := s.app(t)
	a.cycle(context.Background(), options{})
	expect("lost report of a requested run", 1)
	s.ledger.set(func() { s.ledger.remote.RunRequest = "r2" })
	expect("new request", 0)
	s.ledger.set(func() { s.ledger.remote.RunRequest, s.ledger.remote.LastOK = "", time.Time{} })
	expect("failed or lost run, under 55 minutes", 1)
	if err := a.saveAttempt(attempt{Started: time.Now().Add(-56 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	expect("55 minutes later", 0)

	s.ledger.set(func() { s.ledger.remote.Settings = map[string]any{"paused": true}; s.ledger.remote.RunRequest = "r3" })
	expect("paused", 1)
	for _, status := range []int{403, 404, 500} {
		s.ledger.set(func() { s.ledger.settings = status })
		expect("settings "+strconv.Itoa(status), 255)
	}
	s.ledger.set(func() { s.ledger.settings, s.ledger.remote.Type = 0, "entra" })
	expect("wrong type", 255)
	if got := due("--nope"); got != 255 {
		t.Errorf("bad flag: %d", got)
	}
	if got := run([]string{"due", "--config", s.config + ".missing"}, io.Discard, io.Discard); got != 255 {
		t.Errorf("no config: %d", got)
	}
}

func TestIsDue(t *testing.T) {
	now := time.Now()
	yes := modsettings.Decision{Run: true}
	for _, c := range []struct {
		d    modsettings.Decision
		last attempt
		want bool
	}{
		{modsettings.Decision{}, attempt{}, false},
		{yes, attempt{}, true},
		{yes, attempt{Started: now.Add(-54 * time.Minute)}, false},
		{yes, attempt{Started: now.Add(-55 * time.Minute)}, true},
		{yes, attempt{Started: now.Add(time.Hour)}, true}, // the clock was set back
		{modsettings.Decision{Run: true, RunRequest: "a"}, attempt{Started: now, Request: "a"}, false},
		{modsettings.Decision{Run: true, RunRequest: "b"}, attempt{Started: now, Request: "a"}, true},
	} {
		if got := isDue(c.d, c.last, now); got != c.want {
			t.Errorf("%+v %+v: %v", c.d, c.last, got)
		}
	}
}

func TestCommandLine(t *testing.T) {
	s := newSetup(t)
	var out, errs bytes.Buffer
	if run([]string{"--version"}, &out, &errs) != 0 || out.String() != "rackbook-certs dev\n" {
		t.Errorf("version: %q", out.String())
	}
	for _, args := range [][]string{{"--nope"}, {"extra"}, {"--config", s.config + ".missing"}, {"collect", "--once"}} {
		if got := run(args, io.Discard, io.Discard); got != 2 {
			t.Errorf("%v: exit %d, want 2", args, got)
		}
	}
	s.ledger.set(func() { s.ledger.settings = 404 })
	if got := run([]string{"--config", s.config, "--once"}, io.Discard, io.Discard); got != 1 {
		t.Errorf("no settings: exit %d", got)
	}
	s.ledger.set(func() { s.ledger.settings, s.ledger.remote.LastOK = 0, time.Now() })
	if got := run([]string{"--config", s.config, "--once"}, io.Discard, io.Discard); got != 0 || len(s.ledger.reports) != 0 {
		t.Errorf("not due: exit %d, %d reports", got, len(s.ledger.reports))
	}
}
