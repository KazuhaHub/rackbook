package modules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/modsettings"
)

func report(at time.Time, status string, checks ...modsettings.CertCheck) modsettings.RunReport {
	rep := modsettings.RunReport{Run: run(at, status)}
	if checks != nil {
		rep.Certs = &modsettings.CertsDetail{Version: "v1", Finished: at, Checks: checks}
	}
	return rep
}

func TestStateKeepsTheCertificateChecksInTheirOwnFile(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 18, 3, 0, 0, 0, time.UTC)
	s := &State{Path: filepath.Join(dir, "modules.json"), Now: func() time.Time { return now }}
	bad := modsettings.CertCheck{Record: "tls-a", State: modsettings.CertReadFailed, Problem: true, Since: now.Add(-1000 * time.Hour)}
	manual := modsettings.CertCheck{Record: "tls-b", State: modsettings.CertManual}
	if s.Detail("certs") != nil {
		t.Fatal("no detail yet")
	}
	if err := s.AddReport("certs", report(now, modsettings.StatusOK, bad, manual)); err != nil {
		t.Fatal(err)
	}
	first := now
	if got := s.Detail("certs").Checks[0].Since; !got.Equal(first) {
		t.Fatalf("since is set by the server, not the module: %v", got)
	}
	main, _ := os.ReadFile(s.Path)
	own, err := os.ReadFile(filepath.Join(dir, "module-certs.json"))
	if err != nil || strings.Contains(string(main), "tls-a") || !strings.Contains(string(own), "tls-a") {
		t.Fatalf("the detail belongs in module-certs.json: %v\n%s", err, main)
	}
	// the same state keeps its time; a state that is now a problem starts anew
	now = now.Add(24 * time.Hour)
	manual.Problem = true
	if err := s.AddReport("certs", report(now, modsettings.StatusOK, bad, manual)); err != nil {
		t.Fatal(err)
	}
	again := &State{Path: s.Path, Now: s.Now} // and it survives a restart
	d := again.Detail("certs")
	if !d.Checks[0].Since.Equal(first) || !d.Checks[1].Since.Equal(now) {
		t.Fatalf("since: %v %v", d.Checks[0].Since, d.Checks[1].Since)
	}
	if !d.Seen.Equal(now) {
		t.Fatalf("seen %v, want when the server got the detail", d.Seen)
	}
	checked := now
	// a failed run without detail leaves the old one
	now = now.Add(time.Hour)
	if err := again.AddReport("certs", report(now, modsettings.StatusFailed)); err != nil {
		t.Fatal(err)
	}
	if d := again.Detail("certs"); d == nil || len(d.Checks) != 2 || !d.Seen.Equal(checked) || again.LastRun("certs").Status != modsettings.StatusFailed {
		t.Fatalf("%+v", d)
	}
	bad.State = modsettings.CertUntrusted
	if err := again.AddReport("certs", report(now, modsettings.StatusOK, bad)); err != nil {
		t.Fatal(err)
	}
	if d := again.Detail("certs"); len(d.Checks) != 1 || !d.Checks[0].Since.Equal(now) {
		t.Fatalf("%+v", d)
	}
}

// Failures push the last success out of the kept runs; the time of it must stay, or a module that has stopped never looks stopped.
func TestLastOKOutlivesTheKeptRuns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "modules.json")
	s := &State{Path: path}
	base := time.Date(2026, 11, 18, 3, 0, 0, 0, time.UTC)
	ok := run(base, modsettings.StatusOK)
	_ = s.AddRun("certs", ok)
	for i := 1; i <= modsettings.MaxRuns+5; i++ {
		_ = s.AddRun("certs", run(base.Add(time.Duration(i)*time.Hour), modsettings.StatusFailed))
	}
	if got := (&State{Path: path}).LastOK("certs"); !got.Equal(ok.Started) {
		t.Fatalf("last success %v", got)
	}
}

func TestLastOKIsTakenFromAStateFileWithoutIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "modules.json")
	base := time.Date(2026, 11, 18, 3, 0, 0, 0, time.UTC)
	old := `{"version":1,"modules":{"certs":{"runs":[{"started":"2026-11-18T03:00:00Z","finished":"2026-11-18T03:00:01Z","status":"ok","counts":{}}]},"gone":null}}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &State{Path: path}
	for i := 1; i <= modsettings.MaxRuns; i++ {
		if err := s.AddRun("certs", run(base.Add(time.Duration(i)*time.Hour), modsettings.StatusFailed)); err != nil {
			t.Fatal(err)
		}
	}
	if got := (&State{Path: path}).LastOK("certs"); !got.Equal(base) {
		t.Fatalf("last success %v", got)
	}
}

func TestApplyWritesOneLinePerCertificate(t *testing.T) {
	cfg := writeCfg(t, strings.Replace(baseYAML, "  notify:\n", "  certs:\n    type: certs\n    token: certs-sync\n    collection: todo\n    fields: [expires]\n  notify:\n", 1))
	www := map[string]any{"record": "tls-www", "files": []any{"/srv/certs/www/fullchain.pem"}, "online": []any{map[string]any{"host": "www.example.org", "connect": "127.0.0.1"}}}
	got, err := apply(t, cfg, "certs", map[string]any{"sync_at": []any{"03:00"}, "certificates": []any{www}}, false)
	if err != nil {
		t.Fatal(err)
	}
	first := "        - {files: [/srv/certs/www/fullchain.pem], online: [{connect: 127.0.0.1, host: www.example.org}], record: tls-www}\n"
	if !strings.Contains(got, "      certificates:\n"+first) {
		t.Fatalf("%s", got)
	}
	cfg, err = config.Load(cfg.Path)
	if err != nil {
		t.Fatal(err)
	}
	// a second monitor adds one line to an existing block; awkward characters survive the trip
	ip := map[string]any{"record": "a: b, {c}", "files": []any{"/srv/certs/a b,c/#1.pem"}, "online": []any{map[string]any{"host": "2001:db8::1", "port": 8443}}}
	got, err = apply(t, cfg, "certs", map[string]any{"sync_at": []any{"03:00"}, "certificates": []any{www, ip}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "      certificates:\n"+first+"        - {") {
		t.Fatalf("%s", got)
	}
	cfg, err = config.Load(cfg.Path)
	if err != nil {
		t.Fatal(err)
	}
	m := cfg.Modules["certs"].ParsedSettings().(*modsettings.Certs).Certificates
	if len(m) != 2 || m[1].Record != "a: b, {c}" || m[1].Files[0] != "/srv/certs/a b,c/#1.pem" || m[1].Online[0].Host != "2001:db8::1" || m[1].Online[0].Port != 8443 {
		t.Fatalf("%+v", m)
	}
}

func TestACertsModuleNeedsACollectionWithExpires(t *testing.T) {
	for name, entry := range map[string]string{
		"read only":  "    type: certs\n    token: c\n",
		"no expires": "    type: certs\n    token: c\n    collection: todo\n    fields: [serial]\n",
	} {
		p := filepath.Join(t.TempDir(), "rackbook.yml")
		_ = os.WriteFile(p, []byte(baseYAML+"  certs:\n"+entry), 0o600)
		if _, err := config.Load(p); err == nil || !strings.Contains(err.Error(), "a certs module writes records") {
			t.Errorf("%s: %v", name, err)
		}
	}
	// the name alone does not make a module a certs module
	cfg := writeCfg(t, baseYAML+"  certs:\n    token: c\n")
	if cfg.Modules["certs"].Type != "" {
		t.Fatalf("type %q", cfg.Modules["certs"].Type)
	}
}
