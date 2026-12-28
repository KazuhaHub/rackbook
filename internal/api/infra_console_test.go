package api_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/kazuhahub/rackbook/internal/api"
	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/infraconsole"
	"github.com/kazuhahub/rackbook/internal/testutil"
)

// ---- a fake client and session ----

type fakeOpen struct{ Host, Recipient, Who, Ref string }

type fakeConsole struct {
	mu       sync.Mutex
	hosts    []string
	hostsErr error
	hostsN   int
	// hostsFn, when set, answers Hosts (hostsN still counts the calls).
	hostsFn func(ctx context.Context) ([]string, error)
	openErr error
	opens   []fakeOpen
	// session makes the session Open returns (nil = a good one).
	session  func() *fakeSession
	openHook func()
	sessions []*fakeSession
}

func (f *fakeConsole) Hosts(ctx context.Context) ([]string, error) {
	f.mu.Lock()
	f.hostsN++
	fn, hosts, err := f.hostsFn, f.hosts, f.hostsErr
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx)
	}
	return hosts, err
}

func (f *fakeConsole) Open(ctx context.Context, host string, recipient age.Recipient, who, ref string) (api.ConsoleSession, error) {
	if f.openHook != nil {
		f.openHook()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opens = append(f.opens, fakeOpen{host, recipient.(*age.X25519Recipient).String(), who, ref})
	if f.openErr != nil {
		return nil, f.openErr
	}
	s := &fakeSession{cancelled: make(chan struct{})}
	if f.session != nil {
		s = f.session()
		s.cancelled = make(chan struct{})
	}
	f.sessions = append(f.sessions, s)
	return s, nil
}

// setSession changes what Open returns, for the requests that come after.
func (f *fakeConsole) setSession(fn func() *fakeSession) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.session = fn
}

func (f *fakeConsole) openCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.opens)
}

type fakeSession struct {
	mu      sync.Mutex
	offered []string // nil = every action
	run     func(s *fakeSession, action string, args json.RawMessage, on func(infraconsole.Event)) (infraconsole.Done, error)

	// hubHook, when set, is called by HubSession (the first time).
	hubHook func()
	hubOnce sync.Once

	// endHook, when set, is called by End after it has noted the call.
	endHook func()

	cancelled chan struct{}
	cancels   []int64
	ends      []string
	ran       []string
}

func (s *fakeSession) HubSession() string {
	if s.hubHook != nil {
		s.hubOnce.Do(s.hubHook)
	}
	return "0123456789abcdef0123456789abcdef"
}

func (s *fakeSession) Offers(action string) bool {
	if s.offered == nil {
		return true
	}
	for _, a := range s.offered {
		if a == action {
			return true
		}
	}
	return false
}

func (s *fakeSession) Run(ctx context.Context, action string, args json.RawMessage, on func(infraconsole.Event)) (infraconsole.Done, error) {
	s.mu.Lock()
	s.ran = append(s.ran, action+" "+string(args))
	s.mu.Unlock()
	if s.run != nil {
		return s.run(s, action, args, on)
	}
	on(infraconsole.Event{Type: "started"})
	on(infraconsole.Event{Type: "output", Data: "line one\n"})
	on(infraconsole.Event{Type: "output", Data: "line two\n"})
	return infraconsole.Done{OK: true, TookMs: 7, Result: json.RawMessage(`{"total":2}`)}, nil
}

func (s *fakeSession) Cancel(id int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cancels) == 0 {
		close(s.cancelled)
	}
	s.cancels = append(s.cancels, id)
	return nil
}

func (s *fakeSession) End(reason string) {
	s.mu.Lock()
	s.ends = append(s.ends, reason)
	hook := s.endHook
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
}

func (s *fakeSession) endsOf() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.ends...)
}

func (s *fakeSession) cancelsOf() []int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]int64(nil), s.cancels...)
}

// ---- the environment ----

type cEnv struct {
	*wEnv
	fc       *fakeConsole
	log      *audit.Log
	auditDir string
	hostKey  string
	console  *api.ConsoleOptions
}

const cInventory = `all:
  children:
    managed:
      hosts:
        alpha:
        beta:
        gamma:
`

// newCEnv makes a repository whose alpha has an age key that is in its SOPS rule, beta one that is not, and gamma none.
func newCEnv(t *testing.T, fc *fakeConsole, tweak func(o *api.Options, io *api.InfraOptions, c *api.ConsoleOptions), admins ...string) *cEnv {
	t.Helper()
	return newCEnvX(t, fc, wExtra{}, tweak, admins...)
}

// newCEnvX is newCEnv with the ledger directory and the local accounts of the environment given (x.seed is the console's own).
func newCEnvX(t *testing.T, fc *fakeConsole, x wExtra, tweak func(o *api.Options, io *api.InfraOptions, c *api.ConsoleOptions), admins ...string) *cEnv {
	t.Helper()
	hostID, _ := age.GenerateX25519Identity()
	betaID, _ := age.GenerateX25519Identity()
	adminID, _ := age.GenerateX25519Identity()
	e := &cEnv{fc: fc, hostKey: hostID.Recipient().String(), auditDir: filepath.Join(t.TempDir(), "audit")}
	var err error
	if e.log, err = audit.Open(e.auditDir, audit.Options{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.log.Close)
	seed := map[string]string{
		"inventory/hosts.yml":           cInventory,
		"inventory/host_vars/alpha.yml": wAlpha + "age_public_key: " + e.hostKey + "\n",
		"inventory/host_vars/beta.yml":  "tailscale_ip: 100.64.0.2\nage_public_key: " + betaID.Recipient().String() + "\n",
		".sops.yaml": "creation_rules:\n  - path_regex: ^secrets/alpha\\.sops\\.yaml$\n    age: " + adminID.Recipient().String() + "," + e.hostKey + "\n" +
			"  - path_regex: ^secrets/beta\\.sops\\.yaml$\n    age: " + adminID.Recipient().String() + "\n",
	}
	x.seed = seed
	e.wEnv = newWEnvX(t, x, func(o *api.Options, io *api.InfraOptions) {
		o.Audit = e.log
		c := &api.ConsoleOptions{Client: fc, HostsCache: -1}
		e.console = c
		if tweak != nil {
			tweak(o, io, c)
		}
		io.Console = c
	}, admins...)
	return e
}

var (
	fresh = map[string]string{"X-User": "me@kazuha.org", "X-Fresh-Age": "30"}
	runOK = map[string]any{"action": "unit.status", "args": map[string]any{"unit": "nginx.service"}}
)

func (e *cEnv) run(t *testing.T, host string, body any, hdr map[string]string) (int, map[string]any, http.Header) {
	t.Helper()
	return e.do(t, "POST", "/api/infra/hosts/"+host+"/console/run", body, hdr)
}

func (e *cEnv) events(t *testing.T) []audit.Event {
	t.Helper()
	var out []audit.Event
	if err := e.log.EachEvent("", func(ev audit.Event, _ string) bool {
		if strings.HasPrefix(ev.Event, "console_") {
			out = append(out, ev)
		}
		return true
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func kinds(evs []audit.Event) string {
	var k []string
	for _, e := range evs {
		k = append(k, e.Event)
	}
	return strings.Join(k, ",")
}

// consoleWait is how long a test waits for something that happens in another goroutine: an audit line, the end of a session, the
// release of a machine's place. It costs nothing when things work, and the CI runners (macOS above all) are slow and run many of
// these tests at once.
const consoleWait = 60 * time.Second

// waitCond polls cond until it holds, and fails the test when it does not within consoleWait. A wait that fell through silently
// let the rest of a test run against a state it had not reached.
func waitCond(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(consoleWait); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// waitKinds waits until the console events of the log are the given kinds.
func (e *cEnv) waitKinds(t *testing.T, want string) []audit.Event {
	t.Helper()
	var evs []audit.Event
	for end := time.Now().Add(consoleWait); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if evs = e.events(t); kinds(evs) == want {
			return evs
		}
	}
	t.Fatalf("audit events %q, want %q", kinds(evs), want)
	return nil
}

// waitFinished is waitKinds for a log that ends in console_finished, and then waits until every session has been ended. The end
// of a session comes after the audit line is written, and the audit log goes on writing (head.json) after the line is there: a
// test that returned before could see its directory removed under the writer.
func (e *cEnv) waitFinished(t *testing.T, want string) []audit.Event {
	t.Helper()
	evs := e.waitKinds(t, want)
	e.fc.mu.Lock()
	sessions := append([]*fakeSession(nil), e.fc.sessions...)
	e.fc.mu.Unlock()
	for i, s := range sessions {
		waitCond(t, fmt.Sprintf("session %d to be ended", i), func() bool { return len(s.endsOf()) >= 1 })
		if got := s.endsOf(); len(got) != 1 {
			t.Fatalf("session %d: ends %v, want one", i, got)
		}
	}
	return evs
}

func detail(ev audit.Event, prefix string) string {
	for _, d := range ev.Detail {
		if strings.HasPrefix(d, prefix) {
			return strings.TrimPrefix(d, prefix)
		}
	}
	return ""
}

// parseSSE splits a stream into its data events.
func parseSSE(t *testing.T, body string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, block := range strings.Split(strings.TrimSpace(body), "\n\n") {
		data, ok := strings.CutPrefix(block, "data: ")
		if !ok {
			t.Fatalf("not an SSE block: %q", block)
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(data), &m); err != nil {
			t.Fatalf("%q: %v", data, err)
		}
		out = append(out, m)
	}
	return out
}

func types(evs []map[string]any) string {
	var out []string
	for _, e := range evs {
		out = append(out, e["type"].(string))
	}
	return strings.Join(out, ",")
}

// ---- tests ----

func TestConsoleOffMeansNoRoutes(t *testing.T) {
	t.Parallel()
	var opts api.Options
	e := newWEnv(t, func(o *api.Options, io *api.InfraOptions) { o.Infra = io; opts = *o })
	for _, p := range api.RoutePatterns(opts) {
		if strings.Contains(p, "/console") {
			t.Errorf("route %s exists without the console", p)
		}
	}
	for _, c := range []struct{ method, path string }{{"GET", "/api/infra/hosts/alpha/console"}, {"POST", "/api/infra/hosts/alpha/console/run"}} {
		code, body, _ := e.do(t, c.method, c.path, map[string]any{"action": "unit.status"}, fresh)
		if code != http.StatusNotFound || body["error"] != "not_found" {
			t.Errorf("%s %s: %d %v", c.method, c.path, code, body)
		}
	}
	_, m, _ := e.do(t, "GET", "/api/meta", nil, me)
	if u := m["user"].(map[string]any); u["canInfra"] != true || u["canInfraConsole"] != nil {
		t.Errorf("%v", u)
	}
}

func TestConsoleRoutesAndMeta(t *testing.T) {
	t.Parallel()
	var opts api.Options
	e := newCEnv(t, &fakeConsole{}, func(o *api.Options, io *api.InfraOptions, c *api.ConsoleOptions) {
		ia, _ := auth.NewInfraAuditors([]string{"aud@kazuha.org"})
		if err := ia.Pin(testIssuer, testClient, "", testTenant, 12*time.Hour); err != nil {
			t.Fatal(err)
		}
		io.Auditors = ia
		o.Infra = io
		opts = *o
	})
	found := map[string]bool{}
	for _, p := range api.RoutePatterns(opts) {
		found[p] = true
	}
	if !found["GET /api/infra/hosts/{name}/console"] || !found["POST /api/infra/hosts/{name}/console/run"] {
		t.Errorf("routes %v", found)
	}
	for who, want := range map[string]any{"me@kazuha.org": true, "aud@kazuha.org": nil, "editor@kazuha.org": nil} {
		_, m, _ := e.do(t, "GET", "/api/meta", nil, map[string]string{"X-User": who})
		if got := m["user"].(map[string]any)["canInfraConsole"]; got != want {
			t.Errorf("%s: canInfraConsole %v, want %v", who, got, want)
		}
	}
}

func TestConsoleIsForInfraAdministratorsOnly(t *testing.T) {
	t.Parallel()
	fc := &fakeConsole{hosts: []string{"alpha"}}
	e := newCEnv(t, fc, func(o *api.Options, io *api.InfraOptions, c *api.ConsoleOptions) {
		ia, _ := auth.NewInfraAuditors([]string{"aud@kazuha.org"})
		if err := ia.Pin(testIssuer, testClient, "", testTenant, 12*time.Hour); err != nil {
			t.Fatal(err)
		}
		io.Auditors = ia
	})
	for name, hdr := range map[string]map[string]string{
		"signed-in person who is not an infra admin": {"X-User": "editor@kazuha.org", "X-Fresh-Age": "30"},
		"infra auditor":                 {"X-User": "aud@kazuha.org", "X-Fresh-Age": "30"},
		"listed person, API token":      {"Authorization": "Bearer token", "X-Fresh-Age": "30"},
		"listed person, OAuth token":    {"Authorization": "Bearer oauth", "X-Fresh-Age": "30"},
		"listed person, MCP token":      {"Authorization": "Bearer mcphub", "X-Fresh-Age": "30"},
		"listed person, passkey":        {"X-User": "me@kazuha.org", "X-Method": auth.MethodPasskey, "X-Fresh-Age": "30"},
		"listed person, another issuer": {"X-User": "me@kazuha.org", "X-Issuer": "https://evil.test", "X-Fresh-Age": "30"},
		"listed person, another tenant": {"X-User": "me@kazuha.org", "X-Tenant": "tenant-2", "X-Fresh-Age": "30"},
		"listed person, another client": {"X-User": "me@kazuha.org", "X-Client": "other-app", "X-Fresh-Age": "30"},
	} {
		if code, body, _ := e.run(t, "alpha", runOK, hdr); code != http.StatusForbidden || body["error"] != "forbidden" {
			t.Errorf("%s: run %d %v", name, code, body)
		}
		if code, body, _ := e.do(t, "GET", "/api/infra/hosts/alpha/console", nil, hdr); code != http.StatusForbidden || body["error"] != "forbidden" {
			t.Errorf("%s: state %d %v", name, code, body)
		}
	}
	// with the --infra-admins list only the identity provider's sessions count: a local account is not on it
	local := map[string]string{"X-User": "me@kazuha.org", "X-Method": auth.MethodLocal, "X-Fresh-Age": "30"}
	if code, _, _ := e.run(t, "alpha", runOK, local); code != http.StatusForbidden {
		t.Errorf("local account: run %d", code)
	}
	if code, _, _ := e.do(t, "GET", "/api/infra/hosts/alpha/console", nil, local); code != http.StatusForbidden {
		t.Errorf("local account: state %d", code)
	}
	if code, _, _ := e.run(t, "alpha", runOK, nil); code != http.StatusUnauthorized {
		t.Errorf("no session: %d", code)
	}
	if fc.openCount() != 0 || fc.hostsN != 0 {
		t.Errorf("the hub was reached: %d opens, %d hosts calls", fc.openCount(), fc.hostsN)
	}
	// a refusal for who may not use the console is not audited: anyone signed in could fill the log with them
	if evs := e.events(t); len(evs) != 0 {
		t.Errorf("events %+v", evs)
	}
}

// newOneListConsole is a console in the one-list form (--infra-dir): the infra administrators are the admin role of auth.roles.
func newOneListConsole(t *testing.T, fc *fakeConsole) *cEnv {
	t.Helper()
	dir := testutil.CopyExample(t)
	p := filepath.Join(dir, "rackbook.yml")
	base, _ := os.ReadFile(p)
	if err := os.WriteFile(p, append(append([]byte{}, base...), oneListBlock...), 0o644); err != nil {
		t.Fatal(err)
	}
	return newCEnvX(t, fc, wExtra{dir: dir, local: activeLocal{"ops": true, "nofa": true, "audnofa": true}}, func(o *api.Options, io *api.InfraOptions, c *api.ConsoleOptions) {
		io.Admins = nil
		io.Access = &auth.InfraAccess{OneList: true}
		io.Access.Bind(o.Auth)
	})
}

// With one list (--infra-dir) the console is for whoever the admin role of auth.roles names, by any of a person's own sign-ins.
func TestConsoleOneListAdministrators(t *testing.T) {
	t.Parallel()
	fc := &fakeConsole{hosts: []string{"alpha"}}
	e := newOneListConsole(t, fc)
	for name, hdr := range map[string]map[string]string{
		"single sign-on":   {"X-User": "me@kazuha.org"},
		"passkey":          {"X-User": "me@kazuha.org", "X-Method": auth.MethodPasskey},
		"local account":    {"X-User": "local:ops", "X-Method": auth.MethodLocal},
		"subject identity": {"X-User": "oidc:sub-9"},
		"group by GUID":    {"X-User": "someone@else.org", "X-Groups": entraGroup},
	} {
		if code, body, _ := e.do(t, "GET", "/api/infra/hosts/alpha/console", nil, hdr); code != 200 || body["state"] != "listening" || body["fresh"] != true {
			t.Errorf("%s: state %d %v", name, code, body)
		}
		if code, body, _ := e.run(t, "alpha", runOK, hdr); code != 200 {
			t.Errorf("%s: run %d %v", name, code, body)
		}
	}
	for name, hdr := range map[string]map[string]string{
		"editor":                        {"X-User": "editor@kazuha.org"},
		"viewer":                        {"X-User": "viewer@kazuha.org"},
		"infra auditor":                 {"X-User": "aud@kazuha.org"},
		"another person's local name":   {"X-User": "local:other", "X-Method": auth.MethodLocal},
		"a look-alike of a local admin": {"X-User": "local:ops"},
		"admin, API token":              {"Authorization": "Bearer token"},
		"admin, OAuth token":            {"Authorization": "Bearer oauth"},
		"admin, MCP token":              {"Authorization": "Bearer mcphub"},
	} {
		// 403 whichever gate says it: the infra one (forbidden), or the sign-in's own for a name that has no role at all
		if code, body, _ := e.run(t, "alpha", runOK, hdr); code != http.StatusForbidden {
			t.Errorf("%s: run %d %v", name, code, body)
		}
		if code, body, _ := e.do(t, "GET", "/api/infra/hosts/alpha/console", nil, hdr); code != http.StatusForbidden {
			t.Errorf("%s: state %d %v", name, code, body)
		}
	}
	// a local administrator with no second factor is nobody, and is told why
	noFactor := map[string]string{"X-User": "local:nofa", "X-Method": auth.MethodLocal, "X-No-Second-Factor": "1"}
	for _, code := range []func() (int, map[string]any){
		func() (int, map[string]any) { c, b, _ := e.run(t, "alpha", runOK, noFactor); return c, b },
		func() (int, map[string]any) {
			c, b, _ := e.do(t, "GET", "/api/infra/hosts/alpha/console", nil, noFactor)
			return c, b
		},
	} {
		if c, b := code(); c != http.StatusForbidden || b["error"] != "fresh_signin_unavailable" || b["reason"] != "no_second_factor" {
			t.Errorf("no second factor: %d %v", c, b)
		}
	}
	// the page is told who has the console
	if _, m, _ := e.do(t, "GET", "/api/meta", nil, map[string]string{"X-User": "local:ops", "X-Method": auth.MethodLocal}); m["user"].(map[string]any)["canInfraConsole"] != true {
		t.Errorf("meta: %v", m["user"])
	}
	if fc.openCount() != 3+2 { // the five administrators' runs: the refused ones never reached the machine
		t.Errorf("opens %d", fc.openCount())
	}
}

func TestConsoleNeedsAFreshSignIn(t *testing.T) {
	t.Parallel()
	fc := &fakeConsole{}
	e := newCEnv(t, fc, nil)
	// the window is auth.FreshSignInWindow (12 hours), the one of every path that acts as root; the sign-in of an ordinary session
	// (a minute ago) is fresh
	stale := map[string]map[string]string{
		"never signed in again":  {"X-User": "me@kazuha.org", "X-Fresh-Age": "none"},
		"just over twelve hours": {"X-User": "me@kazuha.org", "X-Fresh-Age": "43201"},
		"exactly twelve hours":   {"X-User": "me@kazuha.org", "X-Fresh-Age": "43200"},
		"a day ago":              {"X-User": "me@kazuha.org", "X-Fresh-Age": "86400"},
	}
	for name, hdr := range stale {
		code, body, _ := e.run(t, "alpha", runOK, hdr)
		if code != http.StatusForbidden || body["error"] != "fresh_signin_required" || body["maxAgeSeconds"] != float64(43200) ||
			body["method"] != "sso" || body["signin"] != auth.FreshSignInPath {
			t.Errorf("%s: %d %v", name, code, body)
		}
		if _, has := body["signedInAt"]; has != (hdr["X-Fresh-Age"] != "none") {
			t.Errorf("%s: signedInAt %v", name, body["signedInAt"])
		}
	}
	if fc.openCount() != 0 {
		t.Error("dialled")
	}
	evs := e.events(t)
	if len(evs) != len(stale) || evs[0].Event != "console_refused" || evs[0].Code != "fresh_signin_required" || evs[0].Host != "alpha" || evs[0].Identity != "me@kazuha.org" {
		t.Errorf("events %+v", evs)
	}
	// just under twelve hours, and a sign-in that is as old as the session, are fine
	for name, hdr := range map[string]map[string]string{
		"just under twelve hours": {"X-User": "me@kazuha.org", "X-Fresh-Age": "43199"},
		"an ordinary sign-in":     {"X-User": "me@kazuha.org"},
	} {
		if code, body, _ := e.run(t, "alpha", runOK, hdr); code != 200 {
			t.Errorf("%s: %d %v", name, code, body)
		}
	}
}

func TestConsoleFreshSignInRefusalsAreWorded(t *testing.T) {
	t.Parallel()
	fc := &fakeConsole{}
	// one list: a passkey and a local account are administrators too, and each is told how to renew its sign-in
	e := newOneListConsole(t, fc)
	for name, c := range map[string]struct {
		hdr            map[string]string
		method, signin string
	}{
		"passkey": {map[string]string{"X-User": "me@kazuha.org", "X-Method": auth.MethodPasskey}, "passkey", auth.PasskeyFreshPath},
		"local":   {map[string]string{"X-User": "local:ops", "X-Method": auth.MethodLocal}, "local", auth.FreshLocalPath},
	} {
		hdr := hdrPlus(c.hdr, "X-Fresh-Age", "none")
		code, body, _ := e.run(t, "alpha", runOK, hdr)
		if code != http.StatusForbidden || body["error"] != "fresh_signin_required" || body["method"] != c.method || body["signin"] != c.signin || body["maxAgeSeconds"] != float64(43200) {
			t.Errorf("%s: %d %v", name, code, body)
		}
		if code, body, _ := e.run(t, "alpha", runOK, hdrPlus(c.hdr, "X-Fresh-Age", "43201")); code != http.StatusForbidden || body["error"] != "fresh_signin_required" {
			t.Errorf("%s, too old: %d %v", name, code, body)
		}
	}
	if fc.openCount() != 0 {
		t.Error("dialled")
	}
}

func TestConsoleReadOnlyMode(t *testing.T) {
	t.Parallel()
	fc := &fakeConsole{hosts: []string{"alpha"}}
	e := newCEnv(t, fc, func(o *api.Options, io *api.InfraOptions, c *api.ConsoleOptions) { o.ReadOnly = true })
	if code, body, _ := e.run(t, "alpha", runOK, fresh); code != http.StatusForbidden || body["error"] != "read_only" {
		t.Errorf("run: %d %v", code, body)
	}
	if code, body, _ := e.do(t, "GET", "/api/infra/hosts/alpha/console", nil, fresh); code != http.StatusForbidden || body["error"] != "read_only" {
		t.Errorf("state: %d %v", code, body)
	}
	_, m, _ := e.do(t, "GET", "/api/meta", nil, me)
	if u := m["user"].(map[string]any); u["canInfra"] != true || u["canInfraConsole"] != nil {
		t.Errorf("%v", u)
	}
	if fc.openCount() != 0 || len(e.events(t)) != 0 {
		t.Error("something happened")
	}
}

func TestConsoleRequestValidation(t *testing.T) {
	t.Parallel()
	fc := &fakeConsole{}
	e := newCEnv(t, fc, nil)
	if code, body, _ := e.run(t, "nowhere", runOK, fresh); code != 404 || body["error"] != "not_found" {
		t.Errorf("unknown host: %d %v", code, body)
	}
	for name, c := range map[string]struct {
		body any
		want string
	}{
		"unknown action":     {map[string]any{"action": "shell.exec"}, "bad_request"},
		"no action":          {map[string]any{}, "bad_request"},
		"missing unit":       {map[string]any{"action": "unit.status"}, "bad_request"},
		"bad unit":           {map[string]any{"action": "unit.status", "args": map[string]any{"unit": "nginx"}}, "bad_request"},
		"restart a socket":   {map[string]any{"action": "unit.restart", "args": map[string]any{"unit": "a.socket"}}, "bad_request"},
		"lines out of range": {map[string]any{"action": "journal.tail", "args": map[string]any{"lines": 5000}}, "bad_request"},
		"unknown argument":   {map[string]any{"action": "apt.update", "args": map[string]any{"x": 1}}, "bad_request"},
		"unknown field":      {map[string]any{"action": "apt.update", "force": true}, "bad_request"},
		"reboot":             {map[string]any{"action": "system.reboot"}, "confirm_required"},
		"reboot, false":      {map[string]any{"action": "system.reboot", "confirm": false}, "confirm_required"},
		"upgrade":            {map[string]any{"action": "apt.upgrade"}, "confirm_required"},
		"repair":             {map[string]any{"action": "packages.repair"}, "confirm_required"},
	} {
		if code, body, _ := e.run(t, "alpha", c.body, fresh); code != 400 || body["error"] != c.want {
			t.Errorf("%s: %d %v", name, code, body)
		}
	}
	if code, _, _ := e.run(t, "alpha", "not an object", fresh); code != 400 {
		t.Errorf("a body that is not an object: %d", code)
	}
	if fc.openCount() != 0 || len(e.events(t)) != 0 {
		t.Errorf("a refused request got as far as the audit log or the hub: %+v", e.events(t))
	}
	// confirmed, they go through; the others need no confirmation
	for _, body := range []map[string]any{
		{"action": "system.reboot", "confirm": true}, {"action": "apt.upgrade", "confirm": true}, {"action": "packages.repair", "confirm": true},
		{"action": "unit.restart", "args": map[string]any{"unit": "nginx.service"}}, {"action": "apt.update"}, {"action": "apt.upgradable"},
		{"action": "journal.tail", "args": map[string]any{"lines": 10, "unit": "ssh.service", "priority": "err"}},
	} {
		if code, out, _ := e.run(t, "alpha", body, fresh); code != 200 {
			t.Errorf("%v: %d %v", body, code, out)
		}
	}
}

func TestConsoleGoodRun(t *testing.T) {
	t.Parallel()
	fc := &fakeConsole{}
	e := newCEnv(t, fc, nil)
	// the line is written, and is durable, before anything is dialled
	fc.openHook = func() {
		if got := kinds(e.events(t)); !strings.HasSuffix(got, "console_started") {
			t.Errorf("when the hub was dialled the audit log held %q", got)
		}
	}
	code, out, hdr := e.run(t, "alpha", runOK, fresh)
	if code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/event-stream") || hdr.Get("Cache-Control") != "no-store" || hdr.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("%d %v", code, hdr)
	}
	evs := parseSSE(t, out["_body"].(string))
	if types(evs) != "started,output,output,done" {
		t.Fatalf("events %v", evs)
	}
	log := e.waitFinished(t, "console_started,console_finished")
	ref := fmt.Sprintf("rb-%d", log[0].Seq)
	if evs[0]["ref"] != ref || evs[0]["session"] != "0123456789abcdef0123456789abcdef" || evs[1]["data"] != "line one\n" || evs[2]["data"] != "line two\n" {
		t.Errorf("events %v (ref %s)", evs, ref)
	}
	done := evs[3]
	if done["ok"] != true || done["exit"] != float64(0) || done["tookMs"] != float64(7) || done["truncated"] != false || done["error"] != nil || fmt.Sprint(done["result"]) != "map[total:2]" {
		t.Errorf("done %v", done)
	}
	if o := fc.opens[0]; o.Host != "alpha" || o.Who != "me@kazuha.org" || o.Ref != ref || o.Recipient != e.hostKey {
		t.Errorf("open %+v", o)
	}
	st, fin := log[0], log[1]
	if st.Area != "infra" || st.Host != "alpha" || st.Action != "unit.status" || st.Identity != "me@kazuha.org" || st.Method != auth.MethodOIDC || st.InfraVia != "identity" ||
		detail(st, "args:") != `{"unit":"nginx.service"}` || detail(st, "commit:") == "" {
		t.Errorf("started %+v", st)
	}
	if fin.Host != "alpha" || fin.Action != "unit.status" || fin.Outcome != "ok" || fin.Identity != "me@kazuha.org" || detail(fin, "ref:") != ref ||
		detail(fin, "session:") != "0123456789abcdef0123456789abcdef" || detail(fin, "exit:") != "0" {
		t.Errorf("finished %+v", fin)
	}
	if got := fc.sessions[0].endsOf(); len(got) != 1 || got[0] != "done" {
		t.Errorf("ends %v", got)
	}
	// every request has its own ref
	e.run(t, "alpha", runOK, fresh)
	log = e.waitFinished(t, "console_started,console_finished,console_started,console_finished")
	if log[2].Seq == log[0].Seq || fc.opens[1].Ref != fmt.Sprintf("rb-%d", log[2].Seq) {
		t.Errorf("second ref %v", fc.opens[1].Ref)
	}
}

func TestConsoleDoneErrorsAndRefusalReasons(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		code, msg string
		reason    string // "" = none
		outcome   string
		auditCode string
	}{
		"config run":     {"refused", "a configuration run is in progress", "config_run", "refused", "config_run"},
		"cool-down":      {"refused", "the infra lock was let go a moment ago; a configuration run may be waiting for it, try again in a few seconds", "cooldown", "refused", "cooldown"},
		"another action": {"refused", "another console action is still running", "console_busy", "refused", "console_busy"},
		"ending":         {"refused", "the session is ending", "ending", "refused", "ending"},
		"something else": {"refused", "never heard of it", "other", "refused", "other"},
		"denied":         {"denied", "infra-agent.service cannot be restarted from the console", "", "denied", ""},
		"busy":           {"busy", "another action is running", "", "busy", ""},
		"timeout":        {"timeout", "the action took too long", "", "timeout", ""},
		"failed":         {"failed", "systemctl exited with status 5", "", "failed", ""},
		"not found":      {"not_found", "no such unit", "", "not_found", ""},
		"bad request":    {"bad_request", "unit is not a unit name", "", "bad_request", ""},
		"internal":       {"internal", "a fault", "", "internal", ""},
	} {
		fc := &fakeConsole{session: func() *fakeSession {
			return &fakeSession{run: func(s *fakeSession, a string, args json.RawMessage, on func(infraconsole.Event)) (infraconsole.Done, error) {
				return infraconsole.Done{OK: false, Exit: 1, TookMs: 3, Truncated: true, Error: &infraconsole.ActionError{Code: c.code, Message: c.msg}}, nil
			}}
		}}
		e := newCEnv(t, fc, nil)
		code, out, _ := e.run(t, "alpha", runOK, fresh)
		evs := parseSSE(t, out["_body"].(string))
		if code != 200 || types(evs) != "started,done" {
			t.Fatalf("%s: %d %v", name, code, evs)
		}
		done := evs[1]
		er, _ := done["error"].(map[string]any)
		if done["ok"] != false || done["exit"] != float64(1) || done["truncated"] != true || er["code"] != c.code || er["message"] != c.msg {
			t.Errorf("%s: %v", name, done)
		}
		if reason, has := er["reason"]; (c.reason == "") == has || (has && reason != c.reason) {
			t.Errorf("%s: reason %v", name, er)
		}
		fin := e.waitFinished(t, "console_started,console_finished")[1]
		if fin.Outcome != c.outcome || fin.Code != c.auditCode || detail(fin, "exit:") != "1" {
			t.Errorf("%s: finished %+v", name, fin)
		}
	}
}

func TestConsoleEndedAndLost(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		err     error
		want    string
		outcome string
		code    string
	}{
		"ended":      {&infraconsole.EndedError{Reason: "switched off"}, `{"reason":"switched off","type":"ended"}`, "ended", "switched off"},
		"lost":       {infraconsole.ErrLost, `{"type":"lost"}`, "lost", ""},
		"timeout":    {infraconsole.ErrTimeout, `{"type":"lost"}`, "lost", "timeout"},
		"a protocol": {&infraconsole.SessionError{Reason: "protocol"}, `{"type":"lost"}`, "lost", ""},
	} {
		fc := &fakeConsole{session: func() *fakeSession {
			return &fakeSession{run: func(s *fakeSession, a string, args json.RawMessage, on func(infraconsole.Event)) (infraconsole.Done, error) {
				on(infraconsole.Event{Type: "output", Data: "x"})
				return infraconsole.Done{}, c.err
			}}
		}}
		e := newCEnv(t, fc, nil)
		_, out, _ := e.run(t, "alpha", runOK, fresh)
		evs := parseSSE(t, out["_body"].(string))
		if types(evs) != "started,output,"+evs[2]["type"].(string) {
			t.Fatalf("%s: %v", name, evs)
		}
		b, _ := json.Marshal(evs[2])
		if string(b) != c.want {
			t.Errorf("%s: %s, want %s", name, b, c.want)
		}
		fin := e.waitFinished(t, "console_started,console_finished")[1]
		if fin.Outcome != c.outcome || fin.Code != c.code {
			t.Errorf("%s: %+v", name, fin)
		}
	}
}

func TestConsoleOpenErrorMapping(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		err       error
		status    int
		code      string
		extra     map[string]any
		auditCode string
	}{
		"not listening": {&infraconsole.SocketError{Code: "not_listening"}, 409, "not_listening", map[string]any{"hub": "not_listening"}, "not_listening"},
		"unknown host":  {&infraconsole.SocketError{Code: "unknown_host"}, 409, "not_listening", map[string]any{"hub": "unknown_host"}, "not_listening"},
		"busy":          {&infraconsole.SocketError{Code: "busy"}, 409, "busy", map[string]any{"scope": "host"}, "busy"},
		"too many":      {&infraconsole.SocketError{Code: "too_many"}, 503, "hub_unavailable", map[string]any{"detail": "too_many"}, "hub_unavailable"},
		"missing":       {&infraconsole.DialError{Detail: "missing", Err: errors.New("no such file")}, 503, "hub_unavailable", map[string]any{"detail": "missing"}, "hub_unavailable"},
		"refused":       {&infraconsole.DialError{Detail: "refused", Err: errors.New("refused")}, 503, "hub_unavailable", map[string]any{"detail": "refused"}, "hub_unavailable"},
		"denied":        {&infraconsole.DialError{Detail: "denied", Err: errors.New("denied")}, 503, "hub_unavailable", map[string]any{"detail": "denied"}, "hub_unavailable"},
		"tls":           {&infraconsole.SessionError{Reason: "tls", Err: errors.New("bad certificate")}, 502, "agent_refused", map[string]any{"reason": "tls"}, "agent_refused:tls"},
		"auth":          {&infraconsole.AuthError{Reason: "wrong_nonce"}, 502, "agent_refused", map[string]any{"reason": "wrong_nonce"}, "agent_refused:wrong_nonce"},
		"no answer":     {&infraconsole.AuthError{Reason: "no_answer"}, 502, "agent_refused", map[string]any{"reason": "no_answer"}, "agent_refused:no_answer"},
		"no ready":      {&infraconsole.SessionError{Reason: "no_ready"}, 502, "agent_refused", map[string]any{"reason": "no_ready"}, "agent_refused:no_ready"},
		"went away":     {fmt.Errorf("%w: eof", infraconsole.ErrLost), 502, "agent_refused", map[string]any{"reason": "connection"}, "agent_refused:connection"},
	} {
		fc := &fakeConsole{openErr: c.err}
		e := newCEnv(t, fc, nil)
		code, body, _ := e.run(t, "alpha", runOK, fresh)
		if code != c.status || body["error"] != c.code {
			t.Errorf("%s: %d %v", name, code, body)
		}
		for k, v := range c.extra {
			if body[k] != v {
				t.Errorf("%s: %s = %v, want %v", name, k, body[k], v)
			}
		}
		evs := e.waitKinds(t, "console_started,console_refused")
		if evs[1].Code != c.auditCode || detail(evs[1], "ref:") != fmt.Sprintf("rb-%d", evs[0].Seq) || evs[1].Host != "alpha" || evs[1].Action != "unit.status" {
			t.Errorf("%s: refused %+v", name, evs[1])
		}
		// the machine's place is free again
		fc.mu.Lock()
		fc.openErr = nil
		fc.mu.Unlock()
		if code, _, _ := e.run(t, "alpha", runOK, fresh); code != 200 {
			t.Errorf("%s: the next request got %d", name, code)
		}
	}
}

func TestConsoleActionNotOffered(t *testing.T) {
	t.Parallel()
	fc := &fakeConsole{session: func() *fakeSession { return &fakeSession{offered: []string{"unit.status"}} }}
	e := newCEnv(t, fc, nil)
	code, body, _ := e.run(t, "alpha", map[string]any{"action": "apt.update"}, fresh)
	if code != 502 || body["error"] != "agent_refused" || body["reason"] != "action_not_offered" {
		t.Fatalf("%d %v", code, body)
	}
	evs := e.waitKinds(t, "console_started,console_refused")
	if evs[1].Code != "agent_refused:action_not_offered" {
		t.Errorf("%+v", evs[1])
	}
	if s := fc.sessions[0]; len(s.endsOf()) != 1 || len(s.ran) != 0 {
		t.Errorf("ends %v, ran %v", s.endsOf(), s.ran)
	}
}

func TestConsoleHostKeyErrors(t *testing.T) {
	t.Parallel()
	fc := &fakeConsole{}
	e := newCEnv(t, fc, nil)
	for host, reason := range map[string]string{"beta": "not_in_sops_rule", "gamma": "missing"} {
		code, body, _ := e.run(t, host, runOK, fresh)
		if code != 422 || body["error"] != "host_key" || body["reason"] != reason {
			t.Errorf("%s: %d %v", host, code, body)
		}
	}
	if fc.openCount() != 0 {
		t.Error("dialled")
	}
	// no console_started: nothing was started
	for _, ev := range e.events(t) {
		if ev.Event != "console_refused" || ev.Code != "host_key" || (ev.Host == "beta") != (ev.Reason == "not_in_sops_rule") {
			t.Errorf("event %+v", ev)
		}
	}
}

func TestConsoleAuditFailureFailsClosed(t *testing.T) {
	t.Parallel()
	testutil.SkipOnWindows(t, "a read-only directory does not stop files being created in it on Windows")
	fc := &fakeConsole{}
	e := newCEnv(t, fc, nil)
	if err := os.Chmod(e.auditDir, 0o500); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.Chmod(e.auditDir, 0o700) })
	for i := 0; i < 2; i++ { // the second request shows the machine's place was let go
		code, body, _ := e.run(t, "alpha", runOK, fresh)
		if code != 503 || body["error"] != "audit_unavailable" {
			t.Fatalf("%d %v", code, body)
		}
	}
	if fc.openCount() != 0 {
		t.Error("the hub was dialled although the audit line could not be written")
	}
}

func TestConsoleWithoutAnAuditLogFailsClosed(t *testing.T) {
	t.Parallel()
	fc := &fakeConsole{}
	e := newCEnv(t, fc, func(o *api.Options, io *api.InfraOptions, c *api.ConsoleOptions) { o.Audit = nil })
	if code, body, _ := e.run(t, "alpha", runOK, fresh); code != 503 || body["error"] != "audit_unavailable" || fc.openCount() != 0 {
		t.Errorf("%d %v", code, body)
	}
}

func TestConsoleState(t *testing.T) {
	t.Parallel()
	fc := &fakeConsole{hosts: []string{"alpha", "other"}}
	e := newCEnv(t, fc, nil)
	get := func(host string, hdr map[string]string) (int, map[string]any) {
		code, body, _ := e.do(t, "GET", "/api/infra/hosts/"+host+"/console", nil, hdr)
		return code, body
	}
	code, body := get("alpha", fresh)
	if code != 200 || body["state"] != "listening" || body["fresh"] != true || body["maxAgeSeconds"] != float64(43200) || body["method"] != nil || body["signin"] != nil {
		t.Fatalf("%d %v", code, body)
	}
	signedIn := e.now.Add(-30 * time.Second).UTC().Format(time.RFC3339)
	if body["signedInAt"] != signedIn || body["freshUntil"] != e.now.Add(-30*time.Second).Add(auth.FreshSignInWindow).UTC().Format(time.RFC3339) {
		t.Errorf("times %v", body)
	}
	acts := body["actions"].([]any)
	if len(acts) != 8 {
		t.Fatalf("%v", acts)
	}
	first := acts[0].(map[string]any)
	last := acts[7].(map[string]any)
	if first["name"] != "unit.status" || first["confirm"] != false || first["cancellable"] != true || first["timeoutSeconds"] != float64(30) ||
		last["name"] != "system.reboot" || last["confirm"] != true || last["cancellable"] != false {
		t.Errorf("catalog %v ... %v", first, last)
	}
	if _, body = get("beta", fresh); body["state"] != "not_listening" {
		t.Errorf("%v", body)
	}
	// never signed in again: not fresh, no times to give, and how to renew it, as the infra editors' state says
	if _, body = get("alpha", map[string]string{"X-User": "me@kazuha.org", "X-Fresh-Age": "none"}); body["fresh"] != false || body["freshUntil"] != nil || body["signedInAt"] != nil ||
		body["method"] != "sso" || body["signin"] != auth.FreshSignInPath || body["maxAgeSeconds"] != float64(43200) {
		t.Errorf("%v", body)
	}
	// older than the window: the time of the sign-in is told, the end of its freshness is not
	if _, body = get("alpha", map[string]string{"X-User": "me@kazuha.org", "X-Fresh-Age": "43201"}); body["fresh"] != false || body["freshUntil"] != nil || body["signedInAt"] == nil || body["method"] != "sso" {
		t.Errorf("%v", body)
	}
	if _, body = get("alpha", map[string]string{"X-User": "me@kazuha.org", "X-Fresh-Age": "43199"}); body["fresh"] != true {
		t.Errorf("%v", body)
	}
	fc.mu.Lock()
	fc.hostsErr = errors.New("no hub")
	fc.mu.Unlock()
	if _, body = get("alpha", fresh); body["state"] != "hub_unavailable" {
		t.Errorf("%v", body)
	}
	if code, _ = get("nowhere", fresh); code != 404 {
		t.Errorf("unknown host %d", code)
	}
}

func TestConsoleStateIsCachedForAFewSeconds(t *testing.T) {
	t.Parallel()
	fc := &fakeConsole{hosts: []string{"alpha"}}
	e := newCEnv(t, fc, func(o *api.Options, io *api.InfraOptions, c *api.ConsoleOptions) { c.HostsCache = time.Hour })
	for i := 0; i < 3; i++ {
		e.do(t, "GET", "/api/infra/hosts/alpha/console", nil, fresh)
		e.do(t, "GET", "/api/infra/hosts/beta/console", nil, fresh)
	}
	if fc.hostsN != 1 {
		t.Errorf("%d calls to the hub's socket", fc.hostsN)
	}
}

// gate is a channel that actions wait on, and the one way to let them go: opening it twice does nothing, and a test that fails
// half way lets its actions go too, so that the server can be shut down.
func gate(t *testing.T) (<-chan struct{}, func()) {
	t.Helper()
	ch := make(chan struct{})
	var once sync.Once
	open := func() { once.Do(func() { close(ch) }) }
	t.Cleanup(open)
	return ch, open
}

// One session per machine, and the stream says it is alive while the action runs.
//
// The order of the audit lines is guaranteed from the moment the first request has reached the hub: its console_started line
// is durable before anything is dialled, so a request that comes after that is refused after it. Before that moment the order is
// not guaranteed and is not meant to be: the machine's place is taken (consoleAcquire) before the line is written, so a second
// request that comes while the first is still reading the host's key from the repository is answered busy, and its
// console_refused line can come before the console_started line of the first. The test therefore does not send the second
// request until the stream of the first has begun (the response headers come after the Open of the session).
func TestConsoleKeepAlivesAndOnePerMachine(t *testing.T) {
	t.Parallel()
	release, open := gate(t)
	fc := &fakeConsole{session: func() *fakeSession {
		return &fakeSession{run: func(s *fakeSession, a string, args json.RawMessage, on func(infraconsole.Event)) (infraconsole.Done, error) {
			<-release
			return infraconsole.Done{OK: true}, nil
		}}
	}}
	e := newCEnv(t, fc, func(o *api.Options, io *api.InfraOptions, c *api.ConsoleOptions) { c.WaitEvery = 30 * time.Millisecond })
	br, _, _ := e.openStream(t, "alpha", `{"action":"unit.status","args":{"unit":"nginx.service"}}`)
	next := func() map[string]any { return readEvent(t, br) }
	if ev := next(); ev["type"] != "started" {
		t.Fatalf("%v", ev)
	}
	// the machine is taken, and the global count does not matter for another machine
	if code, body, _ := e.run(t, "alpha", runOK, fresh); code != 409 || body["error"] != "busy" || body["scope"] != "host" {
		t.Errorf("a second session on the same machine: %d %v", code, body)
	}
	// the stream keeps telling the browser that the session is alive while the action runs
	// (every 30 ms here; the bound is far below the default period, so a WaitEvery that was ignored does not pass)
	began := time.Now()
	for waits := 0; waits < 2; {
		if ev := next(); ev["type"] == "wait" {
			waits++
		}
	}
	if d := time.Since(began); d > 10*time.Second {
		t.Errorf("two waits took %v", d)
	}
	open()
	for ev := next(); ev["type"] != "done"; ev = next() {
		if ev["type"] != "wait" {
			t.Errorf("unexpected event %v", ev)
		}
	}
	got := e.waitFinished(t, "console_started,console_refused,console_finished")
	if got[1].Code != "busy" {
		t.Errorf("%+v", got[1])
	}
	if code, _, _ := e.run(t, "alpha", runOK, fresh); code != 200 {
		t.Errorf("after the first ended: %d", code)
	}
}

func TestConsoleEightSessionsAtMost(t *testing.T) {
	t.Parallel()
	release, open := gate(t)
	fc := &fakeConsole{session: func() *fakeSession {
		return &fakeSession{run: func(s *fakeSession, a string, args json.RawMessage, on func(infraconsole.Event)) (infraconsole.Done, error) {
			<-release
			return infraconsole.Done{OK: true}, nil
		}}
	}}
	hosts := []string{"alpha", "beta", "gamma"}
	var inv strings.Builder
	inv.WriteString("all:\n  children:\n    managed:\n      hosts:\n")
	for i := 0; i < 9; i++ {
		fmt.Fprintf(&inv, "        h%d:\n", i)
	}
	_ = hosts
	e := newCEnvInventory(t, fc, inv.String())
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			e.run(t, fmt.Sprintf("h%d", i), runOK, fresh)
		}(i)
	}
	waitCond(t, "eight sessions to be open", func() bool { return fc.openCount() >= 8 })
	if code, body, _ := e.run(t, "h8", runOK, fresh); code != 503 || body["error"] != "too_many" || body["detail"] != nil {
		t.Errorf("the ninth session: %d %v", code, body)
	}
	open()
	wg.Wait()
	refused := 0
	for _, ev := range e.events(t) {
		if ev.Event == "console_refused" {
			refused++
			if ev.Code != "too_many" || ev.Host != "h8" {
				t.Errorf("refused %+v", ev)
			}
		}
	}
	if refused != 1 {
		t.Errorf("%d refusals in the audit log", refused)
	}
}

// newCEnvInventory is newCEnv with the age keys of every host of an inventory in its SOPS rules.
func newCEnvInventory(t *testing.T, fc *fakeConsole, inventory string) *cEnv {
	t.Helper()
	e := &cEnv{fc: fc, auditDir: filepath.Join(t.TempDir(), "audit")}
	var err error
	if e.log, err = audit.Open(e.auditDir, audit.Options{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.log.Close)
	seed := map[string]string{"inventory/hosts.yml": inventory}
	var rules strings.Builder
	rules.WriteString("creation_rules:\n")
	for i := 0; i < 9; i++ {
		id, _ := age.GenerateX25519Identity()
		seed[fmt.Sprintf("inventory/host_vars/h%d.yml", i)] = "age_public_key: " + id.Recipient().String() + "\n"
		fmt.Fprintf(&rules, "  - path_regex: ^secrets/h%d\\.sops\\.yaml$\n    age: %s\n", i, id.Recipient().String())
	}
	seed[".sops.yaml"] = rules.String()
	e.wEnv = newWEnvX(t, wExtra{seed: seed}, func(o *api.Options, io *api.InfraOptions) {
		o.Audit = e.log
		io.Console = &api.ConsoleOptions{Client: fc, HostsCache: -1}
	})
	return e
}

// readStream starts a run with a request context of its own, and returns what is needed to read the stream and to leave.
func (e *cEnv) openStream(t *testing.T, host string, body string) (*bufio.Reader, context.CancelFunc, *http.Response) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, "POST", e.ts.URL+"/api/infra/hosts/"+host+"/console/run", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range fresh {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	return bufio.NewReader(resp.Body), cancel, resp
}

func readEvent(t *testing.T, br *bufio.Reader) map[string]any {
	t.Helper()
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if _, err := br.ReadString('\n'); err != nil { // the empty line that ends the event
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &m); err != nil {
		t.Fatalf("%q: %v", line, err)
	}
	return m
}

func TestConsoleBrowserLeavesDuringACancellableAction(t *testing.T) {
	t.Parallel()
	fc := &fakeConsole{session: func() *fakeSession {
		return &fakeSession{run: func(s *fakeSession, a string, args json.RawMessage, on func(infraconsole.Event)) (infraconsole.Done, error) {
			on(infraconsole.Event{Type: "output", Data: "tailing\n"})
			<-s.cancelled // the action ends when it is cancelled
			return infraconsole.Done{OK: false, Exit: -1, Error: &infraconsole.ActionError{Code: "failed", Message: "cancelled"}}, nil
		}}
	}}
	e := newCEnv(t, fc, nil)
	br, leave, _ := e.openStream(t, "alpha", `{"action":"journal.tail","args":{"lines":5}}`)
	if ev := readEvent(t, br); ev["type"] != "started" {
		t.Fatalf("%v", ev)
	}
	if ev := readEvent(t, br); ev["type"] != "output" {
		t.Fatalf("%v", ev)
	}
	leave()
	select {
	case <-fc.sessions[0].cancelled:
	case <-time.After(consoleWait):
		t.Fatal("the action was not cancelled when the browser left")
	}
	if got := fc.sessions[0].cancelsOf(); len(got) != 1 || got[0] != 1 {
		t.Errorf("cancels %v", got)
	}
	fin := e.waitFinished(t, "console_started,console_finished")[1]
	if fin.Outcome != "failed" {
		t.Errorf("%+v", fin)
	}
	waitCond(t, "the session to be ended", func() bool { return len(fc.sessions[0].endsOf()) != 0 })
	if got := fc.sessions[0].endsOf(); len(got) != 1 {
		t.Errorf("the session was not ended: %v", got)
	}
	// the machine's place is free again
	fc.setSession(nil)
	waitCond(t, "the machine's place to be let go", func() bool {
		code, _, _ := e.run(t, "alpha", runOK, fresh)
		return code == 200
	})
}

func TestConsoleBrowserLeavesDuringAnUpgrade(t *testing.T) {
	t.Parallel()
	release, open := gate(t)
	fc := &fakeConsole{session: func() *fakeSession {
		return &fakeSession{run: func(s *fakeSession, a string, args json.RawMessage, on func(infraconsole.Event)) (infraconsole.Done, error) {
			on(infraconsole.Event{Type: "output", Data: "Unpacking\n"})
			<-release // an upgrade cannot be stopped: it runs to its end
			return infraconsole.Done{OK: true, Exit: 0, TookMs: 42}, nil
		}}
	}}
	e := newCEnv(t, fc, nil)
	br, leave, _ := e.openStream(t, "alpha", `{"action":"apt.upgrade","confirm":true}`)
	readEvent(t, br)
	readEvent(t, br)
	leave()
	// Nothing must happen now, so there is nothing to wait for: the pause gives a cancel that the server would wrongly send time
	// to arrive. A slow runner makes the pause less useful, never the test fail.
	time.Sleep(300 * time.Millisecond)
	if got := fc.sessions[0].cancelsOf(); len(got) != 0 {
		t.Errorf("an action that cannot be cancelled was cancelled: %v", got)
	}
	// still running: the machine is taken, and nothing is finished yet
	if code, body, _ := e.run(t, "alpha", runOK, fresh); code != 409 || body["error"] != "busy" {
		t.Errorf("during the upgrade: %d %v", code, body)
	}
	for _, ev := range e.events(t) {
		if ev.Event == "console_finished" {
			t.Errorf("finished too early: %+v", ev)
		}
	}
	open()
	got := e.waitFinished(t, "console_started,console_refused,console_finished")
	if fin := got[2]; fin.Outcome != "ok" || fin.Action != "apt.upgrade" || detail(fin, "ref:") != fmt.Sprintf("rb-%d", got[0].Seq) {
		t.Errorf("%+v", fin)
	}
	if len(fc.sessions[0].cancelsOf()) != 0 {
		t.Error("cancelled")
	}
}

// ---- the review's cases ----

func TestConsoleSlowBrowserNeverHoldsTheSessionBack(t *testing.T) {
	t.Parallel()
	const chunks = 3000
	chunk := strings.Repeat("x", 32<<10)
	fc := &fakeConsole{session: func() *fakeSession {
		return &fakeSession{run: func(s *fakeSession, a string, args json.RawMessage, on func(infraconsole.Event)) (infraconsole.Done, error) {
			for i := 0; i < chunks; i++ {
				on(infraconsole.Event{Type: "output", Data: chunk})
			}
			return infraconsole.Done{OK: true, TookMs: 5}, nil
		}}
	}}
	e := newCEnv(t, fc, nil)
	br, _, _ := e.openStream(t, "alpha", `{"action":"unit.status","args":{"unit":"nginx.service"}}`)
	if ev := readEvent(t, br); ev["type"] != "started" {
		t.Fatalf("%v", ev)
	}
	// The browser reads nothing now. The session still ends: the audit line is written and the machine is let go.
	e.waitFinished(t, "console_started,console_finished") // and every session ended once
	if got := fc.sessions[0].endsOf(); len(got) != 1 {
		t.Fatalf("the session was not ended while the browser stalled: %v", got)
	}
	// Then it reads on: some output is gone, and the last event is done and says so.
	outputs := 0
	var last map[string]any
	for {
		ev := readEvent(t, br)
		if ev["type"] == "output" {
			outputs++
			continue
		}
		last = ev
		break
	}
	if outputs >= chunks || last["type"] != "done" || last["ok"] != true || last["truncated"] != true {
		t.Errorf("%d outputs of %d, last %v", outputs, chunks, last)
	}
}

func TestConsoleASessionThatPanicsIsAnnouncedAndLetGo(t *testing.T) {
	t.Parallel()
	fc := &fakeConsole{session: func() *fakeSession {
		return &fakeSession{run: func(s *fakeSession, a string, args json.RawMessage, on func(infraconsole.Event)) (infraconsole.Done, error) {
			on(infraconsole.Event{Type: "output", Data: "before\n"})
			panic("boom")
		}}
	}}
	e := newCEnv(t, fc, nil)
	code, out, _ := e.run(t, "alpha", runOK, fresh)
	evs := parseSSE(t, out["_body"].(string))
	if code != 200 || types(evs) != "started,output,done" {
		t.Fatalf("%d %v", code, evs)
	}
	er, _ := evs[2]["error"].(map[string]any)
	if evs[2]["ok"] != false || er["code"] != "internal" {
		t.Errorf("done %v", evs[2])
	}
	fin := e.waitFinished(t, "console_started,console_finished")[1]
	if fin.Outcome != "internal" {
		t.Errorf("%+v", fin)
	}
	if got := fc.sessions[0].endsOf(); len(got) != 1 {
		t.Errorf("ends %v", got)
	}
	fc.setSession(nil)
	if code, _, _ := e.run(t, "alpha", runOK, fresh); code != 200 {
		t.Errorf("the machine stayed taken: %d", code)
	}
}

func TestConsoleBrowserGoneBeforeTheRunIsNotSent(t *testing.T) {
	t.Parallel()
	// nothing is sent for any action, whether it can be cancelled or not
	for name, body := range map[string]string{
		"cancellable":     `{"action":"journal.tail","args":{"lines":5}}`,
		"not cancellable": `{"action":"apt.upgrade","confirm":true}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			browserGoneBeforeTheRun(t, body)
		})
	}
}

func browserGoneBeforeTheRun(t *testing.T, body string) {
	t.Helper()
	leave := make(chan context.CancelFunc, 1)
	fc := &fakeConsole{session: func() *fakeSession {
		return &fakeSession{hubHook: func() {
			// Called when the stream begins: the browser leaves, and the server is given time to notice that the connection is
			// closed. Nothing in the test can see when it has; a pause that is too short makes the server send the run
			// (it did not know), so it is long. It costs this much time on every run and cannot make the test fail.
			(<-leave)()
			time.Sleep(5 * time.Second)
		}}
	}}
	e := newCEnv(t, fc, nil)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	leave <- cancel
	req, _ := http.NewRequestWithContext(ctx, "POST", e.ts.URL+"/api/infra/hosts/alpha/console/run", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range fresh {
		req.Header.Set(k, v)
	}
	if resp, err := http.DefaultClient.Do(req); err == nil {
		resp.Body.Close()
	}
	fin := e.waitFinished(t, "console_started,console_finished")[1]
	if fin.Outcome != "cancelled" {
		t.Errorf("%+v", fin)
	}
	s := fc.sessions[0]
	if len(s.ran) != 0 || len(s.cancelsOf()) != 0 {
		t.Errorf("the run was sent: ran %v, cancels %v", s.ran, s.cancelsOf())
	}
	if len(s.endsOf()) != 1 { // waitFinished waited for the end
		t.Errorf("ends %v", s.endsOf())
	}
	fc.setSession(nil)
	waitCond(t, "the machine's place to be let go", func() bool {
		code, _, _ := e.run(t, "alpha", runOK, fresh)
		return code == 200
	})
}

func TestConsoleTheMachineIsFreeAsSoonAsTheStreamEnds(t *testing.T) {
	t.Parallel()
	e := newCEnv(t, &fakeConsole{}, nil)
	for i := 0; i < 10; i++ {
		if code, body, _ := e.run(t, "alpha", runOK, fresh); code != 200 {
			t.Fatalf("run %d right after the last: %d %v", i, code, body)
		}
	}
}

func TestConsoleRunBodyMustBeOneObject(t *testing.T) {
	t.Parallel()
	fc := &fakeConsole{}
	e := newCEnv(t, fc, nil)
	post := func(body string) (int, string) {
		req, _ := http.NewRequest("POST", e.ts.URL+"/api/infra/hosts/alpha/console/run", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range fresh {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	for _, body := range []string{
		`{"action":"apt.update"} {"action":"apt.update"}`, `{"action":"apt.update"} x`, `{"action":"apt.update"}{}`, `{"action":"apt.update"}]`,
	} {
		if code, out := post(body); code != 400 || !strings.Contains(out, `"bad_request"`) {
			t.Errorf("%q: %d %s", body, code, out)
		}
	}
	if fc.openCount() != 0 || len(e.events(t)) != 0 {
		t.Errorf("a refused body got as far as the hub: %d opens", fc.openCount())
	}
	if code, out := post(`{"action":"apt.update"}` + "\n "); code != 200 {
		t.Errorf("trailing white space: %d %s", code, out)
	}
}

func TestConsoleLocalFailuresAreInternalErrors(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		err       error
		status    int
		code      string
		auditCode string
	}{
		"certificate":       {&infraconsole.LocalError{What: "the certificate", Err: errors.New("no entropy")}, 500, "internal", "internal"},
		"something strange": {errors.New("unexpected"), 500, "internal", "internal"},
		"invalid":           {fmt.Errorf("%w: a name", infraconsole.ErrInvalid), 400, "bad_request", "bad_request"},
	} {
		fc := &fakeConsole{openErr: c.err}
		e := newCEnv(t, fc, nil)
		code, body, _ := e.run(t, "alpha", runOK, fresh)
		if code != c.status || body["error"] != c.code {
			t.Errorf("%s: %d %v", name, code, body)
		}
		evs := e.waitKinds(t, "console_started,console_refused")
		if evs[1].Code != c.auditCode || detail(evs[1], "ref:") != fmt.Sprintf("rb-%d", evs[0].Seq) {
			t.Errorf("%s: %+v", name, evs[1])
		}
	}
}

func TestConsoleHostsAreAskedWithAContextOfTheirOwn(t *testing.T) {
	t.Parallel()
	entered := make(chan struct{}, 4)
	fc := &fakeConsole{hosts: []string{"alpha"}}
	fc.hostsFn = func(ctx context.Context) ([]string, error) {
		entered <- struct{}{}
		time.Sleep(300 * time.Millisecond)
		if err := ctx.Err(); err != nil { // the first visitor's request is gone
			return nil, err
		}
		return []string{"alpha"}, nil
	}
	e := newCEnv(t, fc, func(o *api.Options, io *api.InfraOptions, c *api.ConsoleOptions) { c.HostsCache = time.Hour })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, "GET", e.ts.URL+"/api/infra/hosts/alpha/console", nil)
	for k, v := range fresh {
		req.Header.Set(k, v)
	}
	go func() {
		<-entered
		cancel()
	}()
	if resp, err := http.DefaultClient.Do(req); err == nil {
		resp.Body.Close()
	}
	code, body, _ := e.do(t, "GET", "/api/infra/hosts/alpha/console", nil, fresh)
	if code != 200 || body["state"] != "listening" {
		t.Errorf("%d %v", code, body)
	}
	if fc.hostsN != 1 {
		t.Errorf("%d calls to the hub", fc.hostsN)
	}
}

func TestConsoleHostKeyOfAnotherHost(t *testing.T) {
	t.Parallel()
	fc := &fakeConsole{}
	shared, _ := age.GenerateX25519Identity()
	own, _ := age.GenerateX25519Identity()
	e := newCEnvKeys(t, fc, map[string]string{"h0": shared.Recipient().String(), "h1": shared.Recipient().String(), "h2": own.Recipient().String()})
	for host, want := range map[string]string{"h0": "not_this_host", "h1": "not_this_host"} {
		code, body, _ := e.run(t, host, runOK, fresh)
		if code != 422 || body["error"] != "host_key" || body["reason"] != want {
			t.Errorf("%s: %d %v", host, code, body)
		}
	}
	if code, body, _ := e.run(t, "h2", runOK, fresh); code != 200 {
		t.Errorf("h2: %d %v", code, body)
	}
	for _, ev := range e.events(t) {
		if ev.Event == "console_refused" && (ev.Code != "host_key" || ev.Reason != "not_this_host") {
			t.Errorf("event %+v", ev)
		}
	}
}

// newCEnvKeys makes a repository whose hosts have the given age keys, each in its own SOPS rule.
func newCEnvKeys(t *testing.T, fc *fakeConsole, keys map[string]string) *cEnv {
	t.Helper()
	e := &cEnv{fc: fc, auditDir: filepath.Join(t.TempDir(), "audit")}
	var err error
	if e.log, err = audit.Open(e.auditDir, audit.Options{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.log.Close)
	var inv, rules strings.Builder
	inv.WriteString("all:\n  children:\n    managed:\n      hosts:\n")
	rules.WriteString("creation_rules:\n")
	seed := map[string]string{}
	for host, key := range keys {
		fmt.Fprintf(&inv, "        %s:\n", host)
		seed["inventory/host_vars/"+host+".yml"] = "age_public_key: " + key + "\n"
		fmt.Fprintf(&rules, "  - path_regex: ^secrets/%s\\.sops\\.yaml$\n    age: %s\n", host, key)
	}
	seed["inventory/hosts.yml"], seed[".sops.yaml"] = inv.String(), rules.String()
	e.wEnv = newWEnvX(t, wExtra{seed: seed}, func(o *api.Options, io *api.InfraOptions) {
		o.Audit = e.log
		io.Console = &api.ConsoleOptions{Client: fc, HostsCache: -1}
	})
	return e
}

// ---- the second review's cases ----

func TestConsoleEndedAndLostSayWhenOutputWasDropped(t *testing.T) {
	t.Parallel()
	chunk := strings.Repeat("x", 32<<10)
	for name, c := range map[string]struct {
		err  error
		last string
	}{"ended": {&infraconsole.EndedError{Reason: "switched off"}, "ended"}, "lost": {infraconsole.ErrLost, "lost"}} {
		fc := &fakeConsole{session: func() *fakeSession {
			return &fakeSession{run: func(s *fakeSession, a string, args json.RawMessage, on func(infraconsole.Event)) (infraconsole.Done, error) {
				for i := 0; i < 3000; i++ {
					on(infraconsole.Event{Type: "output", Data: chunk})
				}
				return infraconsole.Done{}, c.err
			}}
		}}
		e := newCEnv(t, fc, nil)
		br, _, _ := e.openStream(t, "alpha", `{"action":"unit.status","args":{"unit":"nginx.service"}}`)
		readEvent(t, br)
		e.waitFinished(t, "console_started,console_finished")
		var last map[string]any
		for {
			if ev := readEvent(t, br); ev["type"] != "output" {
				last = ev
				break
			}
		}
		if last["type"] != c.last || last["truncated"] != true {
			t.Errorf("%s: %v", name, last)
		}
	}
	// without a drop the key is not there
	fc := &fakeConsole{session: func() *fakeSession {
		return &fakeSession{run: func(s *fakeSession, a string, args json.RawMessage, on func(infraconsole.Event)) (infraconsole.Done, error) {
			return infraconsole.Done{}, infraconsole.ErrLost
		}}
	}}
	e := newCEnv(t, fc, nil)
	_, out, _ := e.run(t, "alpha", runOK, fresh)
	if evs := parseSSE(t, out["_body"].(string)); evs[len(evs)-1]["truncated"] != nil {
		t.Errorf("%v", evs)
	}
}

func TestConsoleQueuedOutputIsCappedByBytes(t *testing.T) {
	t.Parallel()
	const chunks = 400 // 50 MiB in all, far fewer events than the count cap
	chunk := strings.Repeat("y", 128<<10)
	fc := &fakeConsole{session: func() *fakeSession {
		return &fakeSession{run: func(s *fakeSession, a string, args json.RawMessage, on func(infraconsole.Event)) (infraconsole.Done, error) {
			for i := 0; i < chunks; i++ {
				on(infraconsole.Event{Type: "output", Data: chunk})
			}
			return infraconsole.Done{OK: true}, nil
		}}
	}}
	e := newCEnv(t, fc, nil)
	br, _, _ := e.openStream(t, "alpha", `{"action":"unit.status","args":{"unit":"nginx.service"}}`)
	readEvent(t, br)
	e.waitFinished(t, "console_started,console_finished")
	outputs := 0
	var last map[string]any
	for {
		ev := readEvent(t, br)
		if ev["type"] == "output" {
			outputs++
			continue
		}
		last = ev
		break
	}
	if outputs >= chunks || last["type"] != "done" || last["truncated"] != true {
		t.Errorf("%d outputs of %d, last %v", outputs, chunks, last)
	}
}

func TestConsoleShutdownCancelsWhatCanBeCancelled(t *testing.T) {
	t.Parallel()
	fc := &fakeConsole{session: func() *fakeSession {
		return &fakeSession{run: func(s *fakeSession, a string, args json.RawMessage, on func(infraconsole.Event)) (infraconsole.Done, error) {
			on(infraconsole.Event{Type: "output", Data: "tailing\n"})
			<-s.cancelled
			return infraconsole.Done{OK: false, Exit: -1, Error: &infraconsole.ActionError{Code: "failed", Message: "cancelled"}}, nil
		}}
	}}
	e := newCEnv(t, fc, nil)
	br, _, _ := e.openStream(t, "alpha", `{"action":"journal.tail","args":{"lines":5}}`)
	readEvent(t, br)
	readEvent(t, br)
	ctx, cancel := context.WithTimeout(context.Background(), consoleWait)
	defer cancel()
	e.console.Shutdown(ctx)
	if ctx.Err() != nil {
		t.Fatal("Shutdown waited for the whole limit")
	}
	fin := e.waitFinished(t, "console_started,console_finished")[1]
	if fin.Outcome != "failed" || len(fc.sessions[0].cancelsOf()) != 1 {
		t.Errorf("%+v cancels %v", fin, fc.sessions[0].cancelsOf())
	}
}

func TestConsoleShutdownGivesUpOnWhatCannotBeStopped(t *testing.T) {
	t.Parallel()
	release, open := gate(t)
	fc := &fakeConsole{session: func() *fakeSession {
		return &fakeSession{run: func(s *fakeSession, a string, args json.RawMessage, on func(infraconsole.Event)) (infraconsole.Done, error) {
			on(infraconsole.Event{Type: "output", Data: "Unpacking\n"})
			<-release
			return infraconsole.Done{OK: true}, nil
		}}
	}}
	e := newCEnv(t, fc, nil)
	br, _, _ := e.openStream(t, "alpha", `{"action":"apt.upgrade","confirm":true}`)
	readEvent(t, br)
	readEvent(t, br)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	e.console.Shutdown(ctx)
	if len(fc.sessions[0].cancelsOf()) != 0 {
		t.Error("an action that cannot be cancelled was cancelled")
	}
	fin := e.waitFinished(t, "console_started,console_finished")[1]
	if fin.Outcome != "lost" || fin.Code != "shutdown" || fin.Reason != "rackbook_stopped" || detail(fin, "ref:") == "" {
		t.Errorf("%+v", fin)
	}
	// the run ends later: it must not write a second line, nor end the session twice
	open()
	waitCond(t, "the machine's place to be let go", func() bool {
		code, _, _ := e.run(t, "alpha", runOK, fresh)
		return code == 200
	})
	// A request that comes before the run has let the place go is refused as busy, and that line is in the log too: only the
	// lines of the sessions are compared.
	sessionLines := func() string {
		var out []string
		for _, ev := range e.events(t) {
			if ev.Event != "console_refused" {
				out = append(out, ev.Event)
			}
		}
		return strings.Join(out, ",")
	}
	const want = "console_started,console_finished,console_started,console_finished"
	waitCond(t, "the second session's console_finished line", func() bool { return strings.Count(sessionLines(), "console_finished") >= 2 })
	if got := sessionLines(); got != want {
		t.Errorf("%s", got)
	}
	if got := fc.sessions[0].endsOf(); len(got) != 1 {
		t.Errorf("ends %v", got)
	}
}

func TestConsoleShutdownWaitsForAnActionThatFinishes(t *testing.T) {
	t.Parallel()
	release, open := gate(t)
	fc := &fakeConsole{session: func() *fakeSession {
		return &fakeSession{run: func(s *fakeSession, a string, args json.RawMessage, on func(infraconsole.Event)) (infraconsole.Done, error) {
			on(infraconsole.Event{Type: "output", Data: "Unpacking\n"})
			<-release
			return infraconsole.Done{OK: true}, nil
		}}
	}}
	e := newCEnv(t, fc, nil)
	br, _, _ := e.openStream(t, "alpha", `{"action":"apt.upgrade","confirm":true}`)
	readEvent(t, br)
	readEvent(t, br)
	time.AfterFunc(200*time.Millisecond, open)
	ctx, cancel := context.WithTimeout(context.Background(), consoleWait)
	defer cancel()
	e.console.Shutdown(ctx)
	if ctx.Err() != nil {
		t.Fatal("Shutdown waited for the whole limit")
	}
	fin := e.waitFinished(t, "console_started,console_finished")[1]
	if fin.Outcome != "ok" {
		t.Errorf("%+v", fin)
	}
}

func TestConsoleShutdownWithNothingRunning(t *testing.T) {
	t.Parallel()
	e := newCEnv(t, &fakeConsole{}, nil)
	e.run(t, "alpha", runOK, fresh)
	e.waitFinished(t, "console_started,console_finished")
	e.console.Shutdown(context.Background())
	var none *api.ConsoleOptions
	none.Shutdown(context.Background())
	(&api.ConsoleOptions{}).Shutdown(context.Background())
}

func TestConsoleAPanicWhileEndingTheSessionDoesNotKeepTheMachine(t *testing.T) {
	t.Parallel()
	fc := &fakeConsole{session: func() *fakeSession {
		return &fakeSession{endHook: func() { panic("end failed") }}
	}}
	e := newCEnv(t, fc, nil)
	code, out, _ := e.run(t, "alpha", runOK, fresh)
	if code != 200 || !strings.Contains(out["_body"].(string), `"type":"done"`) {
		t.Fatalf("%d %v", code, out)
	}
	e.waitFinished(t, "console_started,console_finished")
	fc.setSession(nil)
	waitCond(t, "the machine's place to be let go", func() bool {
		code, _, _ := e.run(t, "alpha", runOK, fresh)
		return code == 200
	})
}

func TestConsoleAPanicBeforeTheRunStartsLetsTheMachineGo(t *testing.T) {
	t.Parallel()
	fc := &fakeConsole{session: func() *fakeSession {
		return &fakeSession{hubHook: func() { panic("no session id") }}
	}}
	e := newCEnv(t, fc, nil)
	req, _ := http.NewRequest("POST", e.ts.URL+"/api/infra/hosts/alpha/console/run", strings.NewReader(`{"action":"unit.status","args":{"unit":"nginx.service"}}`))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range fresh {
		req.Header.Set(k, v)
	}
	if resp, err := http.DefaultClient.Do(req); err == nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	fin := e.waitFinished(t, "console_started,console_finished")[1]
	if fin.Outcome != "internal" {
		t.Errorf("%+v", fin)
	}
	fc.setSession(nil)
	waitCond(t, "the machine's place to be let go", func() bool {
		code, _, _ := e.run(t, "alpha", runOK, fresh)
		return code == 200
	})
}
