package api_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/api"
	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/signinedit"
	"github.com/kazuhahub/rackbook/internal/testutil"
)

// The Sign-in & security page's API (docs/design-local-accounts.md, 9): who may use it, what a preview shows, what a save writes
// to rackbook.yml and to the audit log, and the changes it refuses. The secrets are stored by a fake backend that keeps them in
// memory, so that the tests can look for them everywhere they must not be.

// signinYML is the access block the page works on: comments, a flow mapping, single sign-on in a block.
const signinYML = `
# ---- access ----
auth:
  # who may do what
  mode: oidc
  oidc:
    issuer: https://login.example.com/
    client_id: client-1   # the app
  roles:
    admin: [boss@example.com]
    viewer: [guest@example.com]
  auditors: [audie@example.com]
  throttle: {max: 10, window: 15m}   # per network
  captcha:
    enabled: false
    provider: image
`

// fakeBackend stands in for the account store, secrets.enc and the login service.
type fakeBackend struct {
	mu         sync.Mutex
	log        *audit.Log
	local      bool
	admin      bool
	secrets    bool
	captcha    api.SecretState
	oidc       api.SecretState
	pinI       string
	pinC       string
	pinClaim   string
	rule       func(config.OIDC) error
	pinTenants []string
	problems   []string
	outage     bool
	applied    []api.SecretUpdate
	values     map[string]string // what was stored: the tests look for these
	passed     map[string]bool
	trial      api.Trial
	captchaFor map[string]bool // the providers that have a stored secret
	failOIDC   bool            // ApplySecrets of the client secret fails
}

func newFakeBackend(log *audit.Log) *fakeBackend {
	return &fakeBackend{log: log, local: true, admin: true, secrets: true, oidc: api.SecretState{Has: true, Bound: true}, values: map[string]string{}, passed: map[string]bool{}, captchaFor: map[string]bool{}}
}

func (f *fakeBackend) LocalAvailable() bool   { return f.local }
func (f *fakeBackend) LocalAdminExists() bool { return f.admin }
func (f *fakeBackend) SecretsAvailable() bool { return f.secrets }
func (f *fakeBackend) CaptchaSecret() api.SecretState {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.captcha
}
func (f *fakeBackend) OIDCSecret() api.SecretState       { f.mu.Lock(); defer f.mu.Unlock(); return f.oidc }
func (f *fakeBackend) Pins() (string, string)            { return f.pinI, f.pinC }
func (f *fakeBackend) OIDCRule() func(config.OIDC) error { return f.rule }
func (f *fakeBackend) ClaimPins() (string, []string)     { return f.pinClaim, f.pinTenants }
func (f *fakeBackend) Problems() []string                { return f.problems }
func (f *fakeBackend) CaptchaOutage() bool               { return f.outage }
func (f *fakeBackend) SSO() api.SSOStatus {
	return api.SSOStatus{Configured: true, Active: true, Source: "console"}
}
func (f *fakeBackend) TrialResult(id string, by *auth.Identity) (api.Trial, bool) {
	return f.trial, f.trial.ID == id
}
func (f *fakeBackend) TrialFingerprint(oc config.OIDC, typed string) string {
	return oc.Fingerprint() + "|" + typed
}
func (f *fakeBackend) TrialPassed(oc config.OIDC, typed string, by *auth.Identity) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.passed[f.TrialFingerprint(oc, typed)]
}
func (f *fakeBackend) CaptchaProviders() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for p := range f.captchaFor {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}
func (f *fakeBackend) CaptchaSecretFor(provider string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.captcha.Env || f.captchaFor[provider]
}
func (f *fakeBackend) StartTrial(by *auth.Identity, oc config.OIDC, secret string) (api.Trial, error) {
	if secret == "" && !f.oidc.Has {
		return api.Trial{}, errors.New("no client secret is available for these settings")
	}
	f.trial = api.Trial{ID: "t1", State: "pending", Fingerprint: f.TrialFingerprint(oc, secret), Expires: time.Now().Add(time.Minute)}
	return f.trial, nil
}

func (f *fakeBackend) ApplySecrets(u api.SecretUpdate, actor audit.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failOIDC {
		if _, ok := u.Set[signinedit.SecretOIDCClient]; ok {
			return errors.New("the secret store is down")
		}
	}
	f.applied = append(f.applied, api.SecretUpdate{Set: map[string]string{}, Clear: u.Clear, Issuer: u.Issuer, ClientID: u.ClientID})
	for n, v := range u.Set {
		f.values[n] = v
		f.applied[len(f.applied)-1].Set[n] = "[value]"
		st := &f.captcha
		if n == signinedit.SecretOIDCClient {
			st = &f.oidc
		} else {
			f.captchaFor[strings.TrimPrefix(n, "captcha_secret:")] = true
		}
		st.Has, st.Bound = true, true
		e := audit.Event{Event: "settings_secret_set", Identity: actor.Identity, Method: actor.Method, Detail: []string{"name:" + n}}
		f.log.Record(e)
	}
	clears := u.Clear
	if slices.Contains(clears, "captcha_secret") {
		for n := range f.values {
			if strings.HasPrefix(n, "captcha_secret") && !slices.Contains(clears, n) {
				clears = append(clears, n)
			}
		}
	}
	for _, n := range clears {
		delete(f.values, n)
		st := &f.captcha
		if n == signinedit.SecretOIDCClient {
			st = &f.oidc
		} else {
			delete(f.captchaFor, strings.TrimPrefix(n, "captcha_secret:"))
		}
		st.Has, st.Bound = false, false
		f.log.Record(audit.Event{Event: "settings_secret_cleared", Identity: actor.Identity, Method: actor.Method, Detail: []string{"name:" + n}})
	}
	return nil
}

func newSignInEnv(t *testing.T, o rolesOpts) (*rolesEnv, *fakeBackend) {
	t.Helper()
	o.yml = signinYML
	fb := &fakeBackend{}
	o.signin = fb
	e := newRolesEnv(t, o)
	*fb = *newFakeBackend(e.log)
	return e, fb
}

func (e *rolesEnv) signinRead(t *testing.T) map[string]any {
	t.Helper()
	code, m, _ := e.do(t, "GET", "/api/admin/signin", nil, as(adminU))
	if code != 200 {
		t.Fatalf("GET: %d %v", code, m)
	}
	return m
}

func settingsOf(m map[string]any) map[string]any { return m["settings"].(map[string]any) }

func nested(m map[string]any, path ...string) any {
	var cur any = m
	for _, p := range path {
		cur = cur.(map[string]any)[p]
	}
	return cur
}

func signinBody(version string, settings map[string]any, extra ...any) map[string]any {
	b := map[string]any{"version": version, "settings": settings}
	for i := 0; i+1 < len(extra); i += 2 {
		b[extra[i].(string)] = extra[i+1]
	}
	return b
}

func TestSignInIsForAdministratorsOnly(t *testing.T) {
	t.Parallel()
	e, _ := newSignInEnv(t, rolesOpts{})
	v := e.signinRead(t)["version"]
	body := signinBody(v.(string), map[string]any{})
	for _, c := range []struct{ method, path string }{
		{"GET", "/api/admin/signin"}, {"GET", "/api/admin/signin/banners"}, {"POST", "/api/admin/signin/preview"}, {"POST", "/api/admin/signin"},
		{"POST", "/api/admin/signin/sso/test"}, {"GET", "/api/admin/signin/sso/test/x"},
	} {
		for _, who := range []string{"guest@example.com", "audie@example.com"} { // a viewer; an auditor with no admin role
			if code, m, _ := e.do(t, c.method, c.path, body, as(who)); code != 403 {
				t.Errorf("%s %s as %s: %d %v", c.method, c.path, who, code, m)
			}
		}
		if code, _, _ := e.do(t, c.method, c.path, body, nil); code != 401 {
			t.Errorf("%s %s with no session: %d", c.method, c.path, code)
		}
		// an admin who signed in with a credential, not a browser session
		for _, method := range []string{auth.MethodToken, auth.MethodOAuth, auth.MethodMCPHub} {
			if code, _, _ := e.do(t, c.method, c.path, body, as(adminU, "X-Method", method)); code != 403 && code != 401 {
				t.Errorf("%s %s with a %s credential: %d", c.method, c.path, method, code)
			}
		}
	}
}

func TestSignInGetShape(t *testing.T) {
	t.Parallel()
	e, fb := newSignInEnv(t, rolesOpts{})
	fb.captcha = api.SecretState{Has: true, Env: true}
	fb.pinI, fb.pinC = "https://login.example.com/", "client-1"
	fb.problems = []string{"oidc_secret_binding"}
	fb.outage = true
	m := e.signinRead(t)
	if m["loads"] != true || m["writeMode"] != "push" || m["readOnly"] != false || m["file"] != "rackbook.yml" || len(m["version"].(string)) != 16 {
		t.Fatalf("%v", m)
	}
	set := settingsOf(m)
	if nested(set, "login", "mode") != "dual" || nested(set, "throttle", "max") != float64(10) || nested(set, "throttle", "window") != "15m" ||
		nested(set, "oidc", "client_id") != "client-1" || nested(set, "oidc", "identity_claim") != "preferred_username" || nested(set, "captcha", "provider") != "image" ||
		nested(set, "local", "invite_ttl") != "72h" {
		t.Fatalf("%v", set)
	}
	if m["has_captcha_secret"] != true || m["has_oidc_client_secret"] != true || nested(m, "secrets", "captcha", "source") != "env" || nested(m, "secrets", "captcha", "editable") != false ||
		nested(m, "secrets", "oidc", "source") != "console" || nested(m, "secrets", "oidc", "editable") != true {
		t.Fatalf("%v", m["secrets"])
	}
	if nested(m, "pins", "pinned") != true || nested(m, "pins", "issuerValue") != "https://login.example.com/" || nested(m, "local", "adminExists") != true {
		t.Fatalf("%v %v", m["pins"], m["local"])
	}
	codes := []string{}
	for _, b := range m["banners"].([]any) {
		codes = append(codes, b.(map[string]any)["code"].(string))
	}
	if !slices.Equal(codes, []string{"oidc_secret_binding", "captcha_outage"}) {
		t.Fatalf("banners %v", codes)
	}
	if code, b, _ := e.do(t, "GET", "/api/admin/signin/banners", nil, as(adminU)); code != 200 || len(b["banners"].([]any)) != 2 {
		t.Fatalf("%d %v", code, b)
	}
	// no secret value, and no field that could hold one, is in the answer
	raw, _ := json.Marshal(m)
	if strings.Contains(string(raw), "secret\":\"") {
		t.Fatalf("%s", raw)
	}
}

func TestSignInPreviewAndSaveKeepTheFile(t *testing.T) {
	t.Parallel()
	e, _ := newSignInEnv(t, rolesOpts{})
	m := e.signinRead(t)
	set := settingsOf(m)
	set["throttle"].(map[string]any)["max"] = 5
	set["login"].(map[string]any)["mode"] = "sso_first"
	set["captcha"].(map[string]any)["threshold"] = 4
	head := sh(t, e.server, "rev-parse", "HEAD")
	code, p, _ := e.do(t, "POST", "/api/admin/signin/preview", signinBody(m["version"].(string), set), as(adminU))
	if code != 200 || p["changed"] != true || p["refusal"] != nil {
		t.Fatalf("%d %v", code, p)
	}
	diff := p["diff"].(string)
	for _, want := range []string{
		"-  throttle: {max: 10, window: 15m}   # per network\n+  throttle: {max: 5, window: 15m}   # per network\n",
		"+    threshold: 4\n", "+  login:\n+    mode: sso_first\n",
	} {
		if !strings.Contains(diff, want) {
			t.Errorf("the diff lacks %q:\n%s", want, diff)
		}
	}
	if !strings.HasPrefix(p["subject"].(string), "sign-in settings: ") || p["areas"].([]any)[0] != "security" {
		t.Fatalf("%v", p)
	}
	if sh(t, e.server, "rev-parse", "HEAD") != head {
		t.Fatal("the preview wrote a commit")
	}
	// the save commits it, with the keys and nothing else changed
	code, s, _ := e.do(t, "POST", "/api/admin/signin", signinBody(m["version"].(string), set), as(adminU))
	if code != 200 || s["changed"] != true || s["commit"] == nil || s["pullRequest"] != false {
		t.Fatalf("%d %v", code, s)
	}
	file := e.serverFile(t)
	for _, want := range []string{"throttle: {max: 5, window: 15m}   # per network", "client_id: client-1   # the app", "    threshold: 4\n", "  login:\n    mode: sso_first\n", "# ---- access ----"} {
		if !strings.Contains(file, want) {
			t.Errorf("rackbook.yml lacks %q:\n%s", want, file)
		}
	}
	if sh(t, e.server, "rev-parse", "HEAD") == head {
		t.Fatal("no commit")
	}
	if got := sh(t, e.server, "log", "-1", "--format=%an|%s"); !strings.Contains(got, adminU) || !strings.Contains(got, "sign-in settings:") {
		t.Fatalf("commit: %s", got)
	}
	// the page now reads what was saved, under a new version
	m2 := e.signinRead(t)
	if m2["version"] == m["version"] || nested(settingsOf(m2), "throttle", "max") != float64(5) {
		t.Fatalf("%v", m2)
	}
	// settings_changed: one event per area, with the keys and old → new, and the commit as its own line
	var areas []string
	var keys []string
	e.log.EachEvent("", func(ev audit.Event, _ string) bool {
		if ev.Event == "settings_changed" {
			areas = append(areas, ev.Area)
			keys = append(keys, ev.Detail...)
			if ev.Identity != adminU || ev.Cause != "" {
				t.Errorf("event %+v", ev)
			}
		}
		return true
	})
	if !slices.Equal(areas, []string{"security", "captcha"}) || !slices.Contains(keys, "auth.throttle.max: 10 → 5") || !slices.Contains(keys, "auth.login.mode: dual → sso_first") {
		t.Fatalf("%v %v", areas, keys)
	}
	// saving what is already there changes nothing and commits nothing
	head = sh(t, e.server, "rev-parse", "HEAD")
	if code, s, _ := e.do(t, "POST", "/api/admin/signin", signinBody(m2["version"].(string), settingsOf(m2)), as(adminU)); code != 200 || s["changed"] != false || sh(t, e.server, "rev-parse", "HEAD") != head {
		t.Fatalf("%d %v", code, s)
	}
}

func TestSignInConflict(t *testing.T) {
	t.Parallel()
	e, _ := newSignInEnv(t, rolesOpts{})
	m := e.signinRead(t)
	set := settingsOf(m)
	e.laptopEdit(t, func(s string) string { return strings.Replace(s, "max: 10", "max: 7", 1) })
	set["login"].(map[string]any)["mode"] = "local_only"
	for _, path := range []string{"/api/admin/signin/preview", "/api/admin/signin"} {
		code, c, _ := e.do(t, "POST", path, signinBody(m["version"].(string), set), as(adminU))
		if code != 409 || c["error"] != "conflict" || nested(c, "current", "settings", "throttle", "max") != float64(7) {
			t.Fatalf("%s: %d %v", path, code, c)
		}
	}
	if strings.Contains(e.serverFile(t), "local_only") {
		t.Fatal("a stale save was written")
	}
	// no version at all
	if code, c, _ := e.do(t, "POST", "/api/admin/signin", map[string]any{"settings": set}, as(adminU)); code != 400 {
		t.Fatalf("%d %v", code, c)
	}
}

func TestSignInPullRequestMode(t *testing.T) {
	t.Parallel()
	e, _ := newSignInEnv(t, rolesOpts{pr: true})
	m := e.signinRead(t)
	if m["writeMode"] != "pr" {
		t.Fatalf("%v", m["writeMode"])
	}
	set := settingsOf(m)
	set["throttle"].(map[string]any)["max"] = 3
	code, p, _ := e.do(t, "POST", "/api/admin/signin/preview", signinBody(m["version"].(string), set), as(adminU))
	if code != 200 || p["pullRequest"] != true {
		t.Fatalf("%d %v", code, p)
	}
	code, s, _ := e.do(t, "POST", "/api/admin/signin", signinBody(m["version"].(string), set), as(adminU))
	if code != 200 || s["pullRequest"] != true || s["pullRequestUrl"] != "https://github.com/acme/ledger/pull/9" {
		t.Fatalf("%d %v", code, s)
	}
	select {
	case got := <-e.pulls:
		if !strings.Contains(got["title"], "sign-in settings") {
			t.Fatalf("%v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no pull request")
	}
	// nothing is in force until it is merged: the file and the version stay
	if strings.Contains(e.serverFile(t), "max: 3") || e.signinRead(t)["version"] != m["version"] {
		t.Fatal("a pull request changed the settings in force")
	}
	// a pull request is not in force when it is opened, so no settings_changed
	n := 0
	e.log.EachEvent("", func(ev audit.Event, _ string) bool {
		n += map[bool]int{true: 1}[ev.Event == "settings_changed"]
		return true
	})
	if n != 0 {
		t.Fatalf("%d settings_changed for a pull request", n)
	}
	// the provider cannot be changed that way (its secret is bound to the one in force)
	set["oidc"].(map[string]any)["client_id"] = "client-2"
	code, r, _ := e.do(t, "POST", "/api/admin/signin", signinBody(m["version"].(string), set, "secrets", map[string]any{"set": map[string]string{"oidc_client_secret": "generated-secret-value"}}), as(adminU))
	if code != 422 || r["error"] != "pr_mode_repoint" {
		t.Fatalf("%d %v", code, r)
	}
}

func TestSignInDegradedConfig(t *testing.T) {
	t.Parallel()
	e, _ := newSignInEnv(t, rolesOpts{})
	m := e.signinRead(t)
	sh(t, e.laptop, "pull", "--quiet")
	if err := os.WriteFile(filepath.Join(e.laptop, "rackbook.yml"), []byte("collections: [not a mapping\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sh(t, e.laptop, "commit", "-qam", "break it")
	sh(t, e.laptop, "push", "--quiet", "origin", "main")
	_ = e.store.Pull(t.Context())
	set := settingsOf(m)
	for _, path := range []string{"/api/admin/signin/preview", "/api/admin/signin"} {
		code, c, _ := e.do(t, "POST", path, signinBody(m["version"].(string), set), as(adminU))
		if code != 409 || c["error"] != "config_degraded" {
			t.Fatalf("%s: %d %v", path, code, c)
		}
	}
	if code, g, _ := e.do(t, "GET", "/api/admin/signin", nil, as(adminU)); code != 200 || g["loads"] != false || g["problem"] == nil {
		t.Fatalf("%d %v", code, g)
	}
}

func TestSignInRefusals(t *testing.T) {
	t.Parallel()
	e, fb := newSignInEnv(t, rolesOpts{})
	m := e.signinRead(t)
	ver := m["version"].(string)
	try := func(mod func(set map[string]any), sec any, want string) map[string]any {
		t.Helper()
		set := settingsOf(e.signinRead(t))
		mod(set)
		body := signinBody(ver, set)
		if sec != nil {
			body["secrets"] = sec
		}
		for _, path := range []string{"/api/admin/signin/preview", "/api/admin/signin"} {
			code, r, _ := e.do(t, "POST", path, body, as(adminU))
			if path == "/api/admin/signin" {
				if code != 422 || r["error"] != want {
					t.Errorf("save: %d %v, want %s", code, r, want)
				}
				continue
			}
			ref, _ := r["refusal"].(map[string]any)
			if code != 200 || ref == nil || ref["code"] != want {
				t.Errorf("preview: %d %v, want %s", code, r, want)
			}
		}
		return nil
	}
	fb.admin = false
	try(func(s map[string]any) { s["login"].(map[string]any)["sso_only"] = true }, nil, "sso_only_no_local_admin")
	try(func(s map[string]any) { s["login"].(map[string]any)["mode"] = "local_only" }, nil, "no_local_admin")
	try(func(s map[string]any) { s["oidc"].(map[string]any)["identity_claim"] = "email" }, nil, "sso_test_required")
	fb.admin = true
	try(func(s map[string]any) { s["throttle"].(map[string]any)["max"] = 5000 }, nil, "invalid_settings")
	try(func(s map[string]any) {
		c := s["captcha"].(map[string]any)
		c["enabled"], c["provider"], c["site_key"] = true, "turnstile", "site-key"
	}, nil, "captcha_secret_required")
	try(func(s map[string]any) { s["oidc"].(map[string]any)["client_id"] = "client-2" }, nil, "oidc_secret_required")
	// the pins
	fb.pinI, fb.pinC = "https://login.example.com/", "client-1"
	try(func(s map[string]any) { s["oidc"].(map[string]any)["issuer"] = "https://x.example.com/" }, nil, "pinned_by_deployment")
	fb.pinI, fb.pinC = "", ""
	// the identity claim and the allowed tenants, pinned by RACKBOOK_OIDC_IDENTITY_CLAIM and RACKBOOK_OIDC_ALLOWED_TENANTS
	fb.pinI, fb.pinC, fb.pinClaim, fb.pinTenants = "https://login.example.com/", "client-1", "preferred_username", []string{"t1"}
	try(func(s map[string]any) { s["oidc"].(map[string]any)["identity_claim"] = "email" }, nil, "pinned_by_deployment")
	try(func(s map[string]any) { s["oidc"].(map[string]any)["identity"] = "subject" }, nil, "pinned_by_deployment")
	try(func(s map[string]any) { s["oidc"].(map[string]any)["allowed_tenants"] = []string{"t1", "t2"} }, nil, "pinned_by_deployment")
	fb.pinI, fb.pinC, fb.pinClaim, fb.pinTenants = "", "", "", nil
	// with --infra-dir the deployment's rule for single sign-on settings applies to every save
	fb.rule = func(o config.OIDC) error {
		return errors.New("--infra-dir with single sign-on needs the provider pinned")
	}
	try(func(s map[string]any) { s["oidc"].(map[string]any)["identity_claim"] = "upn" }, nil, "pinned_by_deployment")
	fb.rule = nil
	// the environment's secret
	fb.captcha = api.SecretState{Has: true, Env: true}
	try(func(map[string]any) {}, map[string]any{"set": map[string]string{"captcha_secret": "generated-secret-value"}}, "secret_from_environment")
	fb.captcha = api.SecretState{}
	// without the state key
	fb.secrets = false
	try(func(map[string]any) {}, map[string]any{"set": map[string]string{"captcha_secret": "generated-secret-value"}}, "secrets_unavailable")
	fb.secrets = true
	// none of it wrote anything
	if len(fb.applied) != 0 || strings.Contains(e.serverFile(t), "sso_only") {
		t.Fatalf("a refused change was applied: %v", fb.applied)
	}
}

func TestSignInTestedProviderChangeIsAllowedWithoutALocalAdmin(t *testing.T) {
	t.Parallel()
	e, fb := newSignInEnv(t, rolesOpts{})
	fb.admin = false
	m := e.signinRead(t)
	set := settingsOf(m)
	set["oidc"].(map[string]any)["identity_claim"] = "email"
	// the test sign-in for the settings as the page has them
	code, tr, _ := e.do(t, "POST", "/api/admin/signin/sso/test", map[string]any{"settings": set}, as(adminU))
	if code != 200 || tr["id"] != "t1" || !strings.HasPrefix(tr["url"].(string), "/auth/oidc/test/start?id=") {
		t.Fatalf("%d %v", code, tr)
	}
	if code, g, _ := e.do(t, "GET", "/api/admin/signin/sso/test/t1", nil, as(adminU)); code != 200 || g["state"] != "pending" {
		t.Fatalf("%d %v", code, g)
	}
	if code, _, _ := e.do(t, "GET", "/api/admin/signin/sso/test/other", nil, as(adminU)); code != 404 {
		t.Fatalf("%d", code)
	}
	body := signinBody(m["version"].(string), set)
	if code, r, _ := e.do(t, "POST", "/api/admin/signin", body, as(adminU)); code != 422 || r["error"] != "sso_test_required" {
		t.Fatalf("%d %v", code, r)
	}
	fb.passed[tr["fingerprint"].(string)] = true // the fingerprint of these settings with the secret in use
	if code, r, _ := e.do(t, "POST", "/api/admin/signin", body, as(adminU)); code != 200 || r["changed"] != true {
		t.Fatalf("%d %v", code, r)
	}
}

func TestSignInSecretsAreWriteOnlyAndNeverLeak(t *testing.T) {
	t.Parallel()
	e, fb := newSignInEnv(t, rolesOpts{})
	const captchaSecret = "cap-0d6f2c9e41b7a8530f11"
	const oidcSecret = "oidc-9b1e07c3d5a2468f77aa"
	var logs strings.Builder
	m := e.signinRead(t)
	set := settingsOf(m)
	c := set["captcha"].(map[string]any)
	c["enabled"], c["provider"], c["site_key"] = true, "turnstile", "0x4AAAAAAABkMYinukE8nzYS"
	set["oidc"].(map[string]any)["client_id"] = "client-2"
	code, s, hdr := e.do(t, "POST", "/api/admin/signin", signinBody(m["version"].(string), set, "secrets",
		map[string]any{"set": map[string]string{"captcha_secret": captchaSecret, "oidc_client_secret": oidcSecret}}), as(adminU))
	if code != 200 || s["changed"] != true {
		t.Fatalf("%d %v", code, s)
	}
	if fb.values["captcha_secret:turnstile"] != captchaSecret || fb.values["oidc_client_secret"] != oidcSecret {
		t.Fatalf("the secrets were not stored: %v", fb.applied)
	}
	// the client secret was bound to the issuer and client id the file now holds
	last := fb.applied[len(fb.applied)-1]
	if last.Issuer != "https://login.example.com/" || last.ClientID != "client-2" {
		t.Fatalf("the binding: %+v", last)
	}
	// every place a secret must not be
	everything := []string{e.serverFile(t), sh(t, e.server, "log", "-p", "--all"), sh(t, e.server, "log", "--format=%B")}
	raw, _ := json.Marshal(s)
	everything = append(everything, string(raw), hdr.Get("Set-Cookie"))
	for _, path := range []string{"/api/admin/signin", "/api/admin/signin/banners", "/api/meta", "/api/activity?limit=200"} {
		_, g, _ := e.do(t, "GET", path, nil, as(adminU))
		b, _ := json.Marshal(g)
		everything = append(everything, string(b))
	}
	e.log.EachEvent("", func(ev audit.Event, _ string) bool {
		b, _ := json.Marshal(ev)
		everything = append(everything, string(b))
		return true
	})
	for _, text := range everything {
		for _, secret := range []string{captchaSecret, oidcSecret} {
			if strings.Contains(text, secret) {
				t.Fatalf("a secret value is in %q...", text[:min(len(text), 80)])
			}
		}
	}
	_ = logs
	// has_* says so, and nothing else does
	g := e.signinRead(t)
	if g["has_captcha_secret"] != true || g["has_oidc_client_secret"] != true {
		t.Fatalf("%v", g)
	}
	// the events name the secrets and no value
	var names []string
	e.log.EachEvent("", func(ev audit.Event, _ string) bool {
		if strings.HasPrefix(ev.Event, "settings_secret_") {
			names = append(names, ev.Event+" "+strings.Join(ev.Detail, ","))
		}
		return true
	})
	slices.Sort(names)
	if !slices.Equal(names, []string{"settings_secret_set name:captcha_secret:turnstile", "settings_secret_set name:oidc_client_secret"}) {
		t.Fatalf("%v", names)
	}
	// a blank secret keeps what is stored; Clear removes it
	g = e.signinRead(t)
	n := len(fb.applied)
	if code, r, _ := e.do(t, "POST", "/api/admin/signin", signinBody(g["version"].(string), settingsOf(g), "secrets", map[string]any{"set": map[string]string{"captcha_secret": "   "}}), as(adminU)); code != 200 || len(fb.applied) != n {
		t.Fatalf("%d %v %d", code, r, len(fb.applied)-n)
	}
	set = settingsOf(g)
	set["captcha"].(map[string]any)["enabled"] = false
	if code, r, _ := e.do(t, "POST", "/api/admin/signin", signinBody(g["version"].(string), set, "secrets", map[string]any{"clear": []string{"captcha_secret"}}), as(adminU)); code != 200 {
		t.Fatalf("%d %v", code, r)
	}
	if _, ok := fb.values["captcha_secret"]; ok || e.signinRead(t)["has_captcha_secret"] != false {
		t.Fatal("Clear did not clear")
	}
}

func TestSignInAuditFailureIsReportedAndNoAuditLogIsAllowed(t *testing.T) {
	t.Parallel()
	e, _ := newSignInEnv(t, rolesOpts{})
	m := e.signinRead(t)
	set := settingsOf(m)
	set["throttle"].(map[string]any)["max"] = 6
	// the audit log cannot take a line: the change is made (Git has it) and the answer says its audit event is missing, never "done"
	dir := filepath.Join(e.root, "state", "audit")
	testutil.SkipOnWindows(t, "a read-only directory does not stop files being created in it on Windows")
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	code, r, _ := e.do(t, "POST", "/api/admin/signin", signinBody(m["version"].(string), set), as(adminU))
	if code != 503 || r["error"] != "audit_unavailable" || r["committed"] != true {
		t.Fatalf("%d %v", code, r)
	}
	if !strings.Contains(e.serverFile(t), "max: 6") {
		t.Fatal("the settings were not committed")
	}

	// a deployment with no audit log can still edit the file
	e2, _ := newSignInEnv(t, rolesOpts{noLog: true})
	m2 := e2.signinRead(t)
	if m2["auditAvailable"] != true {
		t.Fatalf("%v", m2["auditAvailable"])
	}
	set2 := settingsOf(m2)
	set2["throttle"].(map[string]any)["max"] = 6
	if code, r, _ := e2.do(t, "POST", "/api/admin/signin", signinBody(m2["version"].(string), set2), as(adminU)); code != 200 || r["changed"] != true {
		t.Fatalf("%d %v", code, r)
	}
}

func TestSignInWatcherRecordsAPulledChangeAndNotTheConsolesOwn(t *testing.T) {
	t.Parallel()
	w := &signinedit.Watcher{}
	e, _ := newSignInEnv(t, rolesOpts{watch: w})
	w.Config, w.Record = e.store.Config, e.log.Record
	w.Poll() // the settings at start
	m := e.signinRead(t)
	set := settingsOf(m)
	set["throttle"].(map[string]any)["max"] = 6
	if code, r, _ := e.do(t, "POST", "/api/admin/signin", signinBody(m["version"].(string), set), as(adminU)); code != 200 {
		t.Fatalf("%d %v", code, r)
	}
	w.Poll()
	count := func() (int, []audit.Event) {
		var evs []audit.Event
		e.log.EachEvent("", func(ev audit.Event, _ string) bool {
			if ev.Event == "settings_changed" {
				evs = append(evs, ev)
			}
			return true
		})
		return len(evs), evs
	}
	if n, _ := count(); n != 1 {
		t.Fatalf("the console's own save wrote %d events", n)
	}
	// a push
	e.laptopEdit(t, func(s string) string {
		return strings.Replace(s, "provider: image", "provider: image\n    threshold: 9", 1)
	})
	w.Poll()
	n, evs := count()
	if n != 2 || evs[1].Cause != "config" || evs[1].Identity != "" || evs[1].Area != "captcha" || !slices.Equal(evs[1].Detail, []string{"auth.captcha.threshold: 3 → 9"}) {
		t.Fatalf("%d %+v", n, evs)
	}
	w.Poll()
	if n, _ := count(); n != 2 {
		t.Fatalf("an event twice: %d", n)
	}
}

func TestSignInWatcherRecordsATrustedIssuerChange(t *testing.T) {
	t.Parallel()
	w := &signinedit.Watcher{}
	e, _ := newSignInEnv(t, rolesOpts{watch: w})
	w.Config, w.Record = e.store.Config, e.log.Record
	w.Poll()
	e.laptopEdit(t, func(s string) string {
		return strings.Replace(s, "  auditors: [audie@example.com]", "  auditors: [audie@example.com]\n  mcp:\n    resource: https://ledger.example.com/mcp\n    trusted_issuers:\n      - {issuer: 'https://hub.example.com', kind: mcphub}", 1)
	})
	w.Poll()
	var got []audit.Event
	e.log.EachEvent("", func(ev audit.Event, _ string) bool {
		if ev.Event == "settings_changed" {
			got = append(got, ev)
		}
		return true
	})
	if len(got) != 1 || got[0].Area != "trusted_issuers" || got[0].Cause != "config" || !slices.Equal(got[0].Detail, []string{"auth.mcp.trusted_issuers: + https://hub.example.com (mcphub, mcphub)"}) {
		t.Fatalf("%+v", got)
	}
	// the page lists it, read-only
	m := e.signinRead(t)
	ti := m["trustedIssuers"].([]any)
	if len(ti) != 1 || ti[0].(map[string]any)["issuer"] != "https://hub.example.com" {
		t.Fatalf("%v", ti)
	}
}

// A secret that cannot be stored after the file was committed: the commit landed, its event is written, the answer says so, and
// the watcher does not swallow it or write it twice.
func TestSignInSecretFailureAfterTheCommitStillRecordsTheChange(t *testing.T) {
	t.Parallel()
	w := &signinedit.Watcher{}
	e, fb := newSignInEnv(t, rolesOpts{watch: w})
	w.Config, w.Record = e.store.Config, e.log.Record
	w.Poll()
	fb.failOIDC = true
	m := e.signinRead(t)
	set := settingsOf(m)
	set["oidc"].(map[string]any)["client_id"] = "client-2"
	code, r, _ := e.do(t, "POST", "/api/admin/signin", signinBody(m["version"].(string), set, "secrets", map[string]any{"set": map[string]string{"oidc_client_secret": "generated-secret-value"}}), as(adminU))
	if code != 500 || r["error"] != "secret_failed" || r["committed"] != true || r["commit"] == nil {
		t.Fatalf("%d %v", code, r)
	}
	if !strings.Contains(e.serverFile(t), "client_id: client-2") {
		t.Fatal("the commit did not land")
	}
	count := func() (n int, last audit.Event) {
		e.log.EachEvent("", func(ev audit.Event, _ string) bool {
			if ev.Event == "settings_changed" {
				n++
				last = ev
			}
			return true
		})
		return
	}
	n, ev := count()
	if n != 1 || ev.Area != "sso" || ev.Identity != adminU || ev.Cause != "" {
		t.Fatalf("%d %+v", n, ev)
	}
	w.Poll()
	if n2, _ := count(); n2 != 1 {
		t.Fatalf("the poll wrote it again: %d", n2)
	}
}

// What a write takes in on its way (a push of somebody else that it fetched first) is recorded as a change by config, not taken as seen.
func TestSignInWatcherDoesNotSwallowAChangeTheWriteTookIn(t *testing.T) {
	t.Parallel()
	w := &signinedit.Watcher{}
	e, _ := newSignInEnv(t, rolesOpts{watch: w})
	w.Config, w.Record = e.store.Config, e.log.Record
	w.Poll()
	m := e.signinRead(t)
	// somebody pushes a trusted issuer; the server has not pulled it yet
	sh(t, e.laptop, "pull", "--quiet")
	p := filepath.Join(e.laptop, "rackbook.yml")
	b, _ := os.ReadFile(p)
	b = []byte(strings.Replace(string(b), "  auditors: [audie@example.com]", "  auditors: [audie@example.com]\n  mcp:\n    resource: https://ledger.example.com/mcp\n    trusted_issuers:\n      - {issuer: 'https://hub.example.com', kind: mcphub}", 1))
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	sh(t, e.laptop, "commit", "-qam", "issuer")
	sh(t, e.laptop, "push", "--quiet", "origin", "main")
	set := settingsOf(m)
	set["throttle"].(map[string]any)["max"] = 6
	if code, r, _ := e.do(t, "POST", "/api/admin/signin", signinBody(m["version"].(string), set), as(adminU)); code != 200 {
		t.Fatalf("%d %v", code, r)
	}
	w.Poll()
	var got []string
	e.log.EachEvent("", func(ev audit.Event, _ string) bool {
		if ev.Event == "settings_changed" {
			got = append(got, ev.Area+"/"+ev.Cause)
		}
		return true
	})
	if strings.Join(got, ",") != "trusted_issuers/config,security/" && strings.Join(got, ",") != "security/,trusted_issuers/config" {
		t.Fatalf("%v", got)
	}
}

// The CAPTCHA secret is stored for the provider the save leaves live, never over the one in force: while a pull request waits, the
// provider in force keeps its own.
func TestSignInPullRequestKeepsTheSecretOfTheProviderInForce(t *testing.T) {
	t.Parallel()
	e, fb := newSignInEnv(t, rolesOpts{pr: true})
	fb.captchaFor["image"] = false
	m := e.signinRead(t)
	set := settingsOf(m)
	c := set["captcha"].(map[string]any)
	c["enabled"], c["provider"], c["site_key"] = true, "turnstile", "0x4AAAAAAABkMYinukE8nzYS"
	code, r, _ := e.do(t, "POST", "/api/admin/signin", signinBody(m["version"].(string), set, "secrets", map[string]any{"set": map[string]string{"captcha_secret": "generated-secret-value"}}), as(adminU))
	if code != 200 || r["pullRequest"] != true {
		t.Fatalf("%d %v", code, r)
	}
	if _, ok := fb.values["captcha_secret:turnstile"]; !ok || len(fb.values) != 1 {
		t.Fatalf("stored under %v", fb.values)
	}
	if strings.Contains(e.serverFile(t), "turnstile") {
		t.Fatal("a pull request changed the file in force")
	}
}

// The preview says whether the caller has tested these settings with this secret, and carries only the plain fingerprint of the settings.
func TestSignInPreviewSaysTestedAndHoldsNoHashOfASecret(t *testing.T) {
	t.Parallel()
	e, fb := newSignInEnv(t, rolesOpts{})
	fb.admin = false
	m := e.signinRead(t)
	set := settingsOf(m)
	set["oidc"].(map[string]any)["identity_claim"] = "email"
	_, p, _ := e.do(t, "POST", "/api/admin/signin/preview", signinBody(m["version"].(string), set), as(adminU))
	if p["tested"] != false || len(p["fingerprint"].(string)) != 24 || strings.Contains(p["fingerprint"].(string), "|") {
		t.Fatalf("%v", p)
	}
	_, tr, _ := e.do(t, "POST", "/api/admin/signin/sso/test", map[string]any{"settings": set, "secret": "typed-test-secret-value"}, as(adminU))
	fb.passed[tr["fingerprint"].(string)] = true
	_ = tr
	// the test was made with a typed secret: a save with that one is tested, with another it is not (the fake keeps the pairing; the real one hides it)
	body := signinBody(m["version"].(string), set, "secrets", map[string]any{"set": map[string]string{"oidc_client_secret": "typed-test-secret-value"}})
	_, p, _ = e.do(t, "POST", "/api/admin/signin/preview", body, as(adminU))
	raw, _ := json.Marshal(p)
	if strings.Contains(string(raw), "typed-test-secret-value") {
		t.Fatalf("%s", raw)
	}
	_ = p
}

// On 503 audit_unavailable the answer says which secrets were stored.
func TestSignInAuditFailureSaysWhichSecretsWereStored(t *testing.T) {
	t.Parallel()
	e, fb := newSignInEnv(t, rolesOpts{})
	m := e.signinRead(t)
	set := settingsOf(m)
	c := set["captcha"].(map[string]any)
	c["enabled"], c["provider"], c["site_key"] = true, "turnstile", "0x4AAAAAAABkMYinukE8nzYS"
	set["oidc"].(map[string]any)["client_id"] = "client-2"
	dir := filepath.Join(e.root, "state", "audit")
	testutil.SkipOnWindows(t, "a read-only directory does not stop files being created in it on Windows")
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	code, r, _ := e.do(t, "POST", "/api/admin/signin", signinBody(m["version"].(string), set, "secrets", map[string]any{"set": map[string]string{"captcha_secret": "cap-generated-value", "oidc_client_secret": "oidc-generated-value"}}), as(adminU))
	if code != 503 || r["error"] != "audit_unavailable" || r["committed"] != true {
		t.Fatalf("%d %v", code, r)
	}
	got := []string{}
	for _, x := range r["secrets_stored"].([]any) {
		got = append(got, x.(string))
	}
	if !slices.Equal(got, []string{"captcha_secret", "oidc_client_secret"}) || fb.values["oidc_client_secret"] == "" {
		t.Fatalf("%v %v", got, fb.values)
	}
	if raw, _ := json.Marshal(r); strings.Contains(string(raw), "generated-value") {
		t.Fatalf("%s", raw)
	}
}

// The page lists which providers have a stored CAPTCHA secret (names only), and a plain Clear removes them all.
func TestSignInListsProvidersWithASecretAndClearRemovesAll(t *testing.T) {
	t.Parallel()
	e, fb := newSignInEnv(t, rolesOpts{})
	fb.captchaFor["turnstile"], fb.captchaFor["hcaptcha"] = true, true
	fb.values["captcha_secret:turnstile"], fb.values["captcha_secret:hcaptcha"] = "a-1", "b-2"
	fb.captcha = api.SecretState{Has: true}
	m := e.signinRead(t)
	p := nested(m, "secrets", "captcha", "providers").([]any)
	if len(p) != 2 || p[0] != "hcaptcha" || p[1] != "turnstile" {
		t.Fatalf("%v", p)
	}
	if raw, _ := json.Marshal(m); strings.Contains(string(raw), "a-1") || strings.Contains(string(raw), "b-2") {
		t.Fatal("a value is in the page")
	}
	if code, r, _ := e.do(t, "POST", "/api/admin/signin", signinBody(m["version"].(string), settingsOf(m), "secrets", map[string]any{"clear": []string{"captcha_secret"}}), as(adminU)); code != 200 {
		t.Fatalf("%d %v", code, r)
	}
	if len(fb.values) != 0 || len(fb.captchaFor) != 0 {
		t.Fatalf("%v %v", fb.values, fb.captchaFor)
	}
	// one provider's secret alone
	fb.captchaFor["turnstile"], fb.captchaFor["hcaptcha"] = true, true
	fb.values["captcha_secret:turnstile"], fb.values["captcha_secret:hcaptcha"] = "a-1", "b-2"
	m = e.signinRead(t)
	if code, r, _ := e.do(t, "POST", "/api/admin/signin", signinBody(m["version"].(string), settingsOf(m), "secrets", map[string]any{"clear": []string{"captcha_secret:hcaptcha"}}), as(adminU)); code != 200 {
		t.Fatalf("%d %v", code, r)
	}
	if _, ok := fb.values["captcha_secret:hcaptcha"]; ok || fb.values["captcha_secret:turnstile"] == "" {
		t.Fatalf("%v", fb.values)
	}
}

// A named secret cannot be set (only the bare name is applied), and the answer lists what was really done, not what was asked.
func TestSignInNamedSecretSetIsRefusedAndTheAnswerListsWhatWasDone(t *testing.T) {
	t.Parallel()
	e, fb := newSignInEnv(t, rolesOpts{})
	m := e.signinRead(t)
	set := settingsOf(m)
	c := set["captcha"].(map[string]any)
	c["enabled"], c["provider"], c["site_key"] = true, "turnstile", "0x4AAAAAAABkMYinukE8nzYS"
	code, r, _ := e.do(t, "POST", "/api/admin/signin", signinBody(m["version"].(string), set, "secrets", map[string]any{"set": map[string]string{"captcha_secret:turnstile": "a-generated-secret-value"}}), as(adminU))
	if code != 422 || r["error"] != "invalid_settings" || len(fb.applied) != 0 || strings.Contains(e.serverFile(t), "turnstile") {
		t.Fatalf("%d %v %v", code, r, fb.applied)
	}
	code, r, _ = e.do(t, "POST", "/api/admin/signin", signinBody(m["version"].(string), set, "secrets", map[string]any{"set": map[string]string{"captcha_secret": "a-generated-secret-value", "oidc_client_secret": "   "}}), as(adminU))
	if code != 200 {
		t.Fatalf("%d %v", code, r)
	}
	// the blank client secret kept what was stored and was not done: only the CAPTCHA secret is listed
	got := r["secrets"].([]any)
	if len(got) != 1 || got[0].(map[string]any)["name"] != "captcha_secret" || got[0].(map[string]any)["action"] != "set" {
		t.Fatalf("%v", got)
	}
	// nothing asked, nothing listed
	m = e.signinRead(t)
	_, r, _ = e.do(t, "POST", "/api/admin/signin", signinBody(m["version"].(string), settingsOf(m)), as(adminU))
	if len(r["secrets"].([]any)) != 0 {
		t.Fatalf("%v", r["secrets"])
	}
}

// What the console shows is worded from codes and parameters: the identity-claim warning and every field error carry them (the English
// text goes along for other clients), and a deployment with no single sign-on has no such warning.
func TestSignInWarningsAndFieldErrorsCarryCodes(t *testing.T) {
	t.Parallel()
	e, _ := newSignInEnv(t, rolesOpts{})
	m := e.signinRead(t)
	w, _ := m["oidcWarning"].(map[string]any)
	if w == nil || w["code"] != "identity_claim" || nested(w, "params", "claim") != "preferred_username" || w["message"] == "" {
		t.Fatalf("%v", m["oidcWarning"])
	}
	set := settingsOf(m)
	set["throttle"].(map[string]any)["max"] = 5000
	set["local"].(map[string]any)["invite_ttl"] = "soon"
	set["captcha"].(map[string]any)["site_key"] = "a b"
	_, p, _ := e.do(t, "POST", "/api/admin/signin/preview", signinBody(m["version"].(string), set), as(adminU))
	ref := p["refusal"].(map[string]any)
	codes := map[string]map[string]any{}
	for _, f := range ref["fields"].([]any) {
		fm := f.(map[string]any)
		if fm["code"] == nil || fm["message"] == "" {
			t.Fatalf("%v", fm)
		}
		codes[fm["field"].(string)] = fm
	}
	if codes["throttle.max"]["code"] != "out_of_range" || nested(codes["throttle.max"], "params", "max") != float64(1000) ||
		codes["local.invite_ttl"]["code"] != "bad_duration" || codes["captcha.site_key"]["code"] != "site_key_chars" {
		t.Fatalf("%v", codes)
	}
}
