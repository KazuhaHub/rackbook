//go:build !windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/kazuhahub/rackbook/internal/accounts"
	"github.com/kazuhahub/rackbook/internal/api"
	"github.com/kazuhahub/rackbook/internal/audit"
	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/gitstore"
	"github.com/kazuhahub/rackbook/internal/localauth"
	"github.com/kazuhahub/rackbook/internal/login"
	"github.com/kazuhahub/rackbook/internal/roles"
	"github.com/kazuhahub/rackbook/internal/routes"
	"github.com/kazuhahub/rackbook/internal/signinedit"
	"github.com/kazuhahub/rackbook/internal/statekey"
	"github.com/kazuhahub/rackbook/internal/testutil"
)

// The Sign-in & security page over the real parts it is made of: the account store, secrets.enc, the audit log, the login service and
// the sign-in of local accounts, wired as serve wires them (design-local-accounts.md, piece 6). Sessions are an X-User header, so that
// the tests can act as an administrator without going through a sign-in; everything behind it is real.

const (
	stackIssuer = "https://127.0.0.1:1/" // nothing listens there: discovery is lazy and no test signs in through it
	stackClient = "stack-client"
	capSecret   = "cap-secret-5d0e91c4b7a2f68310aa"
	oidcSecret  = "oidc-secret-83f2a1e6c4d97b50e2cc"
)

type stackOpts struct {
	envOIDC    string // RACKBOOK_OIDC_CLIENT_SECRET (needs the pins)
	envCaptcha string // RACKBOOK_CAPTCHA_SECRET
	noSSO      bool   // rackbook.yml has no auth.oidc
	noLocal    bool   // no state key: no local accounts and no secrets.enc
}

type stack struct {
	t       *testing.T
	dir     string
	cfgPath string
	state   string
	log     *audit.Log
	acct    *accounts.Store
	secrets *accounts.Secrets
	store   *gitstore.Store
	login   *login.Service
	local   *localauth.Service
	backend *signinBackend
	srv     *httptest.Server
	logs    *bytes.Buffer
	watch   *signinedit.Watcher
}

type headerSessions struct{ inner *login.Service }

func (h headerSessions) Identify(w http.ResponseWriter, r *http.Request) (*auth.Identity, error) {
	if u := r.Header.Get("X-User"); u != "" {
		// the header's person signed in, forced at the provider, just now: a fresh sign-in
		return &auth.Identity{ID: u, Name: u, Email: u, Method: auth.MethodOIDC, FreshAt: time.Now()}, nil
	}
	return h.inner.Identify(w, r)
}
func (h headerSessions) Public(r *http.Request) bool { return h.inner.Public(r) }

// RecentAuth: the header's person authenticated just now; a session cookie says for itself.
func (h headerSessions) RecentAuth(r *http.Request, window time.Duration) bool {
	return r.Header.Get("X-User") != "" || h.inner.RecentAuth(r, window)
}
func (h headerSessions) Reject(w http.ResponseWriter, r *http.Request, err error) {
	h.inner.Reject(w, r, err)
}
func (h headerSessions) NoRole(w http.ResponseWriter, r *http.Request, id *auth.Identity) {
	h.inner.NoRole(w, r, id)
}

func newStack(t *testing.T, o stackOpts) *stack {
	t.Helper()
	s := &stack{t: t, logs: &bytes.Buffer{}}
	logger := slog.New(slog.NewTextHandler(s.logs, nil))
	s.dir = testutil.CopyExample(t)
	s.cfgPath = filepath.Join(s.dir, "rackbook.yml")
	b, _ := os.ReadFile(s.cfgPath)
	block := "\nauth:\n  mode: oidc\n"
	if !o.noSSO {
		block += "  oidc:\n    issuer: " + stackIssuer + "\n    client_id: " + stackClient + "\n"
	}
	block += "  roles:\n    admin: [boss@example.com, \"local:ops\"]\n    viewer: [guest@example.com]\n  captcha:\n    enabled: false\n    provider: image\n"
	if err := os.WriteFile(s.cfgPath, append(b, block...), 0o644); err != nil {
		t.Fatal(err)
	}
	pins := login.Pins{}
	if o.envOIDC != "" {
		pins = login.Pins{Issuer: stackIssuer, ClientID: stackClient}
	}
	check := checkPins(pins)
	var err error
	s.store, err = gitstore.Open(context.Background(), gitstore.Options{ConfigPath: s.cfgPath, NoGit: true, Logger: logger, ConfigCheck: check})
	if err != nil {
		t.Fatal(err)
	}
	var key *statekey.Key
	if !o.noLocal {
		s.state = filepath.Join(testutil.ShortTempDir(t), "state")
		if err := os.Mkdir(s.state, 0o700); err != nil {
			t.Fatal(err)
		}
		if key, err = statekey.GenerateKey(); err != nil {
			t.Fatal(err)
		}
		pin := accounts.NewPin(s.state, key)
		if s.log, err = audit.Open(filepath.Join(s.state, "audit"), audit.Options{Pin: pin, Logger: logger, Addr: audit.AddrFull}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.log.Close)
		if s.acct, err = openAccounts(s.state, key, s.log, pin, logger); err != nil {
			t.Fatal(err)
		}
		if s.secrets, err = openSecrets(s.state, key, s.log, pin, logger); err != nil {
			t.Fatal(err)
		}
	} else if s.log, err = audit.Open(filepath.Join(t.TempDir(), "audit"), audit.Options{Logger: logger}); err != nil {
		t.Fatal(err)
	} else {
		t.Cleanup(s.log.Close)
	}
	sessionKey := []byte("0123456789abcdef0123456789abcdef-stack-key")
	lo := login.Options{Login: s.store.Config().Auth.Login, Config: s.store.Config, BaseURL: "https://ledger.example.com", Key: sessionKey, Audit: s.log, Logger: logger,
		ClientSecret: o.envOIDC, Pins: pins}
	if s.secrets != nil {
		lo.Secrets = s.secrets
	}
	if s.acct != nil {
		lo.Local = s.acct
	}
	if s.login, err = login.New(lo); err != nil {
		t.Fatal(err)
	}
	acfg := auth.Config{Mode: auth.ModeOIDC, Sessions: headerSessions{s.login}, Config: s.store.Config}
	if s.acct != nil {
		acfg.Local = s.acct
	}
	authn, err := auth.New(context.Background(), acfg)
	if err != nil {
		t.Fatal(err)
	}
	s.login.Bind(authn)
	var loginMount interface {
		Mount(mux routes.Mux, static http.Handler)
	} = s.login
	if s.acct != nil {
		so := localauth.Options{
			Store: s.acct, Key: key, Audit: s.log, Login: s.login, Config: s.store.Config, BaseURL: "https://ledger.example.com", SSOFunc: s.login.SSOAvailable,
			StateDir: s.state, Logger: logger, Secrets: s.secrets, EnvCaptchaSecret: accounts.Secret(o.envCaptcha), SkipProbe: true, SkipTicker: true,
			IsAdmin: func(u string) bool {
				return authn.Evaluate(&auth.Identity{ID: roles.LocalPrefix + u, Method: auth.MethodLocal}).EffectiveRole() == roles.Admin
			},
			Hasher: accounts.NewHasherCost(accounts.NewSlots(3, 5*time.Second), 64, 1, 1),
		}
		if s.local, err = localauth.New(so); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.local.Close)
		loginMount = mounts{s.login, s.local}
		s.addLocalAdmin("ops")
	}
	s.watch = &signinedit.Watcher{Config: s.store.Config, Record: s.log.Record}
	s.watch.Poll()
	s.backend = &signinBackend{accounts: s.acct, secrets: s.secrets, local: s.local, login: s.login, config: s.store.Config, envOIDC: o.envOIDC != "", pins: pins}
	var console api.AccountsBackend
	if s.local != nil {
		console = s.local
	}
	h := api.New(api.Options{Accounts: console, Store: s.store, Auth: authn, BaseURL: "https://ledger.example.com", Logger: logger, Audit: s.log, SignIn: s.backend, SignInWatch: s.watch, Login: loginMount})
	s.srv = httptest.NewServer(h)
	t.Cleanup(s.srv.Close)
	return s
}

// addLocalAdmin makes an active local account with a password and a second factor; the role comes from the "local:<name>" entry
// of auth.roles.
func (s *stack) addLocalAdmin(name string) {
	s.t.Helper()
	now := time.Now()
	tok, err := s.acct.Invite(accounts.CLI("test"), name, name, 72*time.Hour, now)
	if err != nil {
		s.t.Fatal(err)
	}
	_, hh, _ := accounts.NewHold()
	if _, _, err := s.acct.OpenLink(tok, hh, "198.51.100.1", now); err != nil {
		s.t.Fatal(err)
	}
	sec, _ := accounts.NewTOTPSecret()
	f, err := accounts.NewTOTPFactor(sec, accounts.TOTPCode(sec, accounts.TOTPStep(now)), now)
	if err != nil {
		s.t.Fatal(err)
	}
	pw, err := accounts.NewHasherCost(accounts.NewSlots(3, 5*time.Second), 64, 1, 1).Hash(context.Background(), accounts.ClassNormal, "a generated password 7d2f91c4")
	if err != nil {
		s.t.Fatal(err)
	}
	if _, err := s.acct.CompleteSetup(accounts.Setup{Token: tok, Holder: hh, Password: pw, TOTP: f, Factor: "totp"}, now); err != nil {
		s.t.Fatal(err)
	}
}

// call makes a request as the administrator boss@example.com and decodes the JSON answer.
func (s *stack) call(method, path string, body any) (int, map[string]any, string) {
	s.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, s.srv.URL+path, rd)
	req.Header.Set("X-User", "boss@example.com")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return res.StatusCode, m, string(raw)
}

func (s *stack) view() map[string]any {
	s.t.Helper()
	code, m, raw := s.call("GET", "/api/admin/signin", nil)
	if code != 200 {
		s.t.Fatalf("GET: %d %s", code, raw)
	}
	return m
}

// save sends the settings of the page after mod, with the secrets, and returns the answer.
func (s *stack) save(mod func(set map[string]any), secrets map[string]any) (int, map[string]any, string) {
	s.t.Helper()
	v := s.view()
	set := v["settings"].(map[string]any)
	if mod != nil {
		mod(set)
	}
	body := map[string]any{"version": v["version"], "settings": set}
	if secrets != nil {
		body["secrets"] = secrets
	}
	return s.call("POST", "/api/admin/signin", body)
}

func sect(m map[string]any, k string) map[string]any { return m[k].(map[string]any) }

// secretName is the "name:<secret>" of an event's detail (the other entry is the store's own change marker).
func secretName(e audit.Event) string {
	for _, d := range e.Detail {
		if strings.HasPrefix(d, "name:") {
			return d
		}
	}
	return ""
}

// everywhere is every place a secret must never be: what the server logged, every file of the state directory, the audit log, rackbook.yml.
func (s *stack) everywhere() map[string]string {
	out := map[string]string{"server log": s.logs.String()}
	b, _ := os.ReadFile(s.cfgPath)
	out["rackbook.yml"] = string(b)
	if s.state != "" {
		_ = filepath.Walk(s.state, func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() && !strings.HasSuffix(p, ".sock") {
				if b, err := os.ReadFile(p); err == nil {
					out[p] = string(b)
				}
			}
			return nil
		})
	}
	return out
}

func TestSignInSecretsEndToEnd(t *testing.T) {
	s := newStack(t, stackOpts{})
	v := s.view()
	if v["has_captcha_secret"] != false || v["has_oidc_client_secret"] != false || sect(v, "secrets")["available"] != true || sect(v, "sso")["problem"] != "oidc_secret_missing" || sect(v, "local")["adminExists"] != true {
		t.Fatalf("%v", v)
	}
	// the client secret for the provider in rackbook.yml, and a Turnstile CAPTCHA with its secret, in one save
	var responses []string
	code, m, raw := s.save(func(set map[string]any) {
		c := sect(set, "captcha")
		c["enabled"], c["provider"], c["site_key"] = true, "turnstile", "0x4AAAAAAABkMYinukE8nzYS"
	}, map[string]any{"set": map[string]string{"captcha_secret": capSecret, "oidc_client_secret": oidcSecret}})
	responses = append(responses, raw)
	if code != 200 || m["changed"] != true {
		t.Fatalf("%d %s", code, raw)
	}
	v = s.view()
	responses = append(responses, func() string { _, _, r := s.call("GET", "/api/admin/signin", nil); return r }())
	if v["has_captcha_secret"] != true || v["has_oidc_client_secret"] != true || sect(sect(v, "secrets"), "captcha")["source"] != "console" || sect(v, "sso")["active"] != true || sect(v, "sso")["source"] != "console" {
		t.Fatalf("%v", v)
	}
	// the server uses them: single sign-on is on, the CAPTCHA is Turnstile with its secret
	if !s.login.SSOAvailable() || !s.local.HasCaptchaSecret() {
		t.Fatal("the stored secrets are not in use")
	}
	if got, ok := s.secrets.OIDCClientSecret(stackIssuer, stackClient); !ok || got != oidcSecret {
		t.Fatal("the client secret is not bound to the issuer and client id of rackbook.yml")
	}
	// the sign-in page offers the CAPTCHA of the new provider at once (no restart)
	if r := s.get("/auth/config"); !strings.Contains(r, `"captcha":{"links":true,"login":true}`) || !strings.Contains(r, `"oidc":true`) {
		t.Fatalf("%s", r)
	}
	if r := s.postJSON("/auth/local/attempt", `{"context":"login","challenge":true}`); !strings.Contains(r, `"provider":"turnstile"`) || !strings.Contains(r, `"site_key":"0x4AAAAAAABkMYinukE8nzYS"`) {
		t.Fatalf("%s", r)
	}
	// and the switch to the image provider takes effect at once too
	if code, _, raw := s.save(func(set map[string]any) { sect(set, "captcha")["provider"] = "image" }, nil); code != 200 {
		t.Fatalf("%d %s", code, raw)
	}
	if r := s.postJSON("/auth/local/attempt", `{"context":"login","challenge":true}`); !strings.Contains(r, `"provider":"image"`) || !strings.Contains(r, `"image":"`) {
		t.Fatalf("%s", r)
	}
	// secrets.enc exists and holds neither value; nothing anywhere does
	if _, err := os.Stat(accounts.SecretsPath(s.state)); err != nil {
		t.Fatal(err)
	}
	s.log.Close()
	for place, text := range s.everywhere() {
		for _, sec := range []string{capSecret, oidcSecret} {
			if strings.Contains(text, sec) {
				t.Errorf("a secret is in %s", place)
			}
		}
	}
	for _, r := range responses {
		for _, sec := range []string{capSecret, oidcSecret} {
			if strings.Contains(r, sec) {
				t.Errorf("a secret is in an API answer")
			}
		}
	}
	// the events name the secrets and no value; settings_changed lists the keys
	l, err := audit.Open(filepath.Join(s.state, "audit"), audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var names, areas []string
	_ = l.EachEvent("", func(e audit.Event, _ string) bool {
		switch e.Event {
		case "settings_secret_set":
			names = append(names, secretName(e))
			if e.Identity != "boss@example.com" || e.Method != "oidc" {
				t.Errorf("%+v", e)
			}
		case "settings_changed":
			areas = append(areas, e.Area)
		}
		return true
	})
	if strings.Join(names, " ") != "name:captcha_secret:turnstile name:oidc_client_secret" || strings.Join(areas, " ") != "captcha captcha" {
		t.Fatalf("%v %v", names, areas)
	}
}

func (s *stack) get(path string) string {
	s.t.Helper()
	res, err := http.Get(s.srv.URL + path)
	if err != nil {
		s.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return strings.TrimSpace(string(b))
}

func (s *stack) postJSON(path, body string) string {
	s.t.Helper()
	req, _ := http.NewRequest("POST", s.srv.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		s.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return strings.TrimSpace(string(b))
}

func TestSignInClearAndTheBindingIsKept(t *testing.T) {
	s := newStack(t, stackOpts{})
	if code, _, raw := s.save(nil, map[string]any{"set": map[string]string{"oidc_client_secret": oidcSecret}}); code != 200 {
		t.Fatalf("%d %s", code, raw)
	}
	// a client id change without a new secret in the same save is refused, and the secret stays as it was
	code, m, raw := s.save(func(set map[string]any) { sect(set, "oidc")["client_id"] = "other-client" }, nil)
	if code != 422 || m["error"] != "oidc_secret_required" {
		t.Fatalf("%d %s", code, raw)
	}
	if _, ok := s.secrets.OIDCClientSecret(stackIssuer, stackClient); !ok {
		t.Fatal("a refused change cleared the secret")
	}
	// with a new one it is bound to the new client id, and the old pair no longer gets a secret
	const second = "oidc-second-secret-6a1d0e93c2b8"
	if code, _, raw := s.save(func(set map[string]any) { sect(set, "oidc")["client_id"] = "other-client" }, map[string]any{"set": map[string]string{"oidc_client_secret": second}}); code != 200 {
		t.Fatalf("%d %s", code, raw)
	}
	if got, ok := s.secrets.OIDCClientSecret(stackIssuer, "other-client"); !ok || got != second {
		t.Fatal("not bound to the new client id")
	}
	if _, ok := s.secrets.OIDCClientSecret(stackIssuer, stackClient); ok {
		t.Fatal("the secret is offered to the old client id")
	}
	// a push that names yet another client: the stored secret is not used, SSO is off, the banner says why
	b, _ := os.ReadFile(s.cfgPath)
	if err := os.WriteFile(s.cfgPath, []byte(strings.Replace(string(b), "client_id: other-client", "client_id: pushed-client", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	v := s.view()
	if sect(v, "sso")["active"] != false || sect(v, "sso")["problem"] != "oidc_secret_binding" {
		t.Fatalf("%v", sect(v, "sso"))
	}
	if banners := s.get("/api/admin/signin/banners"); banners != "" {
		_, bm, _ := s.call("GET", "/api/admin/signin/banners", nil)
		var codes []string
		for _, x := range bm["banners"].([]any) {
			codes = append(codes, x.(map[string]any)["code"].(string))
		}
		if strings.Join(codes, " ") != "oidc_secret_binding" {
			t.Fatalf("%v", codes)
		}
	}
	s.login.PollSSO()
	// Clear removes it, and has_* says so (SSO goes with it: removing the issuer and the client id is how SSO is removed, so Clear alone while it is on is refused)
	if code, m, _ := s.save(nil, map[string]any{"clear": []string{"oidc_client_secret"}}); code != 422 || m["error"] != "oidc_secret_required" {
		t.Fatalf("%d %v", code, m)
	}
	turnstile := func(set map[string]any) {
		c := sect(set, "captcha")
		c["provider"], c["site_key"] = "turnstile", "0x4AAAAAAABkMYinukE8nzYS"
	}
	if code, _, raw := s.save(turnstile, map[string]any{"set": map[string]string{"captcha_secret": capSecret}}); code != 200 {
		t.Fatalf("%d %s", code, raw)
	}
	if !s.local.HasCaptchaSecret() {
		t.Fatal("no CAPTCHA secret")
	}
	if code, _, raw := s.save(nil, map[string]any{"clear": []string{"captcha_secret"}}); code != 200 {
		t.Fatalf("%d %s", code, raw)
	}
	if s.local.HasCaptchaSecret() || s.view()["has_captcha_secret"] != false {
		t.Fatal("Clear did not clear")
	}
	var events []string
	_ = s.log.EachEvent("", func(e audit.Event, _ string) bool {
		if strings.HasPrefix(e.Event, "settings_secret_") || e.Event == "settings_problem" {
			events = append(events, e.Event+" "+e.Code+" "+secretName(e))
		}
		return true
	})
	want := []string{
		"settings_secret_set  name:oidc_client_secret", "settings_secret_set  name:oidc_client_secret", "settings_problem oidc_secret_binding ",
		"settings_secret_set  name:captcha_secret:turnstile", "settings_secret_cleared  name:captcha_secret:turnstile",
	}
	if strings.Join(events, "|") != strings.Join(want, "|") {
		t.Fatalf("%q", events)
	}
}

func TestSignInEnvironmentSecretsWinAreReportedAndCannotBeEdited(t *testing.T) {
	s := newStack(t, stackOpts{envOIDC: "env-oidc-secret-1f3a9c", envCaptcha: "env-cap-secret-77b0d2"})
	// a console secret exists too: the environment still wins
	v := s.view()
	sec := sect(v, "secrets")
	if sect(sec, "captcha")["source"] != "env" || sect(sec, "captcha")["editable"] != false || sect(sec, "oidc")["source"] != "env" || sect(sec, "oidc")["editable"] != false ||
		v["has_captcha_secret"] != true || v["has_oidc_client_secret"] != true {
		t.Fatalf("%v", sec)
	}
	if p := sect(v, "pins"); p["pinned"] != true || p["issuerValue"] != stackIssuer || p["clientIdValue"] != stackClient {
		t.Fatalf("%v", p)
	}
	if sso := sect(v, "sso"); sso["active"] != true || sso["source"] != "env" {
		t.Fatalf("%v", sso)
	}
	for _, name := range []string{"captcha_secret", "oidc_client_secret"} {
		code, m, _ := s.save(nil, map[string]any{"set": map[string]string{name: "a-generated-value-0042"}})
		if code != 422 || m["error"] != "secret_from_environment" {
			t.Errorf("set %s: %d %v", name, code, m)
		}
		code, m, _ = s.save(nil, map[string]any{"clear": []string{name}})
		if code != 422 || m["error"] != "secret_from_environment" {
			t.Errorf("clear %s: %d %v", name, code, m)
		}
	}
	// the pinned provider cannot be changed from the console
	if code, m, _ := s.save(func(set map[string]any) { sect(set, "oidc")["client_id"] = "x" }, nil); code != 422 || m["error"] != "pinned_by_deployment" {
		t.Fatalf("%d %v", code, m)
	}
	// nothing was stored
	if _, ok := s.secrets.CaptchaSecret(); ok {
		t.Fatal("an environment secret was overridden")
	}
	// a rackbook.yml that differs from the pins is refused like any config that does not load: the last good one stays
	b, _ := os.ReadFile(s.cfgPath)
	if err := os.WriteFile(s.cfgPath, []byte(strings.Replace(string(b), "client_id: "+stackClient, "client_id: sneaky", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	code, m, _ := s.call("GET", "/api/admin/signin", nil)
	if code != 200 || m["loads"] != false || !strings.Contains(m["problem"].(string), "pins") {
		t.Fatalf("%d %v", code, m)
	}
	if got := sect(sect(m, "settings"), "oidc")["client_id"]; got != stackClient {
		t.Fatalf("the config in force is %v", got)
	}
}

func TestSignInWithoutTheStateKeyHasNoSecretsButTheFileCanBeEdited(t *testing.T) {
	s := newStack(t, stackOpts{noLocal: true, envOIDC: "env-oidc-secret-1f3a9c"})
	v := s.view()
	if sect(v, "secrets")["available"] != false || sect(v, "local")["available"] != false {
		t.Fatalf("%v", v)
	}
	if code, m, _ := s.save(nil, map[string]any{"set": map[string]string{"captcha_secret": "a-generated-value-0042"}}); code != 422 || m["error"] != "secrets_unavailable" {
		t.Fatalf("%d %v", code, m)
	}
	if code, m, _ := s.save(func(set map[string]any) { sect(set, "throttle")["max"] = 4 }, nil); code != 200 || m["changed"] != true {
		t.Fatalf("%d %v", code, m)
	}
}

func TestSignInBannersAppearAndClear(t *testing.T) {
	s := newStack(t, stackOpts{})
	codes := func() string {
		_, m, _ := s.call("GET", "/api/admin/signin/banners", nil)
		var out []string
		for _, x := range m["banners"].([]any) {
			out = append(out, x.(map[string]any)["code"].(string))
		}
		return strings.Join(out, ",")
	}
	// sso_only is on, SSO is on, and the one local administrator is disabled: sso_only is treated as off and the banner says why
	if code, _, raw := s.save(nil, map[string]any{"set": map[string]string{"oidc_client_secret": oidcSecret}}); code != 200 {
		t.Fatalf("%d %s", code, raw)
	}
	if got := codes(); got != "" {
		t.Fatalf("banners with nothing wrong: %q", got)
	}
	if code, _, raw := s.save(func(set map[string]any) { sect(set, "login")["sso_only"] = true }, nil); code != 200 {
		t.Fatalf("%d %s", code, raw)
	}
	if got := codes(); got != "" {
		t.Fatalf("%q", got)
	}
	if err := s.acct.Disable(accounts.CLI("test"), "ops", nil, accounts.Revocations{}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := codes(); got != "sso_only_without_local_admin" {
		t.Fatalf("%q", got)
	}
	if err := s.acct.Enable(accounts.CLI("test"), "ops", time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := codes(); got != "" {
		t.Fatalf("the banner stays: %q", got)
	}
	// the outage banner follows the probe
	if s.backend.CaptchaOutage() {
		t.Fatal("an outage with no probe")
	}
}

// ---- serve itself

// runServeUntil starts `rackbook serve` with args, waits until it listens, calls f with its address and stops it. A start that
// ends before it listens is returned as its error.
func runServeUntil(t *testing.T, args []string, f func(addr string, out *bytes.Buffer)) error {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	done := make(chan error, 1)
	out := &bytes.Buffer{}
	var mu sync.Mutex
	go func() {
		root := newRoot()
		w := lockedWriter{&mu, out}
		root.SetOut(w)
		root.SetErr(w)
		root.SetArgs(append(append([]string{}, args...), "--listen", addr))
		done <- root.Execute()
	}()
	deadline := time.Now().Add(20 * time.Second)
	for {
		select {
		case err := <-done:
			return err
		default:
		}
		if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the server does not listen:\n%s", out.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	f(addr, out)
	_ = syscall.Kill(os.Getpid(), syscall.SIGINT)
	select {
	case err := <-done:
		return err
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not stop")
	}
	return nil
}

type lockedWriter struct {
	mu *sync.Mutex
	b  *bytes.Buffer
}

func (w lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

// serveStack is a state directory with a key and a rackbook.yml that has single sign-on and one local administrator entry.
type serveStack struct {
	cfg, state, keyFile, sessionFile string
	key                              *statekey.Key
}

func newServeStack(t *testing.T) *serveStack {
	t.Helper()
	t.Setenv("RACKBOOK_STATE_KEY", "")
	t.Setenv("RACKBOOK_SESSION_KEY", "")
	t.Setenv("RACKBOOK_OIDC_CLIENT_SECRET", "")
	t.Setenv("RACKBOOK_OIDC_ISSUER", "")
	t.Setenv("RACKBOOK_OIDC_CLIENT_ID", "")
	t.Setenv("RACKBOOK_CAPTCHA_SECRET", "")
	x := &serveStack{state: filepath.Join(testutil.ShortTempDir(t), "state")}
	if err := os.Mkdir(x.state, 0o700); err != nil {
		t.Fatal(err)
	}
	var err error
	if x.key, err = statekey.GenerateKey(); err != nil {
		t.Fatal(err)
	}
	x.keyFile = writeKey(t, x.key)
	other, _ := statekey.GenerateKey()
	x.sessionFile = writeKey(t, other)
	x.cfg = filepath.Join(testutil.CopyExample(t), "rackbook.yml")
	b, _ := os.ReadFile(x.cfg)
	b = append(b, "\nauth:\n  mode: oidc\n  oidc:\n    issuer: "+stackIssuer+"\n    client_id: "+stackClient+"\n  roles:\n    admin: [boss@example.com]\n"...)
	if err := os.WriteFile(x.cfg, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return x
}

func (x *serveStack) args() []string {
	return []string{"serve", "--config", x.cfg, "--no-git", "--auth", "login", "--base-url", "https://ledger.example.com", "--state-dir", x.state,
		"--state-key-file", x.keyFile, "--session-key-file", x.sessionFile}
}

// storeSecret puts a client secret into secrets.enc, bound to issuer and client id, the way the console does, with the server stopped.
func (x *serveStack) storeSecret(t *testing.T, issuer, client, secret string) {
	t.Helper()
	pin := accounts.NewPin(x.state, x.key)
	l, err := audit.Open(filepath.Join(x.state, "audit"), audit.Options{Pin: pin})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	sec, err := accounts.OpenSecrets(accounts.Options{StateDir: x.state, Key: x.key, Log: l, Pin: pin})
	if err != nil {
		t.Fatal(err)
	}
	if err := sec.Apply(accounts.Update{Set: map[string]string{accounts.SecretOIDCClient: secret}, Issuer: issuer, ClientID: client}, audit.Event{Identity: "boss@example.com", Method: "oidc"}); err != nil {
		t.Fatal(err)
	}
}

func authConfig(t *testing.T, addr string) string {
	t.Helper()
	r, err := http.Get("http://" + addr + "/auth/config")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return string(b)
}

// serve opens secrets.enc and uses what the console put in it: single sign-on is on with a stored secret for the issuer and client id
// of rackbook.yml, off (with a warning, and a server that still starts) without one or with one bound to another provider, and the
// deployment's environment secret, which needs its pins, wins.
func TestServeUsesTheClientSecretOfTheConsole(t *testing.T) {
	if os.Getenv("RACKBOOK_NO_SIGNALS") != "" {
		t.Skip("signals are off")
	}
	// a stored secret for the provider in rackbook.yml
	x := newServeStack(t)
	x.storeSecret(t, stackIssuer, stackClient, oidcSecret)
	if err := runServeUntil(t, x.args(), func(addr string, out *bytes.Buffer) {
		if got := authConfig(t, addr); !strings.Contains(got, `"oidc":true`) {
			t.Errorf("a stored secret for the provider: %s", got)
		}
		if strings.Contains(out.String(), oidcSecret) {
			t.Error("the server printed the secret")
		}
	}); err != nil {
		t.Fatal(err)
	}
	// the secret was entered for another client id: it is not used, the server starts, SSO is off
	x = newServeStack(t)
	x.storeSecret(t, stackIssuer, "another-client", oidcSecret)
	if err := runServeUntil(t, x.args(), func(addr string, out *bytes.Buffer) {
		if got := authConfig(t, addr); !strings.Contains(got, `"oidc":false`) {
			t.Errorf("a secret of another provider: %s", got)
		}
		if strings.Contains(out.String(), oidcSecret) {
			t.Errorf("the server printed the secret:\n%s", out.String())
		}
	}); err != nil {
		t.Fatal(err)
	}
	// no secret anywhere
	x = newServeStack(t)
	if err := runServeUntil(t, x.args(), func(addr string, _ *bytes.Buffer) {
		if got := authConfig(t, addr); !strings.Contains(got, `"oidc":false`) {
			t.Errorf("no secret: %s", got)
		}
	}); err != nil {
		t.Fatal(err)
	}
	// the environment's secret with its pins wins over a stored one
	x = newServeStack(t)
	x.storeSecret(t, stackIssuer, stackClient, oidcSecret)
	t.Setenv("RACKBOOK_OIDC_CLIENT_SECRET", "env-oidc-secret-1f3a9c")
	t.Setenv("RACKBOOK_OIDC_ISSUER", stackIssuer)
	t.Setenv("RACKBOOK_OIDC_CLIENT_ID", stackClient)
	if err := runServeUntil(t, x.args(), func(addr string, out *bytes.Buffer) {
		if got := authConfig(t, addr); !strings.Contains(got, `"oidc":true`) {
			t.Errorf("the environment secret: %s", got)
		}
	}); err != nil {
		t.Fatal(err)
	}
	// pins that differ from rackbook.yml: the server does not start
	x = newServeStack(t)
	t.Setenv("RACKBOOK_OIDC_CLIENT_SECRET", "env-oidc-secret-1f3a9c")
	t.Setenv("RACKBOOK_OIDC_ISSUER", stackIssuer)
	t.Setenv("RACKBOOK_OIDC_CLIENT_ID", "not-the-client")
	err := runServeUntil(t, x.args(), func(string, *bytes.Buffer) { t.Error("it started") })
	if err == nil || !strings.Contains(err.Error(), "must be the values the deployment pins") || strings.Contains(err.Error(), "env-oidc-secret") {
		t.Fatalf("%v", err)
	}
}

// Entering the secret of a provider that is not in force yet must not break the one that is: each provider has its own, and the
// server uses one only while its provider is live. A push that fails leaves the provider in force with its secret.
func TestSignInCaptchaSecretIsOfOneProviderAndAFailedPushBreaksNothing(t *testing.T) {
	s := newStack(t, stackOpts{})
	const second = "turnstile-secret-9c41d07e2b66a5f3"
	// recaptcha is live with its secret
	if code, _, raw := s.save(func(set map[string]any) {
		c := sect(set, "captcha")
		c["enabled"], c["provider"], c["site_key"] = true, "recaptcha", "recaptcha-site-key"
	}, map[string]any{"set": map[string]string{"captcha_secret": capSecret}}); code != 200 {
		t.Fatalf("%d %s", code, raw)
	}
	if v, ok := s.secrets.CaptchaSecretFor("recaptcha"); !ok || v != capSecret {
		t.Fatal("not stored for recaptcha")
	}
	if _, ok := s.secrets.CaptchaSecretFor("turnstile"); ok {
		t.Fatal("a secret entered for recaptcha is offered to turnstile")
	}
	// the switch to turnstile without its own secret is refused, although recaptcha has one
	switchTo := func(set map[string]any) {
		c := sect(set, "captcha")
		c["provider"], c["site_key"] = "turnstile", "0x4AAAAAAABkMYinukE8nzYS"
	}
	if code, m, _ := s.save(switchTo, nil); code != 422 || m["error"] != "captcha_secret_required" {
		t.Fatalf("%d %v", code, m)
	}
	// the push fails (the directory of rackbook.yml cannot be written): the secret of turnstile is stored, harmlessly, and recaptcha keeps working
	dir := filepath.Dir(s.cfgPath)
	testutil.SkipOnWindows(t, "a read-only directory does not stop files being created in it on Windows")
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Skip(err)
	}
	code, _, _ := s.save(switchTo, map[string]any{"set": map[string]string{"captcha_secret": second}})
	os.Chmod(dir, 0o700)
	if code < 400 {
		t.Fatalf("the save went through with an unwritable file: %d", code)
	}
	if v, ok := s.secrets.CaptchaSecretFor("recaptcha"); !ok || v != capSecret {
		t.Fatal("the secret of the provider in force was lost")
	}
	if !s.local.HasCaptchaSecret() {
		t.Fatal("the live provider has no secret")
	}
	if v, ok := s.secrets.CaptchaSecretFor("turnstile"); !ok || v != second {
		t.Fatal("the secret of the next provider was not kept")
	}
	if sect(s.view(), "settings")["captcha"].(map[string]any)["provider"] != "recaptcha" {
		t.Fatal("the provider changed")
	}
	// once it is live (the save goes through now), turnstile uses its own and recaptcha's is kept for a way back
	if code, _, raw := s.save(switchTo, nil); code != 200 {
		t.Fatalf("%d %s", code, raw)
	}
	if v, _ := s.secrets.CaptchaSecretFor("recaptcha"); v != capSecret {
		t.Fatal("recaptcha's secret is gone")
	}
	s.log.Close()
	for place, text := range s.everywhere() {
		for _, sec := range []string{capSecret, second} {
			if strings.Contains(text, sec) {
				t.Errorf("a secret is in %s", place)
			}
		}
	}
}
