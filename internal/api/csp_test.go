package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSecurityHeadersPerPath(t *testing.T) {
	h := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), nil)
	csp := func(path string) string {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		for _, k := range []string{"X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"} {
			if w.Header().Get(k) == "" {
				t.Errorf("%s: no %s", path, k)
			}
		}
		return w.Header().Get("Content-Security-Policy")
	}
	for _, p := range []string{"/", "/api/meta", "/records/x", "/oauth/consent", "/authors", "/authority"} {
		if got := csp(p); got != consoleCSP || !strings.Contains(got, "'unsafe-eval'") {
			t.Errorf("%s: %q", p, got)
		}
	}
	for _, p := range []string{"/auth/login", "/auth/local/setup", "/auth/local/reauth", "/auth/local/login", "/auth/oidc/callback"} {
		got := csp(p)
		if got != AuthPageCSP(nil) {
			t.Errorf("%s: %q", p, got)
		}
		for _, bad := range []string{"unsafe-eval", "http:", "https:", "*"} {
			if strings.Contains(got, bad) {
				t.Errorf("%s: the sign-in pages' policy has %q: %s", p, bad, got)
			}
		}
		for _, want := range []string{"script-src 'self';", "connect-src 'self'", "form-action 'self'", "frame-ancestors 'none'", "frame-src 'none'", "object-src 'none'", "base-uri 'self'"} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: no %q in %s", p, want, got)
			}
		}
	}
}

func TestAuthPagePolicyAllowsOnlyTheCaptchaProvider(t *testing.T) {
	got := AuthPageCSP(map[string][]string{"script-src": {"https://challenges.cloudflare.com"}, "frame-src": {"https://challenges.cloudflare.com"}})
	if !strings.Contains(got, "script-src 'self' https://challenges.cloudflare.com;") || !strings.Contains(got, "frame-src https://challenges.cloudflare.com;") {
		t.Fatal(got)
	}
	if strings.Count(got, "challenges.cloudflare.com") != 2 || strings.Contains(got, "unsafe-eval") {
		t.Fatal(got)
	}
	// only the four directives a widget needs can be widened: nothing else, whatever is asked
	got = AuthPageCSP(map[string][]string{"default-src": {"https://evil.example"}, "form-action": {"https://evil.example"}, "object-src": {"https://evil.example"}, "connect-src": {"https://a.example"}, "style-src": {"https://s.example"}})
	if strings.Contains(got, "evil.example") || !strings.Contains(got, "connect-src 'self' https://a.example;") || !strings.Contains(got, "style-src 'self' 'unsafe-inline' https://s.example;") {
		t.Fatal(got)
	}
}

// The policy is made per path from what the CAPTCHA settings say now: the origins of the provider only on the pages that carry the
// widget, never on the console, and no origin when the policy function says none.
func TestSecurityHeadersAddsCaptchaSourcesPerPath(t *testing.T) {
	asked := map[string]int{}
	h := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), func(path string) map[string][]string {
		asked[path]++
		if path == "/auth/login" {
			return map[string][]string{"script-src": {"https://challenges.cloudflare.com"}, "frame-src": {"https://challenges.cloudflare.com"}}
		}
		return nil
	})
	csp := func(path string) string {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w.Header().Get("Content-Security-Policy")
	}
	if got := csp("/auth/login"); !strings.Contains(got, "frame-src https://challenges.cloudflare.com;") {
		t.Fatal(got)
	}
	for _, p := range []string{"/auth/local/reauth", "/auth/local/setup", "/auth/oidc/callback"} {
		if got := csp(p); got != AuthPageCSP(nil) {
			t.Errorf("%s: %s", p, got)
		}
	}
	for _, p := range []string{"/", "/records/x", "/api/meta"} {
		if got := csp(p); got != consoleCSP {
			t.Errorf("%s: %s", p, got)
		}
	}
	if asked["/"] != 0 || asked["/records/x"] != 0 {
		t.Fatalf("the console's paths are not asked: %v", asked)
	}
}
