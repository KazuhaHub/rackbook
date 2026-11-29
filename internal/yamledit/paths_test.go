package yamledit

import (
	"errors"
	"strings"
	"testing"
)

const pathsSample = `# Rackbook config
title: demo

auth:
  mode: oidc   # built-in login
  oidc:
    issuer: https://login.example.com/   # the provider
    client_id: "abc"
  roles:
    admin: [a@example.com]
  throttle: {max: 10, window: 15m}
  captcha:
    enabled: false
    provider: image
    # the public key
    site_key: ""

write:
  mode: push
`

func TestSetPathsReplacesInPlaceAndKeepsComments(t *testing.T) {
	out, err := SetPaths([]byte(pathsSample), []PathChange{
		{Path: "auth.captcha.enabled", Value: true},
		{Path: "auth.captcha.provider", Value: "turnstile"},
		{Path: "auth.captcha.site_key", Value: "0x4AAAA-key_1"},
		{Path: "auth.oidc.client_id", Value: "xyz"},
		{Path: "auth.oidc.issuer", Value: "https://other.example.com/"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := pathsSample
	for _, r := range [][2]string{
		{"enabled: false", "enabled: true"}, {"provider: image", "provider: turnstile"}, {`site_key: ""`, `site_key: "0x4AAAA-key_1"`},
		{`client_id: "abc"`, `client_id: "xyz"`}, {"issuer: https://login.example.com/   #", "issuer: https://other.example.com/   #"},
	} {
		want = strings.Replace(want, r[0], r[1], 1)
	}
	if string(out) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out, want)
	}
}

func TestSetPathsFlowMappingAndMissingKeys(t *testing.T) {
	out, err := SetPaths([]byte(pathsSample), []PathChange{
		{Path: "auth.throttle.max", Value: 5},      // in place in a flow mapping
		{Path: "auth.throttle.extra", Value: "1m"}, // added to the flow mapping
		{Path: "auth.captcha.threshold", Value: 7}, // added to a block mapping
		{Path: "auth.lock.enabled", Value: true},   // a missing mapping, added to auth
		{Path: "auth.lock.duration", Value: "1h"},  // now it exists
		{Path: "auth.login.sso_only", Value: false},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, w := range []string{"throttle: {max: 5, window: 15m, extra: 1m}", "    threshold: 7\n", "  lock:\n    enabled: true\n    duration: 1h\n", "  login:\n    sso_only: false\n", "    # the public key\n"} {
		if !strings.Contains(s, w) {
			t.Fatalf("missing %q in:\n%s", w, s)
		}
	}
	if !strings.HasSuffix(s, "write:\n  mode: push\n") {
		t.Fatalf("the rest of the file moved:\n%s", s)
	}
}

func TestSetPathsEmptyValueAndEmptyMapping(t *testing.T) {
	src := "auth:\n  captcha:\n  oidc: {}\n  login:\n    mode:\n"
	out, err := SetPaths([]byte(src), []PathChange{{Path: "auth.captcha.provider", Value: "hcaptcha"}, {Path: "auth.login.mode", Value: "dual"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := "auth:\n  captcha:\n    provider: hcaptcha\n  oidc: {}\n  login:\n    mode: dual\n"; string(out) != want {
		t.Fatalf("got %q want %q", out, want)
	}
	out, err = SetPaths([]byte(src), []PathChange{{Path: "auth.oidc.issuer", Value: "https://x.example.com"}})
	if err != nil || !strings.Contains(string(out), "oidc: {issuer: https://x.example.com}") {
		t.Fatalf("flow add: %v %q", err, out)
	}
}

func TestSetPathsRefusesWhatItCannotEdit(t *testing.T) {
	for name, c := range map[string]struct{ src, path string }{
		"list":              {"auth:\n  roles:\n    admin: [a]\n", "auth.roles"},
		"alias":             {"a: &x {k: 1}\nauth:\n  m: *x\n", "auth.m.k"},
		"block":             {"auth:\n  note: |\n    text\n", "auth.note"},
		"multiline":         {"auth:\n  note: \"a\n    b\"\n", "auth.note"},
		"scalar on the way": {"auth:\n  note: text\n", "auth.note.x"},
	} {
		if _, err := SetPaths([]byte(c.src), []PathChange{{Path: c.path, Value: "v"}}); !errors.Is(err, ErrUnsupported) {
			t.Errorf("%s: got %v, want ErrUnsupported", name, err)
		}
	}
}

func TestSetPathsNoChangeKeepsTheBytes(t *testing.T) {
	out, err := SetPaths([]byte(pathsSample), []PathChange{{Path: "auth.captcha.provider", Value: "image"}, {Path: "auth.oidc.client_id", Value: "abc"}})
	if err != nil {
		t.Fatal(err)
	}
	// a quoted value that is set to the same text keeps its quoting
	if string(out) != pathsSample {
		t.Fatalf("changed:\n%s", out)
	}
}
