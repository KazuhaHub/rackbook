package roles

import (
	"strings"
	"testing"
)

func TestCheckExact(t *testing.T) {
	t.Parallel()
	const guid = "0b4c1f6e-6f0e-4a3b-9d6a-1c2d3e4f5a6b"
	ok := [][]string{
		{"me@kazuha.org", "d@kazuha.org"}, // the production list
		{"Me@Kazuha.org"},
		{"local:ops", "oidc:abc-123", "group:" + guid, "group:" + strings.ToUpper(guid), "app-role:Infra.Admin"},
		{"oauth:acme:bob", "mcphub:bob"},
		nil,
	}
	for _, l := range ok {
		if err := CheckExact("auth.roles.admin", l); err != nil {
			t.Errorf("%v: %v", l, err)
		}
	}
	bad := map[string]string{
		"*":                   "wildcard",
		"*@kazuha.org":        "wildcard",
		"local:*":             "not one exact identity",
		"mcphub:*":            "not one exact identity",
		"oauth:acme:*":        "not one exact identity",
		"group:Infra Admins":  "display name",
		"group:ops":           "display name",
		"group:" + guid + "x": "display name",
		"app-role:Infra.*":    "wildcards",
		"me@kazuha.org?":      "wildcards",
		"a[bc]@kazuha.org":    "not one exact identity",
		"a b@kazuha.org":      "not one exact identity",
		"a*b":                 "wildcards",
		"oidc:sub-*":          "", // the parser or the check: either way refused
		"local:Bad Name":      "",
		"oidc:":               "",
	}
	for entry, want := range bad {
		err := CheckExact("auth.roles.admin", []string{"me@kazuha.org", entry})
		if err == nil {
			t.Errorf("%q is accepted", entry)
			continue
		}
		if !strings.Contains(err.Error(), "auth.roles.admin") || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(strings.TrimSpace(entry))) {
			t.Errorf("%q: the message names neither the list nor the entry: %v", entry, err)
		}
		if want != "" && !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v (want %q)", entry, err, want)
		}
	}
}
