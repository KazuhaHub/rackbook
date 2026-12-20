package config

import (
	"reflect"
	"testing"
)

func TestParseInfraListsIsTolerantAndStrict(t *testing.T) {
	cases := []struct {
		name, yml  string
		admin, aud []string
		aok, uok   bool
	}{
		{"plain", "auth:\n  roles:\n    admin: [a@x.org, b@x.org]\n  auditors: [c@x.org]\n", []string{"a@x.org", "b@x.org"}, []string{"c@x.org"}, true, true},
		{"rest of the file invalid", "branding: 5\ncollections: nope\nauth:\n  roles:\n    admin: [a@x.org]\n", []string{"a@x.org"}, nil, true, true},
		{"no auth", "x: 1\n", nil, nil, true, true},
		{"no roles", "auth:\n  auditors: [c@x.org]\n", nil, []string{"c@x.org"}, true, true},
		{"admin not a list", "auth:\n  roles:\n    admin: a@x.org\n", nil, nil, false, true},
		{"admin entry not a scalar", "auth:\n  roles:\n    admin: [[a]]\n", nil, nil, false, true},
		{"auditors not a list", "auth:\n  roles:\n    admin: [a@x.org]\n  auditors: {x: 1}\n", []string{"a@x.org"}, nil, true, false},
		{"not YAML", "auth:\n  roles:\n    admin: [a@x.org\n", nil, nil, false, false},
		{"repeated key", "auth:\n  roles:\n    admin: [a@x.org]\n    admin: [b@x.org]\n", nil, nil, false, true},
		{"alias", "x: &l [a@x.org]\nauth:\n  roles:\n    admin: *l\n", nil, nil, false, true},
		{"empty", "", nil, nil, false, false},
		{"merge key at the top", "base: &b {x: 1}\n<<: *b\nauth:\n  roles:\n    admin: [a@x.org]\n", nil, nil, false, false},
		{"merge key under auth", "auth:\n  <<: {roles: {admin: [z@x.org]}}\n  roles:\n    admin: [a@x.org]\n", nil, nil, false, false},
		{"roles null", "auth:\n  roles: null\n  auditors: [c@x.org]\n", nil, []string{"c@x.org"}, true, true},
		{"roles empty", "auth:\n  roles:\n  auditors: [c@x.org]\n", nil, []string{"c@x.org"}, true, true},
		{"auth null", "auth: ~\n", nil, nil, true, true},
		{"admin null", "auth:\n  roles:\n    admin:\n", nil, nil, true, true},
		{"two documents", "auth:\n  roles:\n    admin: [a@x.org]\n---\nauth:\n  roles:\n    admin: [b@x.org]\n", nil, nil, false, false},
		{"a tagged key", "!!binary YXV0aA==: {x: 1}\nauth:\n  roles:\n    admin: [a@x.org]\n", nil, nil, false, false},
		{"a tagged auth key", "!custom auth:\n  roles:\n    admin: [a@x.org]\n", nil, nil, false, false},
		{"quoted keys", "\"auth\":\n  'roles':\n    \"admin\": [a@x.org]\n", []string{"a@x.org"}, nil, true, true},
		{"a tagged entry", "auth:\n  roles:\n    admin: [!!binary YUB4Lm9yZw==]\n", nil, nil, false, true},
		{"numbers and booleans are entries as written", "auth:\n  roles:\n    admin: [12, true]\n", []string{"12", "true"}, nil, true, true},
	}
	for _, c := range cases {
		got := ParseInfraLists([]byte(c.yml))
		if !reflect.DeepEqual(got.Admin, c.admin) || !reflect.DeepEqual(got.Auditors, c.aud) || got.AdminOK != c.aok || got.AuditorsOK != c.uok {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
	if got := ReadInfraLists("/nonexistent/rackbook.yml"); got.AdminOK || got.AuditorsOK {
		t.Errorf("missing file: %+v", got)
	}
}
