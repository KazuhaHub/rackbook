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
