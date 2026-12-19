package edit

import (
	"errors"
	"strings"
	"testing"
)

const confineBase = `# the ledger
auth:
  roles:
    admin: [me@example.com]
  session:
    idle: 8h
collections:
  hosts: {title: Hosts, file: hosts.yml}
  todo: {title: Todo, file: todo.yml}
rules:
  - unique: {collection: hosts, fields: [name]}
modules:
  notify:
    token: notify-read
    settings:
      timezone: UTC
  entra:
    token: entra-sync
`

// Confined allows differences only below the paths it is given, whatever the layout and the comments look like.
func TestConfined(t *testing.T) {
	notify := []string{"modules", "notify", "settings"}
	for _, c := range []struct {
		name    string
		next    string
		allowed [][]string
		outside string // "" = allowed; else the path it must name
	}{
		{"no change", confineBase, [][]string{notify}, ""},
		{"a comment and the layout only", strings.Replace(strings.Replace(confineBase, "# the ledger", "# the ledger, edited", 1), "admin: [me@example.com]", "admin:\n      - me@example.com", 1), [][]string{notify}, ""},
		{"inside the module's settings", strings.Replace(confineBase, "timezone: UTC", "timezone: Asia/Shanghai\n      send_at: [\"08:00\"]", 1), [][]string{notify}, ""},
		{"settings added where there were none", strings.Replace(confineBase, "    token: entra-sync\n", "    token: entra-sync\n    settings:\n      language: zh\n", 1), [][]string{{"modules", "entra", "settings"}}, ""},
		{"settings removed", strings.Replace(confineBase, "    settings:\n      timezone: UTC\n", "", 1), [][]string{notify}, ""},
		{"the auth block: a role", strings.Replace(confineBase, "[me@example.com]", "[me@example.com, mallory@example.com]", 1), [][]string{notify}, "auth.roles.admin"},
		{"the auth block: a session length", strings.Replace(confineBase, "idle: 8h", "idle: 999h", 1), [][]string{notify}, "auth.session.idle"},
		{"the auth block: a new key", strings.Replace(confineBase, "auth:\n", "auth:\n  auditors: [mallory@example.com]\n", 1), [][]string{notify}, "auth.auditors"},
		{"the auth block removed", strings.Replace(confineBase, "auth:\n  roles:\n    admin: [me@example.com]\n  session:\n    idle: 8h\n", "", 1), [][]string{notify}, "auth"},
		{"another module", strings.Replace(confineBase, "token: entra-sync", "token: stolen", 1), [][]string{notify}, "modules.entra.token"},
		{"the module's own token", strings.Replace(confineBase, "token: notify-read", "token: other", 1), [][]string{notify}, "modules.notify.token"},
		{"a collection", strings.Replace(confineBase, "title: Todo", "title: Done", 1), [][]string{notify}, "collections.todo.title"},
		{"a new top-level key", confineBase + "extra: 1\n", [][]string{notify}, "extra"},
		// the types editor's shape
		{"the type's own entry", strings.Replace(confineBase, "title: Hosts", "title: Machines", 1), [][]string{{"collections", "hosts"}, {"rules"}}, ""},
		{"a rule", strings.Replace(confineBase, "fields: [name]", "fields: [name, ip]", 1), [][]string{{"collections", "hosts"}, {"rules"}}, ""},
		{"another type", strings.Replace(confineBase, "title: Todo", "title: Done", 1), [][]string{{"collections", "hosts"}, {"rules"}}, "collections.todo.title"},
		{"the auth block, with the types editor", strings.Replace(confineBase, "idle: 8h", "idle: 999h", 1), [][]string{{"collections", "hosts"}, {"rules"}}, "auth.session.idle"},
	} {
		err := Confined([]byte(confineBase), []byte(c.next), c.allowed...)
		var ce *ConfinementError
		switch {
		case c.outside == "" && err != nil:
			t.Errorf("%s: refused: %v", c.name, err)
		case c.outside != "" && !errors.As(err, &ce):
			t.Errorf("%s: not refused (%v)", c.name, err)
		case c.outside != "" && ce.Path != c.outside:
			t.Errorf("%s: names %q, want %q", c.name, ce.Path, c.outside)
		}
	}
}

func TestConfinedRefusesWhatItCannotRead(t *testing.T) {
	if err := Confined([]byte(confineBase), []byte("auth: [unclosed\n"), []string{"modules", "notify", "settings"}); err == nil {
		t.Error("a file that does not parse")
	}
	if err := Confined([]byte(confineBase), []byte("- a\n- b\n"), []string{"modules", "notify", "settings"}); err == nil {
		t.Error("a file that is not a mapping")
	}
	// the auth block can never be handed out as editable
	if err := Confined([]byte(confineBase), []byte(confineBase), []string{"auth", "roles"}); err == nil {
		t.Error("auth is not an allowed path")
	}
	if err := Confined([]byte(confineBase), []byte(confineBase), []string{}); err == nil {
		t.Error("an empty path allows everything")
	}
}
