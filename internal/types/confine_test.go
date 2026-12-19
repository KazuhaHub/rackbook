package types

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/edit"
)

// The editor owns the entries of the types it changes and the rules list. A plan whose rackbook.yml also changes the auth block, or
// another type, is refused before anything is written, whatever produced it.
func TestApplyNeverTouchesAnythingButTheTypesEntryAndRules(t *testing.T) {
	cfg, _ := setup(t)
	rel := configRel(cfg)
	src, err := os.ReadFile(cfg.Path)
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Op: OpUpdate, Name: "todo"}
	// an unchanged file passes
	if err := confineConfig(cfg, req, &Plan{files: map[string][]byte{rel: src}}); err != nil {
		t.Fatalf("an unchanged file: %v", err)
	}
	for name, bad := range map[string]string{
		"an auth block": string(src) + "\nauth:\n  roles:\n    admin: [intruder@example.com]\n",
		"a new key":     string(src) + "\nextra: 1\n",
	} {
		err := confineConfig(cfg, req, &Plan{files: map[string][]byte{rel: []byte(bad)}})
		var ce *edit.ConfinementError
		if !errors.As(err, &ce) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// a plan with no rackbook.yml in it has nothing to check
	if err := confineConfig(cfg, req, &Plan{files: map[string][]byte{"todo.json": []byte("{}")}}); err != nil {
		t.Fatal(err)
	}
}

// Of the rules list, a type change may touch only the rules the type owns: the other types' rules and the same_set rules stay as
// they were, and a name in the body that is not the one asked for reaches another type's entry only if it is a real rename.
func TestConfineLeavesOtherRulesAndTypesAlone(t *testing.T) {
	cfg, _ := setup(t)
	rel := configRel(cfg)
	src, err := os.ReadFile(cfg.Path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	req := Request{Op: OpUpdate, Name: "services"}
	try := func(req Request, next string) error {
		return confineConfig(cfg, req, &Plan{files: map[string][]byte{rel: []byte(next)}})
	}
	swap := func(from, to string) string {
		t.Helper()
		if !strings.Contains(text, from) {
			t.Fatalf("the fixture has no %q", from)
		}
		return strings.Replace(text, from, to, 1)
	}
	// the type's own rule may change or go
	for name, next := range map[string]string{
		"its rule changed": swap("{from: services.device, to: devices.name, allow: [all]}", "{from: services.device, to: devices.name}"),
		"its rule removed": swap("  - ref: {from: services.device, to: devices.name, allow: [all]}\n", ""),
	} {
		if err := try(req, next); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// another type's rule, a same_set rule and a new rule of another type may not
	for name, next := range map[string]string{
		"another type's rule changed": swap("{from: addresses.device, to: devices.name}", "{from: addresses.device, to: services.name}"),
		"another type's rule removed": swap("  - ref: {from: addresses.device, to: devices.name}\n", ""),
		"a same_set rule changed":     swap("take: keys", "take: values"),
		"a rule added for another":    swap("  - ref: {from: addresses.device, to: devices.name}\n", "  - ref: {from: addresses.device, to: devices.name}\n  - ref: {from: addresses.owner, to: devices.name}\n"),
	} {
		var ce *edit.ConfinementError
		if err := try(req, next); !errors.As(err, &ce) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// a name that is another existing type's is refused whatever the file says
	other := Request{Op: OpUpdate, Name: "services", Type: &Type{Name: "devices"}}
	var ce *edit.ConfinementError
	if err := try(other, text); !errors.As(err, &ce) || ce.Path != "collections.devices" {
		t.Errorf("another existing type's name: %v", err)
	}
	// a rename to a key that does not exist yet may move the entry
	rename := Request{Op: OpUpdate, Name: "services", Type: &Type{Name: "services2"}}
	if err := try(rename, text); err != nil {
		t.Errorf("a rename to a new key: %v", err)
	}
}
