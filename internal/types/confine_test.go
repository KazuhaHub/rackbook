package types

import (
	"errors"
	"os"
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
