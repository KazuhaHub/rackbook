package edit

import (
	"fmt"
	"reflect"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// ConfinementError says a change to rackbook.yml reaches outside the part its editor owns. The editors of module settings and of
// data types rewrite rackbook.yml in place; neither may touch the auth block (roles, auditors, sign-in providers, local accounts,
// session lengths: what decides who may do what) or any other part of the file. It is reported as a refusal.
type ConfinementError struct {
	// Path is the first place, in the dotted form of the file, that differs outside what the editor may change.
	Path string
}

func (e *ConfinementError) Error() string {
	return fmt.Sprintf("this change would also alter %s in rackbook.yml, which this editor does not own; nothing was written", e.Path)
}

// Confined checks that next differs from prev, read as YAML data (comments and layout do not count), only inside the given
// subtrees. Each allowed entry is a path of keys from the top of the file, for example {"modules", "mail", "settings"} or
// {"collections", "hosts"}; a change anywhere below one is allowed, including adding or removing the key itself. Any other
// difference, and the auth block above all, is a *ConfinementError. Text that is not a YAML mapping at the top is refused too.
func Confined(prev, next []byte, allowed ...[]string) error {
	var a, b any
	if err := yaml.Unmarshal(prev, &a); err != nil {
		return fmt.Errorf("rackbook.yml does not parse: %w", err)
	}
	if err := yaml.Unmarshal(next, &b); err != nil {
		return fmt.Errorf("the new rackbook.yml does not parse: %w", err)
	}
	am, ok1 := a.(map[string]any)
	bm, ok2 := b.(map[string]any)
	if !ok1 || !ok2 {
		return &ConfinementError{Path: "(the top of the file)"}
	}
	for _, p := range allowed {
		if len(p) == 0 || p[0] == "auth" {
			return fmt.Errorf("edit.Confined: %v is not an allowed path", p)
		}
		drop(am, p)
		drop(bm, p)
	}
	if p, same := firstDifference(am, bm, nil); !same {
		return &ConfinementError{Path: strings.Join(p, ".")}
	}
	return nil
}

// drop removes the value at path from m, where the parents exist.
func drop(m map[string]any, path []string) {
	for i, k := range path {
		if i == len(path)-1 {
			delete(m, k)
			return
		}
		next, ok := m[k].(map[string]any)
		if !ok {
			return
		}
		m = next
	}
}

// firstDifference walks two decoded trees and returns the path of the first difference, in key order.
func firstDifference(a, b any, at []string) ([]string, bool) {
	am, ok1 := a.(map[string]any)
	bm, ok2 := b.(map[string]any)
	if ok1 && ok2 {
		keys := map[string]bool{}
		for k := range am {
			keys[k] = true
		}
		for k := range bm {
			keys[k] = true
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			av, aok := am[k]
			bv, bok := bm[k]
			if aok != bok {
				return append(append([]string{}, at...), k), false
			}
			if p, same := firstDifference(av, bv, append(append([]string{}, at...), k)); !same {
				return p, false
			}
		}
		return nil, true
	}
	if reflect.DeepEqual(a, b) {
		return nil, true
	}
	return at, false
}
