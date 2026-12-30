package signinedit

import (
	"fmt"
	"slices"

	"go.yaml.in/yaml/v3"

	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/yamledit"
)

// The console's switch "commit admins' MCP changes directly" is one entry of auth.mcp.direct_push,
// {roles: [admin], collections: ["*"]}. The switch is on when the list has that entry. Every other entry was written by
// hand: the console lists it and never changes it.

const (
	pathAdminsDirect = "mcp.admins_direct" // the switch, as the settings name it
	pathDirectPush   = "auth.mcp.direct_push"
)

// adminsDirectEntry says d is exactly the entry of the switch.
func adminsDirectEntry(d config.DirectPush) bool {
	return len(d.Users) == 0 && slices.Equal(d.Roles, []string{"admin"}) && slices.Equal(d.Collections, []string{"*"})
}

// DirectPush is an entry of auth.mcp.direct_push as the page lists it.
type DirectPush struct {
	Users       []string `json:"users"`
	Roles       []string `json:"roles"`
	Collections []string `json:"collections"`
}

// OtherDirectPush lists the entries of auth.mcp.direct_push that are not the switch's: they apply whether it is on or off.
func OtherDirectPush(cfg *config.Config) []DirectPush {
	out := []DirectPush{}
	for _, d := range cfg.Auth.MCP.DirectPush {
		if !adminsDirectEntry(d) {
			out = append(out, DirectPush{Users: nonNil(d.Users), Roles: nonNil(d.Roles), Collections: nonNil(d.Collections)})
		}
	}
	return out
}

// keyComment is the comment on the line of the direct_push key: `direct_push: # nobody`.
func keyComment(doc *yamledit.Doc) string {
	if m, ok := doc.Lookup("auth.mcp"); ok {
		for i := 0; i+1 < len(m.Content); i += 2 {
			if m.Content[i].Value == "direct_push" {
				return m.Content[i].LineComment
			}
		}
	}
	return ""
}

// setAdminsDirect adds the entry of the switch to auth.mcp.direct_push, or removes it. The other entries and the
// comments stay as they are; the key goes when the switch's entry was all it held. A layout that cannot be edited so
// is yamledit.ErrUnsupported.
func setAdminsDirect(src []byte, on bool) ([]byte, error) {
	doc, err := yamledit.Parse(src)
	if err != nil {
		return nil, err
	}
	entry := yamledit.Flow{Keys: []string{"roles", "collections"}, Values: map[string]any{"roles": []string{"admin"}, "collections": []string{"*"}}}
	n, ok := doc.Lookup(pathDirectPush)
	if !ok || (n.Kind == yaml.ScalarNode && n.Tag == "!!null") || (n.Kind == yaml.SequenceNode && len(n.Content) == 0) {
		if !on {
			return src, nil
		}
		if ok && (n.LineComment != "" || keyComment(doc) != "") {
			return nil, fmt.Errorf("%w: %s has a comment on its line", yamledit.ErrUnsupported, pathDirectPush)
		}
		return yamledit.SetEntry(src, "auth", "mcp", []yamledit.EntryChange{{Key: "direct_push", Value: []any{entry}}}, nil)
	}
	if n.Kind != yaml.SequenceNode || n.Style&yaml.FlowStyle != 0 {
		return nil, fmt.Errorf("%w: %s is not a block list; edit it by hand", yamledit.ErrUnsupported, pathDirectPush)
	}
	var ours []int
	for i, item := range n.Content {
		var d config.DirectPush
		if err := item.Decode(&d); err != nil {
			return nil, err
		}
		if adminsDirectEntry(d) {
			ours = append(ours, i)
		}
	}
	switch {
	case on && len(ours) == 0:
		return yamledit.AddItem(src, pathDirectPush, entry.String(), entry)
	case on:
		return src, nil
	case len(ours) == len(n.Content):
		return yamledit.RemoveKey(src, "auth.mcp", "direct_push")
	}
	out := src
	for i := len(ours) - 1; i >= 0; i-- {
		if out, err = yamledit.RemoveItem(out, pathDirectPush, ours[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}
