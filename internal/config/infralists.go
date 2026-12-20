package config

import (
	"os"

	"go.yaml.in/yaml/v3"
)

// FileInfraLists is what ReadInfraLists found of the two lists that make people infra administrators
// and infra auditors when /infra lives in the data repository: auth.roles.admin and auth.auditors.
type FileInfraLists struct {
	// Admin and Auditors are the entries as written. A list the file does not have is empty.
	Admin, Auditors []string
	// AdminOK and AuditorsOK say the list could be read: the file is YAML and the list is a
	// sequence of plain scalars (or absent, or empty). When false the list counts for nothing.
	AdminOK, AuditorsOK bool
}

// ReadInfraLists reads auth.roles.admin and auth.auditors of the file at path on their own, without
// loading or validating the rest of it: it is how a rackbook.yml that does not load can still say who it
// names now. It is strict about what it accepts as readable: a file that is not YAML, a missing
// file, a repeated key, an alias or merge key on the way to a list, an auth block that is not a mapping, or
// a list that is not a sequence of plain scalars make that list unreadable (AdminOK or AuditorsOK false).
func ReadInfraLists(path string) FileInfraLists {
	data, err := os.ReadFile(path)
	if err != nil {
		return FileInfraLists{}
	}
	return ParseInfraLists(data)
}

// ParseInfraLists is ReadInfraLists for bytes.
func ParseInfraLists(data []byte) FileInfraLists {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil || root.Kind != yaml.DocumentNode || len(root.Content) != 1 {
		return FileInfraLists{}
	}
	top := root.Content[0]
	if top.Kind != yaml.MappingNode {
		return FileInfraLists{}
	}
	auth, ok := lookup(top, "auth")
	if !ok {
		return FileInfraLists{}
	}
	if auth == nil { // no auth block: both lists are empty
		return FileInfraLists{AdminOK: true, AuditorsOK: true}
	}
	if auth.Kind != yaml.MappingNode {
		return FileInfraLists{}
	}
	var out FileInfraLists
	if r, ok := lookup(auth, "roles"); ok {
		switch {
		case r == nil:
			out.AdminOK = true
		case r.Kind == yaml.MappingNode:
			if a, ok := lookup(r, "admin"); ok {
				out.Admin, out.AdminOK = scalarList(a)
			}
		}
	}
	if a, ok := lookup(auth, "auditors"); ok {
		out.Auditors, out.AuditorsOK = scalarList(a)
	}
	return out
}

// lookup finds key in the mapping m. ok is false when the answer cannot be trusted: a key is
// repeated, there is a merge key or a non-scalar key, or the value is an alias. A nil node with ok
// true means the key is absent or null.
func lookup(m *yaml.Node, key string) (n *yaml.Node, ok bool) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if k := m.Content[i]; k.Kind != yaml.ScalarNode || k.Value == "<<" {
			return nil, false
		}
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value != key {
			continue
		}
		if n != nil {
			return nil, false // repeated
		}
		v := m.Content[i+1]
		if v.Kind == yaml.AliasNode {
			return nil, false
		}
		if v.Kind == yaml.ScalarNode && v.Tag == "!!null" {
			v = &yaml.Node{Kind: yaml.SequenceNode} // null: empty
		}
		n = v
	}
	return n, true
}

// scalarList reads n as a list of plain scalars; a nil node (absent key) is an empty list.
func scalarList(n *yaml.Node) ([]string, bool) {
	if n == nil {
		return nil, true
	}
	if n.Kind != yaml.SequenceNode {
		return nil, false
	}
	var out []string
	for _, e := range n.Content {
		if e.Kind != yaml.ScalarNode {
			return nil, false
		}
		out = append(out, e.Value)
	}
	return out, true
}
