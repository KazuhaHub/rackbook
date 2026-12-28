package ansiblerepo

import (
	"bytes"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/kazuhahub/rackbook/internal/secretscan"
)

// Rules are the repository conventions the checks apply. Nothing about a
// particular repository is built in: a group that does not exist switches its
// rule off.
type Rules struct {
	// ManagedGroup lists every host that must have host variables and a
	// secrets file, and every host of any group must be in it (default "managed";
	// "" = no such rule).
	ManagedGroup string
	// AgentGroup, when the inventory has it, must list exactly the hosts of
	// ManagedGroup (default "infra_agent"; "" = no such rule).
	AgentGroup string
	// SecretsFile is where a managed host's SOPS file lives, {host} replaced
	// (default "secrets/{host}.sops.yaml").
	SecretsFile string
}

// DefaultRules are the conventions of the Ansible + SOPS repository layout.
func DefaultRules() Rules {
	return Rules{ManagedGroup: "managed", AgentGroup: "infra_agent", SecretsFile: "secrets/{host}.sops.yaml"}
}

const (
	inventoryFile = "inventory/hosts.yml"
	hostVarsDir   = "inventory/host_vars"
	groupVarsDir  = "inventory/group_vars"
	featuresDir   = "features"
)

func newIssue(code, sev, file, p, msg string, kv ...string) Issue {
	i := Issue{Code: code, Severity: sev, File: file, Path: p, Message: msg}
	if len(kv) > 0 {
		i.Params = map[string]string{}
		for j := 0; j+1 < len(kv); j += 2 {
			i.Params[kv[j]] = kv[j+1]
		}
	}
	return i
}

// parseMapFile parses a YAML file that must be one document whose top level is
// a mapping, with no duplicate keys. An empty file is an empty mapping.
func parseMapFile(file string, b []byte) (*yaml.Node, []Issue) {
	_, root, iss := parseMapDoc(file, b)
	return root, iss
}

// parseMapDoc is parseMapFile with the document node, which can hold comments.
func parseMapDoc(file string, b []byte) (doc, root *yaml.Node, iss []Issue) {
	doc = &yaml.Node{}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(doc); err != nil {
		if err == io.EOF {
			return doc, nil, nil
		}
		return doc, nil, []Issue{newIssue("yaml.invalid", SevError, file, "", "not valid YAML"+yamlLine(err))}
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		return doc, nil, []Issue{newIssue("yaml.multi_document", SevError, file, "", "more than one YAML document")}
	}
	root = doc
	if root.Kind == yaml.DocumentNode && len(root.Content) == 1 {
		root = root.Content[0]
	}
	if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
		return doc, nil, nil
	}
	if root.Kind != yaml.MappingNode {
		return doc, nil, []Issue{newIssue("yaml.not_mapping", SevError, file, "", "the top level is not a mapping")}
	}
	if iss = dupKeys(file, root, ""); len(iss) > 0 {
		return doc, root, iss
	}
	return doc, root, nil
}

var yamlLineRe = regexp.MustCompile(`^yaml: (?:unmarshal errors:\n\s*)?line (\d+): `)

// yamlLine is " (line N)" for an error of the YAML parser, or "". Nothing else
// of its text is passed on: the parser quotes the file, which may hold a secret.
func yamlLine(err error) string {
	if m := yamlLineRe.FindStringSubmatch(err.Error()); m != nil {
		return " (line " + m[1] + ")"
	}
	return ""
}

func dupKeys(file string, n *yaml.Node, at string) []Issue {
	var out []Issue
	switch n.Kind {
	case yaml.MappingNode:
		seen := map[string]bool{}
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind == yaml.ScalarNode && k.Value != "<<" {
				if seen[k.Value] {
					out = append(out, newIssue("yaml.duplicate_key", SevError, file, join(at, k.Value), fmt.Sprintf("the key %q appears twice (line %d)", k.Value, k.Line), "name", k.Value))
				}
				seen[k.Value] = true
			}
			name := k.Value
			out = append(out, dupKeys(file, n.Content[i+1], join(at, name))...)
		}
	case yaml.SequenceNode, yaml.DocumentNode:
		for _, c := range n.Content {
			out = append(out, dupKeys(file, c, at)...)
		}
	}
	return out
}

func join(a, b string) string {
	if a == "" {
		return b
	}
	return a + "." + b
}

// mapGet returns the value node of key in a mapping node.
func mapGet(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func isNull(n *yaml.Node) bool { return n == nil || (n.Kind == yaml.ScalarNode && n.Tag == "!!null") }

// inventoryGroups is what the checks need from inventory/hosts.yml: the hosts
// listed directly in each group of all.children.
type inventoryGroups struct {
	order []string
	hosts map[string][]string

	// The nesting, for the checks that follow Ansible's group membership: a host
	// of a child group is a member of its parents. children maps a group to the
	// groups listed under its `children:` (top level or defined inline there);
	// direct maps any group, inline ones included, to the hosts listed directly
	// in it. hosts and order keep describing the top-level groups only.
	children map[string][]string
	direct   map[string][]groupHost
	names    []string // every group name, top level first, then inline ones
}

// groupHost is a host listed in a group, with its path in the inventory file.
type groupHost struct{ name, path string }

func (g *inventoryGroups) has(group string) bool { _, ok := g.hosts[group]; return ok }

func (g *inventoryGroups) in(group, host string) bool {
	for _, h := range g.hosts[group] {
		if h == host {
			return true
		}
	}
	return false
}

// parseInventoryShape checks the layout all.children.<group>.hosts.<host>.
func parseInventoryShape(b []byte) (*inventoryGroups, []Issue) {
	root, iss := parseMapFile(inventoryFile, b)
	if len(iss) > 0 {
		return nil, iss
	}
	bad := func(p, msg string, kv ...string) []Issue {
		return []Issue{newIssue("inventory.shape", SevError, inventoryFile, p, msg, kv...)}
	}
	all := mapGet(root, "all")
	if all == nil || all.Kind != yaml.MappingNode {
		return nil, bad("all", "the top level must be `all:` with `children:` below it")
	}
	g := &inventoryGroups{hosts: map[string][]string{}, children: map[string][]string{}, direct: map[string][]groupHost{}}
	seenName := map[string]bool{}
	addName := func(n string) {
		if !seenName[n] {
			seenName[n] = true
			g.names = append(g.names, n)
		}
	}
	var out []Issue
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value != "all" {
			out = append(out, bad(root.Content[i].Value, "only `all:` may be at the top level of the inventory")...)
		}
	}
	for i := 0; i+1 < len(all.Content); i += 2 {
		switch all.Content[i].Value {
		case "children", "hosts", "vars":
		default:
			out = append(out, bad("all."+all.Content[i].Value, "unknown key under all", "name", all.Content[i].Value)...)
		}
	}
	checkHosts := func(p string, h *yaml.Node) []string {
		if isNull(h) {
			return nil
		}
		if h.Kind != yaml.MappingNode {
			out = append(out, bad(p, "hosts must be a mapping of host names", "reason", "hosts_not_mapping")...)
			return nil
		}
		var names []string
		for j := 0; j+1 < len(h.Content); j += 2 {
			v := h.Content[j+1]
			if !isNull(v) && v.Kind != yaml.MappingNode {
				out = append(out, bad(p+"."+h.Content[j].Value, "a host entry must be empty or a mapping of variables", "host", h.Content[j].Value, "reason", "host_entry")...)
			}
			names = append(names, h.Content[j].Value)
		}
		return names
	}
	allHosts := checkHosts("all.hosts", mapGet(all, "hosts"))
	// nested records the children of a group and the hosts of the groups defined
	// inline there. Like the top level, a children or hosts entry must be a mapping
	// (or empty): Ansible would read a string as a name, which this does not follow.
	var nested func(parent string, v *yaml.Node, p string, depth int)
	nested = func(parent string, v *yaml.Node, p string, depth int) {
		ch := mapGet(v, "children")
		if isNull(ch) {
			return
		}
		if ch.Kind != yaml.MappingNode {
			out = append(out, bad(p+".children", "children must be a mapping of groups", "group", parent, "reason", "children_not_mapping")...)
			return
		}
		if depth >= maxGroupDepth {
			out = append(out, bad(p+".children", "groups are nested too deeply", "group", parent, "reason", "too_deep")...)
			return
		}
		for i := 0; i+1 < len(ch.Content); i += 2 {
			name, cv := ch.Content[i].Value, ch.Content[i+1]
			cp := p + ".children." + name
			g.children[parent] = append(g.children[parent], name)
			addName(name)
			if isNull(cv) {
				continue
			}
			if cv.Kind != yaml.MappingNode {
				out = append(out, bad(cp, "a group must be a mapping", "group", name, "reason", "group_not_mapping")...)
				continue
			}
			for _, h := range checkHosts(cp+".hosts", mapGet(cv, "hosts")) {
				g.direct[name] = append(g.direct[name], groupHost{h, cp + ".hosts." + h})
			}
			nested(name, cv, cp, depth+1)
		}
	}
	ch := mapGet(all, "children")
	if ch == nil || (ch.Kind != yaml.MappingNode && !isNull(ch)) {
		return nil, append(out, bad("all.children", "all.children must be a mapping of groups")...)
	}
	for i := 0; ch.Kind == yaml.MappingNode && i+1 < len(ch.Content); i += 2 {
		name, v := ch.Content[i].Value, ch.Content[i+1]
		p := "all.children." + name
		g.order = append(g.order, name)
		g.hosts[name] = nil
		addName(name)
		if isNull(v) {
			continue
		}
		if v.Kind != yaml.MappingNode {
			out = append(out, bad(p, "a group must be a mapping", "group", name)...)
			continue
		}
		for j := 0; j+1 < len(v.Content); j += 2 {
			switch v.Content[j].Value {
			case "hosts":
				g.hosts[name] = checkHosts(p+".hosts", v.Content[j+1])
				for _, h := range g.hosts[name] {
					g.direct[name] = append(g.direct[name], groupHost{h, p + ".hosts." + h})
				}
			case "children":
				nested(name, v, p, 0)
			case "vars":
			default:
				out = append(out, bad(p+"."+v.Content[j].Value, "unknown key in a group", "group", name, "name", v.Content[j].Value)...)
			}
		}
	}
	// hosts only in all.hosts are in Ansible's `ungrouped` group
	grouped := map[string]bool{}
	for _, hs := range g.direct {
		for _, h := range hs {
			grouped[h.name] = true
		}
	}
	for _, h := range allHosts {
		if !grouped[h] {
			g.direct["ungrouped"] = append(g.direct["ungrouped"], groupHost{h, "all.hosts." + h})
			addName("ungrouped")
		}
	}
	return g, out
}

// maxGroupDepth bounds how deep inline groups may be nested in the inventory.
const maxGroupDepth = 64

func hostVarsPath(t Tree, host string) (string, bool) {
	for _, ext := range []string{".yml", ".yaml"} {
		p := hostVarsDir + "/" + host + ext
		if _, ok := t.Read(p); ok {
			return p, true
		}
	}
	return "", false
}

func hostFileSafe(h string) bool { return hostNameRe.MatchString(h) }

// loadFeature reads and parses features/<name>/feature.yml.
func loadFeature(t Tree, name string) (*FeatureSpec, error) {
	if !ValidFeatureName(name) {
		return nil, fmt.Errorf("not a feature name")
	}
	b, ok := t.Read(featuresDir + "/" + name + "/feature.yml")
	if !ok {
		return nil, fmt.Errorf("no features/%s/feature.yml", name)
	}
	return ParseFeatureSpec(b)
}

// Validate runs every check on the tree and returns all problems it finds,
// sorted. scan may be nil (the default rules). The tree must be a treeProber
// (dirTree, overlay): the group_vars checks need to see entries List leaves out,
// and refuse a group's hosts when the tree cannot say. commitTree is not one and
// is only used to read a few files, never to validate.
func Validate(t Tree, rules Rules, scan *secretscan.Scanner) []Issue {
	var out []Issue
	invBytes, ok := t.Read(inventoryFile)
	var inv *inventoryGroups
	if !ok {
		out = append(out, newIssue("inventory.missing", SevError, inventoryFile, "", "inventory/hosts.yml does not exist"))
	} else {
		var iss []Issue
		inv, iss = parseInventoryShape(invBytes)
		out = append(out, iss...)
		if root, _ := parseMapFile(inventoryFile, invBytes); root != nil {
			out = append(out, indirectionIssues(inventoryFile, root)...)
			out = append(out, inventoryVarsIssues(inventoryFile, root)...)
		}
	}

	specs := map[string]*FeatureSpec{}
	specErr := map[string]error{}
	spec := func(name string) (*FeatureSpec, error) {
		if s, ok := specs[name]; ok || specErr[name] != nil {
			return s, specErr[name]
		}
		s, err := loadFeature(t, name)
		specs[name], specErr[name] = s, err
		return s, err
	}

	// every file Ansible loads from host_vars or group_vars, whatever its name or
	// directory form, gets the same checks; one that cannot be read is an error
	knownHosts, knownGroups := map[string]bool{}, map[string]bool{}
	if inv != nil {
		for _, hs := range inv.direct {
			for _, h := range hs {
				knownHosts[h.name] = true
			}
		}
		for _, g := range inv.names {
			knownGroups[g] = true
		}
	}
	out = append(out, nameIssues(t, inv)...)
	for _, dir := range []string{hostVarsDir, groupVarsDir} {
		known := knownGroups
		if dir == hostVarsDir {
			known = knownHosts
		}
		for _, vf := range varsFilesIn(t, dir, known) {
			file := vf.Path
			b, ok := t.Read(file)
			if vf.Unchecked || !ok {
				out = append(out, newIssue("vars.unreadable", SevError, file, "", "Ansible loads this, but it cannot be checked here (a symlink or other special file, a subdirectory, or a file over 1 MiB)"))
				continue
			}
			root, iss := parseMapFile(file, b)
			out = append(out, iss...)
			if root != nil {
				// every check runs on whatever parsed: a file that is already broken
				// elsewhere must not let the rest through unchecked
				out = append(out, indirectionIssues(file, root)...)
				if dir == hostVarsDir {
					out = append(out, hostVarsIssues(file, root)...)
				} else if file == allVarsFile {
					out = append(out, sshAdminIssues(file, root, managedPredicate(inv))...)
				} else {
					out = append(out, sshLocationIssues(file, root)...)
				}
				out = append(out, featureIssues(file, root, spec)...)
			}
			if len(iss) > 0 {
				continue
			}
			publicKeys := map[string]bool{}
			if file == allVarsFile && root != nil {
				publicKeys = sshPublicKeyPaths(root)
			}
			for _, f := range scan.ScanYAML(file, b) {
				// an SSH public key is base64 the entropy heuristic takes for a token; it is not a secret
				if f.Rule == secretscan.RuleEntropy && publicKeys[f.Path] {
					continue
				}
				sev := SevError
				if f.Tier == secretscan.TierConfirm {
					sev = SevConfirm
				}
				out = append(out, newIssue("secret.found", sev, file, strings.TrimPrefix(strings.ReplaceAll(f.Path, "/", "."), "."),
					"possible secret ("+f.Rule+"): keep secrets in the SOPS files", "rule", f.Rule))
			}
		}
	}

	if inv != nil {
		out = append(out, inventoryRuleIssues(t, inv, rules)...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Code < b.Code
	})
	return out
}

// groupNameRe is what Rackbook accepts as a group name: one that is a plain file
// name for group_vars (no path separator, no leading dot, no trailing ~).
var groupNameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,252}$`)

// nameIssues refuses what Rackbook cannot map to the files Ansible loads: host and
// group names that are not plain file names (Ansible expands ranges such as
// web[01:02], strips a :port, and would follow a / or .. out of host_vars), two
// hosts whose names make them share a file (a and a.yml), and host_vars or
// group_vars directories next to the playbook at the repository root, which
// Ansible loads for every host and group and which are not checked here.
func nameIssues(t Tree, inv *inventoryGroups) []Issue {
	var out []Issue
	if inv != nil {
		hosts := map[string]bool{}
		for _, hs := range inv.direct {
			for _, h := range hs {
				hosts[h.name] = true
				if !hostNameRe.MatchString(h.name) {
					out = append(out, newIssue("inventory.bad_host_name", SevError, inventoryFile, h.path, "host name "+h.name+" is not a plain name (letters, digits, . _ -, starting with a letter or digit): ranges, ports and path characters are not supported", "host", h.name))
				}
			}
		}
		for h := range hosts {
			for _, ext := range varsExts[1:] {
				if hosts[h+ext] {
					out = append(out, newIssue("inventory.host_name_clash", SevError, inventoryFile, "", h+ext+" and "+h+" would share host_vars/"+h+ext, "host", h+ext, "other", h))
				}
			}
		}
		for _, g := range inv.names {
			if !groupNameRe.MatchString(g) {
				out = append(out, newIssue("inventory.bad_group_name", SevError, inventoryFile, "", "group name "+g+" is not a plain name (letters, digits, . _ -, not starting with . or -)", "group", g))
			}
		}
	}
	for _, d := range []string{"host_vars", "group_vars"} {
		if hostVarsKind(t, d) != entryNone {
			out = append(out, rootVarsIssue(d, d))
		}
	}
	out = append(out, playbookVarsDirs(t)...)
	return out
}

func rootVarsIssue(p, name string) Issue {
	return newIssue("vars.root_dir", SevError, p, "", name+" next to the playbook is loaded by Ansible for every host and is not checked here; use inventory/"+name, "name", name)
}

// playbookVarsDirs finds a host_vars or group_vars directory next to any .yml or
// .yaml file outside inventory/ and roles/ at the root (a file that may be a
// playbook: Ansible loads the vars directories beside the playbook for every
// host and group). It needs a tree that can list directories.
func playbookVarsDirs(t Tree) []Issue {
	ls, ok := t.(treeLister)
	if !ok {
		return nil
	}
	var out []Issue
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		ents, ok := ls.Entries(dir)
		if !ok || depth > 16 {
			return
		}
		yml, vars := false, []string{}
		for _, e := range ents {
			switch {
			case e.Kind == entryFile && isYAMLName(e.Name):
				yml = true
			case e.Name == "host_vars" || e.Name == "group_vars":
				vars = append(vars, e.Name)
			}
		}
		if yml {
			for _, v := range vars {
				out = append(out, rootVarsIssue(dir+"/"+v, v))
			}
		}
		for _, e := range ents {
			if e.Kind == entryDir && e.Name != ".git" {
				walk(dir+"/"+e.Name, depth+1)
			}
		}
	}
	ents, ok := ls.Entries("")
	if !ok {
		return nil
	}
	for _, e := range ents {
		if e.Kind == entryDir && e.Name != ".git" && e.Name != "inventory" && e.Name != "roles" {
			walk(e.Name, 1)
		}
	}
	return out
}

func featureIssues(file string, root *yaml.Node, spec func(string) (*FeatureSpec, error)) []Issue {
	feats := mapGet(root, "features")
	if feats == nil {
		return nil
	}
	if feats.Kind != yaml.MappingNode {
		return []Issue{newIssue("feature.not_mapping", SevError, file, "features", "features must be a mapping of feature names")}
	}
	var out []Issue
	for i := 0; i+1 < len(feats.Content); i += 2 {
		name, v := feats.Content[i].Value, feats.Content[i+1]
		p := "features." + name
		fs, err := spec(name)
		if err != nil {
			out = append(out, newIssue("feature.unknown", SevError, file, p, "no usable features/"+name+"/feature.yml: "+err.Error(), "feature", name))
			continue
		}
		var settings map[string]any
		switch {
		case isNull(v):
		case v.Kind != yaml.MappingNode:
			out = append(out, newIssue("feature.settings_not_mapping", SevError, file, p, "the settings of a feature must be a mapping", "feature", name))
			continue
		default:
			if err := v.Decode(&settings); err != nil {
				out = append(out, newIssue("feature.settings_not_mapping", SevError, file, p, "the settings of a feature must be a mapping with plain values", "feature", name))
				continue
			}
		}
		for _, is := range fs.checkSettings(settings) {
			is.File = file
			is.Message = featureMessage(is)
			out = append(out, is)
		}
	}
	return out
}

func featureMessage(i Issue) string {
	f, s := i.Params["feature"], i.Params["setting"]
	switch i.Code {
	case "feature.unknown_setting":
		return fmt.Sprintf("%s: %s is not a setting of this feature", f, s)
	case "feature.secret_in_vars":
		return fmt.Sprintf("%s: %s is a secret setting; it can only come from the SOPS file", f, s)
	case "feature.bad_value":
		return fmt.Sprintf("%s: the value of %s does not fit its definition (%s: %s)", f, s, i.Params["type"], i.Params["problem"])
	case "feature.missing_required":
		return fmt.Sprintf("%s: %s is required", f, s)
	}
	return i.Code
}

func inventoryRuleIssues(t Tree, inv *inventoryGroups, rules Rules) []Issue {
	var out []Issue
	// The per-host switch of the remote console is a map in group_vars/all.yml,
	// never a group: a host must not join a group whose variables switch it on.
	// Hosts of a child group are members of its parents and get their group_vars,
	// so the check follows `children:` down (cycles are cut by the visited set).
	for _, g := range inv.names {
		if len(inv.direct[g]) == 0 && len(inv.children[g]) == 0 || !switchKeyIn(t, g) {
			continue
		}
		seen := map[string]bool{g: true}
		queue := []string{g}
		for len(queue) > 0 {
			d := queue[0]
			queue = queue[1:]
			for _, m := range inv.direct[d] {
				msg := fmt.Sprintf("%s is in %s, whose group_vars set infra_agent_*, infra_console* or infra_ssh_* variables; a host does not join such a group here", m.name, g)
				if d != g {
					msg = fmt.Sprintf("%s is in %s, a child of %s, whose group_vars set infra_agent_*, infra_console* or infra_ssh_* variables; a host does not join such a group here", m.name, d, g)
				}
				out = append(out, newIssue("inventory.switch_group", SevError, inventoryFile, m.path, msg, "host", m.name, "group", g, "in", d))
			}
			for _, c := range inv.children[d] {
				if !seen[c] {
					seen[c] = true
					queue = append(queue, c)
				}
			}
		}
	}
	managed := rules.ManagedGroup
	if managed != "" && inv.has(managed) {
		// every host of every group is managed
		for _, g := range inv.order {
			if g == managed {
				continue
			}
			for _, h := range inv.hosts[g] {
				if !inv.in(managed, h) {
					out = append(out, newIssue("inventory.not_managed", SevError, inventoryFile, "all.children."+g+".hosts."+h,
						fmt.Sprintf("%s is in %s but not in %s", h, g, managed), "host", h, "group", g, "managed", managed))
				}
			}
		}
		// every managed host has variables and a SOPS file
		for _, h := range inv.hosts[managed] {
			if !hostFileSafe(h) {
				continue
			}
			if _, ok := hostVarsPath(t, h); !ok && len(hostVarsForms(t, h)) == 0 {
				out = append(out, newIssue("inventory.no_host_vars", SevError, hostVarsDir+"/"+h+".yml", "", "managed host "+h+" has no host_vars file", "host", h))
			}
			if rules.SecretsFile != "" {
				sp := strings.ReplaceAll(rules.SecretsFile, "{host}", h)
				if _, ok := t.Read(sp); !ok {
					out = append(out, newIssue("inventory.no_secrets", SevError, sp, "", "managed host "+h+" has no "+path.Base(sp), "host", h))
				}
			}
		}
	}
	if a := rules.AgentGroup; a != "" && managed != "" && inv.has(a) && inv.has(managed) {
		for _, h := range inv.hosts[managed] {
			if !inv.in(a, h) {
				out = append(out, newIssue("inventory.agent_missing", SevError, inventoryFile, "all.children."+a, fmt.Sprintf("%s is managed but not in %s", h, a), "host", h, "group", a))
			}
		}
		for _, h := range inv.hosts[a] {
			if !inv.in(managed, h) {
				out = append(out, newIssue("inventory.agent_extra", SevError, inventoryFile, "all.children."+a+".hosts."+h, fmt.Sprintf("%s is in %s but not managed", h, a), "host", h, "group", a))
			}
		}
	}
	return out
}

// newIssues splits the issues of the edited tree: those the unedited tree did
// not have keep their severity; those it already had become warnings (an edit
// is not blocked by an old problem somewhere else).
func newIssues(before, after []Issue) []Issue {
	had := map[string]bool{}
	for _, i := range before {
		had[i.key()] = true
	}
	out := make([]Issue, 0, len(after))
	for _, i := range after {
		if had[i.key()] {
			i.Severity = SevWarning
		}
		out = append(out, i)
	}
	return out
}

// blocking returns the issues that stop a commit; confirmed lets the
// confirm-tier ones through.
func blocking(issues []Issue, confirmed bool) []Issue {
	var out []Issue
	for _, i := range issues {
		if i.Severity == SevError || (i.Severity == SevConfirm && !confirmed) {
			out = append(out, i)
		}
	}
	return out
}

// indirectionIssues refuses anchors, aliases, merge keys (`<<`) and explicit
// tags: they let a value reach a place the other checks do not look at (a merged
// mapping hides settings from the feature and template checks).
// coreTags are the tags yaml.v3 resolves for plain YAML data (YAML 1.2 core schema plus merge, refused separately).
var coreTags = map[string]bool{"!!str": true, "!!int": true, "!!bool": true, "!!null": true, "!!float": true,
	"!!map": true, "!!seq": true, "!!merge": true, "!!timestamp": true, "": true}

func indirectionIssues(file string, root *yaml.Node) []Issue {
	var out []Issue
	var walk func(n *yaml.Node, at string)
	walk = func(n *yaml.Node, at string) {
		switch {
		case n.Kind == yaml.AliasNode:
			out = append(out, newIssue("yaml.anchor", SevError, file, at, "aliases, anchors and merge keys are not allowed in files edited here"))
			return
		case n.Anchor != "":
			out = append(out, newIssue("yaml.anchor", SevError, file, at, "aliases, anchors and merge keys are not allowed in files edited here"))
		}
		// Any tag written in the file is refused (TaggedStyle), and any resolved tag outside the core schema too
		// (!unsafe, !vault, !!python/..., full URIs, %TAG shorthands).
		if n.Style&yaml.TaggedStyle != 0 || !coreTags[n.ShortTag()] {
			out = append(out, newIssue("yaml.tag", SevError, file, at, "explicit YAML tags are not allowed in files edited here", "name", n.Tag))
		}
		if n.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(n.Content); i += 2 {
				k := n.Content[i]
				if k.Kind == yaml.ScalarNode && k.Value == "<<" {
					out = append(out, newIssue("yaml.anchor", SevError, file, join(at, "<<"), "aliases, anchors and merge keys are not allowed in files edited here"))
					continue
				}
				walk(k, at)
				walk(n.Content[i+1], join(at, k.Value))
			}
			return
		}
		for _, c := range n.Content {
			walk(c, at)
		}
	}
	walk(root, "")
	return out
}

func hasTemplate(s string) bool {
	return strings.Contains(s, "{{") || strings.Contains(s, "{%") || strings.Contains(s, "{#")
}

// infraKey says whether a variable name belongs to the agent, the remote
// console, the hub or the admin SSH keys (infra_hub_release is the one a host
// may set: it pins a release).
func infraKey(lk string) bool {
	return strings.HasPrefix(lk, "infra_agent_") || strings.HasPrefix(lk, "infra_console") ||
		strings.HasPrefix(lk, "infra_ssh_") ||
		(strings.HasPrefix(lk, "infra_hub_") && lk != "infra_hub_release")
}

// hostVarsIssues applies what only a host's own variables must satisfy: no
// templating anywhere (a key or a value, any depth, block scalars included: the
// target runs Ansible as root and would evaluate it) and no ansible_* connection,
// privilege or interpreter variables, and no infra_agent_*, infra_console* or
// infra_hub_* (other than infra_hub_release) and infra_ssh_* variables, at the top level.
func hostVarsIssues(file string, root *yaml.Node) []Issue {
	return varsIssuesAt(file, root, "")
}

// varsIssuesAt is hostVarsIssues for a mapping of variables found at path
// prefix (a vars: block or a host entry of the inventory).
func varsIssuesAt(file string, root *yaml.Node, prefix string) []Issue {
	var out []Issue
	if root.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(root.Content); i += 2 {
			k := root.Content[i].Value
			lk := strings.ToLower(k)
			if strings.HasPrefix(lk, "ansible_") {
				out = append(out, newIssue("vars.ansible_key", SevError, file, join(prefix, k), "ansible_* variables (connection, privilege, interpreter) are not edited here", "name", k))
			}
			if strings.HasPrefix(lk, "infra_ssh_") {
				// the admin SSH keys have their own editor, which is the only place that writes them (group_vars/all.yml)
				out = append(out, newIssue("vars.infra_key", SevError, file, join(prefix, k), k+": infra_ssh_* variables (the admin SSH keys) are set on the SSH admin keys page (/infra/ssh-keys), in inventory/group_vars/all.yml, not edited here", "name", k))
			} else if infraKey(lk) {
				out = append(out, newIssue("vars.infra_key", SevError, file, join(prefix, k), "infra_agent_*, infra_console* and infra_hub_* variables (the agent, the remote console and the hub) are set by a PR in group_vars, not edited here", "name", k))
			}
		}
	}
	var walk func(n *yaml.Node, at string)
	walk = func(n *yaml.Node, at string) {
		if n.Kind == yaml.ScalarNode && hasTemplate(n.Value) {
			out = append(out, newIssue("vars.template", SevError, file, at, "templating ({{, {% or {#) is not allowed in host variables edited here"))
			return
		}
		if n.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(n.Content); i += 2 {
				k := n.Content[i]
				if hasTemplate(k.Value) {
					out = append(out, newIssue("vars.template", SevError, file, join(at, "(key)"), "templating ({{, {% or {#) is not allowed in host variables edited here"))
				}
				walk(n.Content[i+1], join(at, k.Value))
			}
			return
		}
		for _, c := range n.Content {
			walk(c, at)
		}
	}
	walk(root, prefix)
	return out
}

// inventoryVarsIssues applies the host variable checks to every variable the
// inventory carries: all.vars, the vars of every group at any depth, and the
// mapping of every host entry (all.hosts and the hosts of every group).
func inventoryVarsIssues(file string, root *yaml.Node) []Issue {
	var out []Issue
	hosts := func(h *yaml.Node, p string) {
		if h == nil || h.Kind != yaml.MappingNode {
			return
		}
		for j := 0; j+1 < len(h.Content); j += 2 {
			if v := h.Content[j+1]; !isNull(v) && v.Kind == yaml.MappingNode {
				out = append(out, varsIssuesAt(file, v, join(p, h.Content[j].Value))...)
			}
		}
	}
	var group func(g *yaml.Node, p string)
	group = func(g *yaml.Node, p string) {
		if g == nil || g.Kind != yaml.MappingNode {
			return
		}
		if v := mapGet(g, "vars"); v != nil && !isNull(v) {
			out = append(out, varsIssuesAt(file, v, p+".vars")...)
		}
		hosts(mapGet(g, "hosts"), p+".hosts")
		if ch := mapGet(g, "children"); ch != nil && ch.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(ch.Content); i += 2 {
				group(ch.Content[i+1], p+".children."+ch.Content[i].Value)
			}
		}
	}
	group(mapGet(root, "all"), "all")
	return out
}

// ansibleVarsFileName says whether Ansible's host_group_vars plugin loads a file
// found inside a group_vars/<group>/ directory: no name starting with a dot, none
// ending in "~", and an extension that is .yml, .yaml, .json or none at all.
func ansibleVarsFileName(n string) bool {
	if n == "" || strings.HasPrefix(n, ".") || strings.HasSuffix(n, "~") {
		return false
	}
	switch path.Ext(n) {
	case "", ".yml", ".yaml", ".json":
		return true
	}
	return false
}

// switchKeyIn reports whether a group's own group_vars (a file or a directory
// of files named after the group) define a top-level infra_console*, infra_agent_* or infra_ssh_* variable.
// What cannot be read as a plain mapping counts as a switch: a file that does not
// parse, is not a mapping, is a vault (Ansible may decrypt it), or merges keys with
// `<<`; and so does a subdirectory or a symlink inside the group's directory, which
// Ansible loads recursively and this check cannot list.
func switchKeyIn(t Tree, group string) bool {
	if group == "" || strings.ContainsAny(group, "/\\") || group == "." || group == ".." {
		return false
	}
	// Ansible loads only the first of these that exists; every one is read here, which
	// is the safe side.
	var files []string
	for _, ext := range []string{"", ".yml", ".yaml", ".json"} {
		files = append(files, groupVarsDir+"/"+group+ext)
	}
	dir := groupVarsDir + "/" + group
	// A tree that cannot tell what is not a regular file is not trusted (fail closed).
	pr, ok := t.(treeProber)
	if !ok || pr.HasOddEntries(dir) {
		return true
	}
	// Ansible follows a symlink here and loads a directory named like a file (the
	// bare name as a directory is the directory form, read below).
	for i, f := range files {
		if k := pr.Kind(f); k == entryOther || (k == entryDir && i > 0) {
			return true
		}
	}
	for _, n := range t.List(dir) {
		if ansibleVarsFileName(n) {
			files = append(files, dir+"/"+n)
		}
	}
	for _, f := range files {
		b, ok := t.Read(f)
		if !ok {
			// a file that exists but cannot be read here (over the size limit, outside
			// the clone) is still loaded by Ansible
			if pr.Kind(f) == entryFile {
				return true
			}
			continue
		}
		if bytes.HasPrefix(bytes.TrimLeft(b, " \t\r\n"), []byte("$ANSIBLE_VAULT;")) {
			return true
		}
		root, iss := parseMapFile(f, b)
		if root == nil {
			if len(iss) > 0 {
				return true
			}
			continue // empty
		}
		if root.Kind != yaml.MappingNode {
			return true
		}
		for i := 0; i+1 < len(root.Content); i += 2 {
			lk := strings.ToLower(root.Content[i].Value)
			if lk == "<<" || strings.HasPrefix(lk, "infra_console") || strings.HasPrefix(lk, "infra_agent_") || strings.HasPrefix(lk, "infra_ssh_") {
				return true
			}
		}
	}
	return false
}
