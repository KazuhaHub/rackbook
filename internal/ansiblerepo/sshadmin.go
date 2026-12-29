package ansiblerepo

// The administrator SSH keys of the fleet: infra_ssh_admin_keys and
// infra_ssh_admin_hosts, which the infra repository's role roles/ssh_admin_keys
// writes into a managed block of root's authorized_keys. Both variables live in
// inventory/group_vars/all.yml and nowhere else (the role asserts this).
//
// This file holds what Rackbook does with them: the checks (the same rules as the
// role), reading the list for the editor, and the edit that replaces the two
// variables and nothing else in the file. The editors stay out of every other
// place: validate.go refuses infra_ssh_* in host_vars, hosts.yml and group_vars
// files other than all.yml, and all.yml is writable only through SSHAdminEdit.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/ssh"

	"github.com/kazuhahub/rackbook/internal/auth"
)

const (
	allVarsFile = groupVarsDir + "/all.yml"
	// the one file the role reads the list from (it asserts that nothing else sets it)
	sshKeysVar  = "infra_ssh_admin_keys"
	sshHostsVar = "infra_ssh_admin_hosts"
)

// SSHAdminKey is one entry of infra_ssh_admin_keys.
type SSHAdminKey struct {
	Name    string   `json:"name"`
	Key     string   `json:"key"`
	Options []string `json:"options,omitempty"`
	From    string   `json:"from,omitempty"`
}

// The rules below mirror validate() in roles/ssh_admin_keys/filter_plugins/ssh_admin_keys.py of the
// infra repository and section 1 of its docs/ssh-admin-keys.md. When one changes there, change it here.
var (
	sshKeyTypes = []string{"ssh-ed25519", "sk-ssh-ed25519@openssh.com", "ecdsa-sha2-nistp256", "sk-ecdsa-sha2-nistp256@openssh.com"}
	sshSKTypes  = []string{"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"}
	sshOptions  = []string{"no-touch-required", "verify-required"}
	sshEntryKey = []string{"name", "key", "options", "from"}

	sshNameRe = regexp.MustCompile(`\A[a-z0-9][a-z0-9-]{0,63}\z`)
	// exactly `type base64 [comment]` on one line: no options, no newline, no control characters in the comment
	sshKeyRe = regexp.MustCompile(`\A(ssh-ed25519|sk-ssh-ed25519@openssh\.com|ecdsa-sha2-nistp256|sk-ecdsa-sha2-nistp256@openssh\.com) ([A-Za-z0-9+/]+={0,2})(?: ([^\x00-\x1f\x7f]*))?\z`)
	octet    = `(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])`
	sshV4Re  = regexp.MustCompile(`\A` + octet + `(?:\.` + octet + `){3}(?:/(?:3[0-2]|[12]?[0-9]))?\z`)
	// the role's pattern also needs a ':' before any '/'; RE2 has no lookahead, so that is checked in fromItemOK
	sshV6Re = regexp.MustCompile(`\A[0-9A-Fa-f:.]{2,45}(?:/(?:12[0-8]|1[01][0-9]|[1-9]?[0-9]))?\z`)
)

func inList(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// sshKeyID is (type, base64) of a key line, or false when it is not a plain `type base64 [comment]` line.
func sshKeyID(v any) (typ, b64 string, ok bool) {
	s, isStr := v.(string)
	if !isStr {
		return "", "", false
	}
	m := sshKeyRe.FindStringSubmatch(s)
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

// fromItemOK: one item of `from` is an IPv4 or IPv6 address or CIDR (no host names, wildcards or !).
func fromItemOK(it string) bool {
	if sshV4Re.MatchString(it) {
		return true
	}
	addr, _, _ := strings.Cut(it, "/")
	return strings.Contains(addr, ":") && sshV6Re.MatchString(it)
}

// fromItemProblem is the strict parse the role does with ipaddress.ip_network(strict=True): "" when fine, else a code
// (not_network, host_bits, not_address) and the words for it.
func fromItemProblem(it string) (code, why string) {
	if strings.Contains(it, "/") {
		p, err := netip.ParsePrefix(it)
		if err != nil {
			return "not_network", "is not a network"
		}
		if p != p.Masked() {
			return "host_bits", "has host bits set"
		}
		return "", ""
	}
	if _, err := netip.ParseAddr(it); err != nil {
		return "not_address", "is not an address"
	}
	return "", ""
}

// asMap reads a decoded YAML mapping with string (or stringable) keys.
func asMap(v any) (map[string]any, bool) {
	switch m := v.(type) {
	case map[string]any:
		return m, true
	case map[any]any:
		out := make(map[string]any, len(m))
		for k, x := range m {
			out[fmt.Sprint(k)] = x
		}
		return out, true
	}
	return nil, false
}

// ValidateSSHAdmin checks the decoded values of infra_ssh_admin_keys and infra_ssh_admin_hosts. A variable that is not set
// is passed as nil with its present flag false (the role then uses an empty list). managed says whether a host is in the
// managed group; nil switches that check off. file is only put on the issues.
func ValidateSSHAdmin(file string, keys any, keysPresent bool, hosts any, hostsPresent bool, managed func(string) bool) []Issue {
	var out []Issue
	add := func(code, path, msg string, kv ...string) {
		out = append(out, newIssue(code, SevError, file, path, msg, kv...))
	}
	if !keysPresent {
		keys = []any{}
	}
	if !hostsPresent {
		hosts = []any{}
	}
	list, ok := keys.([]any)
	if !ok {
		add("ssh.list_type", sshKeysVar, "infra_ssh_admin_keys must be a list")
	} else {
		if len(list) == 0 {
			add("ssh.empty", sshKeysVar, "infra_ssh_admin_keys is empty: at least one key is required (an empty list would lock everyone out once the manual keys are gone)")
		}
		names := map[string]bool{}
		seen := map[[2]string]string{}
		for i, ev := range list {
			label := "entry " + strconv.Itoa(i+1)
			at := sshKeysVar + "." + strconv.Itoa(i)
			p := func(kv ...string) []string { return append([]string{"entry", strconv.Itoa(i + 1)}, kv...) }
			e, isMap := asMap(ev)
			if !isMap {
				add("ssh.entry_type", at, label+": must be a mapping with name and key", p()...)
				continue
			}
			name, nameIsStr := e["name"].(string)
			if nameIsStr && name != "" {
				label += " (" + name + ")"
			}
			np := func(kv ...string) []string {
				if nameIsStr && name != "" {
					return p(append([]string{"name", name}, kv...)...)
				}
				return p(kv...)
			}
			var extra []string
			for k := range e {
				if !inList(sshEntryKey, k) {
					extra = append(extra, k)
				}
			}
			sort.Strings(extra)
			if len(extra) > 0 {
				add("ssh.unknown_field", at, label+": unknown field(s) "+strings.Join(extra, ", ")+" (allowed: name, key, options, from)", np("fields", strings.Join(extra, ", "))...)
			}
			switch {
			case !nameIsStr || !sshNameRe.MatchString(name):
				add("ssh.name", at+".name", label+": name must match [a-z0-9][a-z0-9-]{0,63}", np()...)
			case names[name]:
				add("ssh.name_dup", at+".name", label+": name is used twice", np()...)
			default:
				names[name] = true
			}
			typ, b64, kidOK := sshKeyID(e["key"])
			switch {
			case !kidOK:
				add("ssh.key_format", at+".key", label+": key must be exactly one line `<type> <base64> [comment]` with type one of "+strings.Join(sshKeyTypes, ", ")+" (no options, no newline, no RSA)", np()...)
			default:
				id := [2]string{typ, b64}
				if other, dup := seen[id]; dup {
					add("ssh.key_dup", at+".key", label+": same key as "+other, np("other", other)...)
				} else {
					seen[id] = label
				}
				// the role decodes the key with ssh-keygen -l as well
				if _, err := parseSSHBlob(typ, b64); err != nil {
					add("ssh.key_decode", at+".key", label+": the key does not decode as a public key of its type", np()...)
				}
			}
			if ov, has := e["options"]; has {
				opts := []string{}
				listOK := true
				switch t := ov.(type) {
				case nil:
				case []any:
					for _, o := range t {
						s, isStr := o.(string)
						if !isStr {
							listOK = false
							break
						}
						opts = append(opts, s)
					}
				default:
					listOK = false
				}
				if !listOK {
					add("ssh.options_type", at+".options", label+": options must be a list", np()...)
				} else {
					var bad []string
					for _, o := range opts {
						if !inList(sshOptions, o) && !inList(bad, o) {
							bad = append(bad, o)
						}
					}
					sort.Strings(bad)
					if len(bad) > 0 {
						add("ssh.options_bad", at+".options", label+": option(s) "+strings.Join(bad, ", ")+" not allowed (only "+strings.Join(sshOptions, ", ")+")", np("options", strings.Join(bad, ", "))...)
					}
					uniq := map[string]bool{}
					for _, o := range opts {
						uniq[o] = true
					}
					if len(uniq) != len(opts) {
						add("ssh.options_dup", at+".options", label+": options listed twice", np()...)
					}
					if len(opts) > 0 && kidOK && !inList(sshSKTypes, typ) {
						add("ssh.options_not_sk", at+".options", label+": options are only for sk- keys", np()...)
					}
				}
			}
			if fv, has := e["from"]; has {
				f, isStr := fv.(string)
				formatOK := isStr
				var items []string
				if isStr {
					items = strings.Split(f, ",")
					for _, it := range items {
						if !fromItemOK(it) {
							formatOK = false
						}
					}
				}
				if !formatOK {
					add("ssh.from_format", at+".from", label+": from must be comma-separated IPv4/IPv6 addresses or CIDRs only (no host names, wildcards or !)", np()...)
				} else {
					for _, it := range items {
						if code, why := fromItemProblem(it); code != "" {
							add("ssh.from_item", at+".from", label+": from item "+it+": "+why, np("item", it, "reason", code)...)
						}
					}
				}
			}
		}
	}
	hl, ok := hosts.([]any)
	var hostNames []string
	if ok {
		for _, h := range hl {
			s, isStr := h.(string)
			if !isStr {
				ok = false
				break
			}
			hostNames = append(hostNames, s)
		}
	}
	if !ok {
		add("ssh.hosts_type", sshHostsVar, "infra_ssh_admin_hosts must be a list of host names")
		return out
	}
	seenHost := map[string]bool{}
	dup := false
	for _, h := range hostNames {
		dup = dup || seenHost[h]
		seenHost[h] = true
	}
	if dup {
		add("ssh.hosts_dup", sshHostsVar, "infra_ssh_admin_hosts: a host is listed twice")
	}
	for i, h := range hostNames {
		if managed != nil && !managed(h) {
			add("ssh.host_unmanaged", sshHostsVar+"."+strconv.Itoa(i), "infra_ssh_admin_hosts: "+h+" is not in the managed group", "host", h)
		}
	}
	return out
}

// parseSSHBlob decodes the base64 part of an authorized_keys line and checks it is a public key of the stated type.
func parseSSHBlob(typ, b64 string) (ssh.PublicKey, error) {
	// Strict: unused bits must be zero, or one key could be written several ways with one fingerprint and slip past the
	// duplicate check, which compares the text
	blob, err := base64.StdEncoding.Strict().DecodeString(b64)
	if err != nil {
		return nil, err
	}
	pub, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return nil, err
	}
	if pub.Type() != typ {
		return nil, fmt.Errorf("the key is a %s, not a %s", pub.Type(), typ)
	}
	return pub, nil
}

// ValidSSHKeyName says whether name may name an entry of infra_ssh_admin_keys.
func ValidSSHKeyName(name string) bool { return sshNameRe.MatchString(name) }

// SSHKeyInfo is what a key line says about itself.
type SSHKeyInfo struct {
	// Key is the line as it is stored: `<type> <base64> [comment]`, single spaces.
	Key         string `json:"key"`
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"` // SHA256:..., as ssh-keygen -l prints it
	Comment     string `json:"comment,omitempty"`
}

// InspectSSHKey reads a pasted public key line (the text of an id_*.pub file). It returns the issue to show when the
// line is not one the role accepts.
func InspectSSHKey(line string) (*SSHKeyInfo, *Issue) {
	f := strings.Fields(line)
	bad := func(code, msg string) (*SSHKeyInfo, *Issue) {
		i := newIssue(code, SevError, allVarsFile, sshKeysVar, msg)
		return nil, &i
	}
	if len(f) == 0 {
		return bad("ssh.key_format", "paste a public key line: `<type> <base64> [comment]`")
	}
	if strings.ContainsAny(line, "\x00") || len(f) > 64 {
		return bad("ssh.key_format", "not a public key line")
	}
	norm := strings.Join(f, " ")
	if f[0] == "ssh-rsa" || strings.HasPrefix(f[0], "rsa-sha2-") {
		return bad("ssh.key_rsa", "RSA keys are not accepted: use ed25519 (ssh-keygen -t ed25519)")
	}
	typ, b64, ok := sshKeyID(norm)
	if !ok {
		return bad("ssh.key_format", "the key must be exactly one line `<type> <base64> [comment]` with type one of "+strings.Join(sshKeyTypes, ", ")+" (no options, no RSA)")
	}
	pub, err := parseSSHBlob(typ, b64)
	if err != nil {
		return bad("ssh.key_decode", "the key does not decode as a public key of its type")
	}
	return &SSHKeyInfo{Key: norm, Type: typ, Fingerprint: ssh.FingerprintSHA256(pub), Comment: strings.Join(f[2:], " ")}, nil
}

// sshFingerprint is the SHA256 fingerprint of a stored key line ("" when it does not decode).
func sshFingerprint(line string) (typ, fp, comment string) {
	typ, b64, ok := sshKeyID(line)
	if !ok {
		return "", "", ""
	}
	pub, err := parseSSHBlob(typ, b64)
	if err != nil {
		return typ, "", ""
	}
	m := sshKeyRe.FindStringSubmatch(line)
	return typ, ssh.FingerprintSHA256(pub), m[3]
}

// sshAdminValues are the two variables of an all.yml, decoded.
func sshAdminValues(root *yaml.Node) (keys any, keysPresent bool, hosts any, hostsPresent bool) {
	if kn := mapGet(root, sshKeysVar); kn != nil {
		keys, keysPresent = decodeAny(kn), true
	}
	if hn := mapGet(root, sshHostsVar); hn != nil {
		hosts, hostsPresent = decodeAny(hn), true
	}
	return
}

// sshAdminIssues are the checks of Validate for group_vars/all.yml: nothing when neither variable is set (the
// feature is not configured), else the role's rules.
func sshAdminIssues(file string, root *yaml.Node, managed func(string) bool) []Issue {
	keys, kp, hosts, hp := sshAdminValues(root)
	if !kp && !hp {
		return nil
	}
	out := ValidateSSHAdmin(file, keys, kp, hosts, hp, managed)
	out = append(out, sshYAML11Issues(file, root)...)
	if hl, ok := hosts.([]any); ok && len(hl) == 0 || !hp {
		out = append(out, newIssue("ssh.no_hosts", SevWarning, file, sshHostsVar, "infra_ssh_admin_hosts is empty: the keys are not written to any host"))
	}
	return out
}

// Ansible reads YAML 1.1 (PyYAML), where an unquoted yes, no, on, off, ~, null, 0x1f, 1_000, 1:2:3:4:5:6:7:8 (base 60)
// or 2001-01-01 is not text. yaml.v3 reads such a plain scalar as a string, so the role's own checks (which see what
// Ansible loaded) would refuse the entry while Rackbook's would not. The editor writes these fields double-quoted; a
// plain one already in the file is refused here.
var yaml11NotText = regexp.MustCompile(`\A(?:(?i:y|n|yes|no|true|false|on|off)|~|null|Null|NULL|=|<<|` +
	`[-+]?(?:0b[01_]+|0x[0-9a-fA-F_]+|0[0-7_]*|[1-9][0-9_]*|[0-9][0-9_]*(?::[0-5]?[0-9])+(?:\.[0-9_]*)?)|` +
	`[-+]?(?:[0-9][0-9_]*)?\.[0-9_]*(?:[eE][-+]?[0-9]+)?|[-+]?\.(?i:inf)|\.(?i:nan)|` +
	`[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:[Tt ].*)?)\z`)

// sshYAML11Issues: a name, a key, a from or a host written as a plain scalar that YAML 1.1 would not read as text.
func sshYAML11Issues(file string, root *yaml.Node) []Issue {
	var out []Issue
	bad := func(n *yaml.Node, path, field string, kv ...string) {
		if n != nil && n.Kind == yaml.ScalarNode && n.Style == 0 && yaml11NotText.MatchString(n.Value) {
			out = append(out, newIssue("ssh.plain_scalar", SevError, file, path,
				field+" "+n.Value+" must be written in double quotes: Ansible (YAML 1.1) would not read it as text", append([]string{"field", field, "value", n.Value}, kv...)...))
		}
	}
	if seq := mapGet(root, sshKeysVar); seq != nil && seq.Kind == yaml.SequenceNode {
		for i, e := range seq.Content {
			for _, f := range []string{"name", "key", "from"} {
				bad(mapGet(e, f), sshKeysVar+"."+strconv.Itoa(i)+"."+f, f, "entry", strconv.Itoa(i+1))
			}
		}
	}
	if seq := mapGet(root, sshHostsVar); seq != nil && seq.Kind == yaml.SequenceNode {
		for i, h := range seq.Content {
			bad(h, sshHostsVar+"."+strconv.Itoa(i), "host")
		}
	}
	return out
}

// sshPublicKeyPaths are the JSON pointers of the `key` values of infra_ssh_admin_keys that are exactly `type base64`
// (the secret scan's entropy heuristic is not applied to them). A value with a trailing comment is scanned as it is:
// the role does not use the comment (it writes the entry's name), and a save drops it.
func sshPublicKeyPaths(root *yaml.Node) map[string]bool {
	out := map[string]bool{}
	seq := mapGet(root, sshKeysVar)
	if seq == nil || seq.Kind != yaml.SequenceNode {
		return out
	}
	for i, e := range seq.Content {
		if k := mapGet(e, "key"); k != nil && k.Kind == yaml.ScalarNode && k.Tag == "!!str" {
			if typ, b64, ok := sshKeyID(k.Value); ok && k.Value == typ+" "+b64 {
				out["/"+sshKeysVar+"/"+strconv.Itoa(i)+"/key"] = true
			}
		}
	}
	return out
}

// sshLocationIssues: infra_ssh_* anywhere in group_vars but all.yml. The role reads only all.yml and fails the run when
// something else sets them.
func sshLocationIssues(file string, root *yaml.Node) []Issue {
	var out []Issue
	for i := 0; i+1 < len(root.Content); i += 2 {
		k := root.Content[i].Value
		if strings.HasPrefix(strings.ToLower(k), "infra_ssh_") {
			out = append(out, newIssue("ssh.location", SevError, file, k, "infra_ssh_* variables are only valid in "+allVarsFile+" (the role refuses them anywhere else)", "name", k))
		}
	}
	return out
}

// roleManagedGroup is the group the role runs on and checks infra_ssh_admin_hosts against: the literal `managed`
// (roles/ssh_admin_keys/tasks/main.yml uses groups['managed']), whatever Rules.ManagedGroup says.
const roleManagedGroup = "managed"

// managedHostSet is the hosts of the group `managed`, its child groups included (what the role sees as
// groups['managed']); empty when the inventory has no such group, as for the role.
func managedHostSet(inv *inventoryGroups) map[string]bool {
	set := map[string]bool{}
	if inv == nil {
		return set
	}
	seen := map[string]bool{roleManagedGroup: true}
	queue := []string{roleManagedGroup}
	for len(queue) > 0 {
		g := queue[0]
		queue = queue[1:]
		for _, h := range inv.direct[g] {
			set[h.name] = true
		}
		for _, c := range inv.children[g] {
			if !seen[c] {
				seen[c] = true
				queue = append(queue, c)
			}
		}
	}
	return set
}

func managedPredicate(inv *inventoryGroups) func(string) bool {
	set := managedHostSet(inv)
	return func(h string) bool { return set[h] }
}

// Reading ------------------------------------------------------------------

// SSHAdminKeyInfo is a listed key as the editor shows it.
type SSHAdminKeyInfo struct {
	SSHAdminKey
	Type        string `json:"type"`
	Fingerprint string `json:"fingerprint"`
	Comment     string `json:"comment,omitempty"`
}

// SSHAdminState is the list as the editor loads it.
type SSHAdminState struct {
	// Base is the object ID of inventory/group_vars/all.yml ("" = it does not exist).
	Base string `json:"base"`
	// Configured: one of the two variables is set.
	Configured bool              `json:"configured"`
	Keys       []SSHAdminKeyInfo `json:"keys"`
	Hosts      []string          `json:"hosts"`
	// Managed are the hosts the list may be applied to.
	Managed []string `json:"managed"`
	// Problems are what the checks find in the list as it is now.
	Problems []Issue `json:"problems"`
}

// SSHAdminOf reads the two variables from the content of all.yml (tolerantly: an entry that is not valid is listed as far
// as it can be read, and the checks say what is wrong).
func SSHAdminOf(content []byte) (keys []SSHAdminKey, hosts []string, configured bool, err error) {
	root, iss := parseMapFile(allVarsFile, content)
	if len(iss) > 0 {
		return nil, nil, false, fmt.Errorf("%s: %s", allVarsFile, iss[0].Message)
	}
	kv, kp, hv, hp := sshAdminValues(root)
	keys, hosts = []SSHAdminKey{}, []string{}
	if l, ok := kv.([]any); ok {
		for _, ev := range l {
			e, _ := asMap(ev)
			k := SSHAdminKey{}
			k.Name, _ = e["name"].(string)
			k.Key, _ = e["key"].(string)
			k.From, _ = e["from"].(string)
			if ol, ok := e["options"].([]any); ok {
				for _, o := range ol {
					if s, ok := o.(string); ok {
						k.Options = append(k.Options, s)
					}
				}
			}
			keys = append(keys, k)
		}
	}
	if l, ok := hv.([]any); ok {
		for _, h := range l {
			if s, ok := h.(string); ok {
				hosts = append(hosts, s)
			}
		}
	}
	return keys, hosts, kp || hp, nil
}

// SSHAdmin is the list as it is in the tree now.
func (r *Repo) SSHAdmin(ctx context.Context) (*SSHAdminState, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t := dirTree{r}
	st := &SSHAdminState{Keys: []SSHAdminKeyInfo{}, Hosts: []string{}, Managed: []string{}, Problems: []Issue{}}
	b, exists := t.Read(allVarsFile)
	if exists {
		id, err := r.mirror.BlobID(ctx, "HEAD", allVarsFile)
		if err != nil {
			return nil, err
		}
		st.Base = id
	}
	var inv *inventoryGroups
	if ib, ok := t.Read(inventoryFile); ok {
		inv, _ = parseInventoryShape(ib)
	}
	for h := range managedHostSet(inv) {
		st.Managed = append(st.Managed, h)
	}
	sort.Strings(st.Managed)
	if !exists {
		return st, nil
	}
	keys, hosts, configured, err := SSHAdminOf(b)
	if err != nil {
		return nil, &EditError{Err: err}
	}
	st.Configured, st.Hosts = configured, hosts
	for _, k := range keys {
		typ, fp, comment := sshFingerprint(k.Key)
		st.Keys = append(st.Keys, SSHAdminKeyInfo{SSHAdminKey: k, Type: typ, Fingerprint: fp, Comment: comment})
	}
	if root, _ := parseMapFile(allVarsFile, b); root != nil {
		st.Problems = append(st.Problems, sshAdminIssues(allVarsFile, root, managedPredicate(inv))...)
	}
	return st, nil
}

// Editing ------------------------------------------------------------------

// SSHAdminEdit is the edit that sets the two variables of inventory/group_vars/all.yml to these values. It is the only
// way an editor reaches that file; every other line of it is left as it is. base is the object ID the editor loaded
// ("" = the file did not exist). The checks (empty list, key types, duplicates, hosts that are not managed...) run on the
// whole tree after the edit, like for every edit.
func (r *Repo) SSHAdminEdit(who *auth.Identity, base string, keys []SSHAdminKey, hosts []string, confirm bool) Edit {
	keys = withoutComments(keys)
	r.mu.RLock()
	var oldKeys []SSHAdminKey
	var oldHosts []string
	var inv *inventoryGroups
	if b, ok := (dirTree{r}).Read(allVarsFile); ok {
		oldKeys, oldHosts, _, _ = SSHAdminOf(b)
	}
	if ib, ok := (dirTree{r}).Read(inventoryFile); ok {
		inv, _ = parseInventoryShape(ib)
	}
	r.mu.RUnlock()
	managed := managedHostSet(inv)
	return Edit{Scope: "group_vars/all", Action: sshAdminAction(oldKeys, oldHosts, keys, hosts, managed), Who: who, ConfirmSecretScan: confirm, sshAdmin: true,
		Files: []FileEdit{{Path: allVarsFile, Base: base, Make: func(cur []byte) ([]byte, error) {
			return SetSSHAdmin(cur, keys, hosts)
		}}}}
}

// sshAdminAction names what changed: the keys by name and the hosts, never more than that.
//
// The action goes into the commit subject and the audit log before the checks have judged the input, so only a name that
// matches the name rule and a host that is managed is written as it is; anything else is a placeholder.
func sshAdminAction(oldKeys []SSHAdminKey, oldHosts []string, keys []SSHAdminKey, hosts []string, managed map[string]bool) string {
	nm := func(n string) string {
		if sshNameRe.MatchString(n) {
			return n
		}
		return "(invalid name)"
	}
	hn := func(h string) string {
		if managed[h] {
			return h
		}
		return "(unknown host)"
	}
	byName := map[string]SSHAdminKey{}
	for _, k := range oldKeys {
		byName[k.Name] = k
	}
	now := map[string]bool{}
	var parts []string
	for _, k := range keys {
		now[k.Name] = true
		if o, ok := byName[k.Name]; !ok {
			parts = append(parts, fmt.Sprintf("+%s", nm(k.Name)))
		} else if sshKeyID2(o) != sshKeyID2(k) {
			if sshKeyID2(withoutComments([]SSHAdminKey{o})[0]) == sshKeyID2(k) {
				parts = append(parts, "~"+nm(k.Name)+" (comment dropped)")
			} else {
				parts = append(parts, "~"+nm(k.Name))
			}
		}
	}
	for _, k := range oldKeys {
		if !now[k.Name] {
			parts = append(parts, "-"+nm(k.Name))
		}
	}
	var hp []string
	oh, nh := map[string]bool{}, map[string]bool{}
	for _, h := range oldHosts {
		oh[h] = true
	}
	for _, h := range hosts {
		nh[h] = true
		if !oh[h] {
			hp = append(hp, fmt.Sprintf("+%s", hn(h)))
		}
	}
	for _, h := range oldHosts {
		if !nh[h] {
			hp = append(hp, "-"+hn(h))
		}
	}
	s := "ssh admin keys"
	if len(parts) > 0 {
		s += " " + strings.Join(parts, " ")
	}
	if len(hp) > 0 {
		s += "; hosts " + strings.Join(hp, " ")
	}
	if len(parts) == 0 && len(hp) == 0 {
		return s
	}
	if len(s) > 100 {
		s = fmt.Sprintf("ssh admin keys: %d key changes, %d host changes", len(parts), len(hp))
	}
	return s
}

func sshKeyID2(k SSHAdminKey) string {
	b, _ := json.Marshal(k)
	return string(b)
}

// withoutComments drops the comment of each key line: the role writes the entry's name as the comment and ignores the one
// in the key, and a comment would be free text in a value the secret scan cannot judge.
func withoutComments(keys []SSHAdminKey) []SSHAdminKey {
	out := make([]SSHAdminKey, len(keys))
	for i, k := range keys {
		if m := sshKeyRe.FindStringSubmatch(k.Key); m != nil {
			k.Key = m[1] + " " + m[2]
		}
		out[i] = k
	}
	return out
}

// SetSSHAdmin sets infra_ssh_admin_keys and infra_ssh_admin_hosts in the content of inventory/group_vars/all.yml.
// Every other key, comment and line is kept; an entry that did not change keeps its own lines (comments included).
func SetSSHAdmin(content []byte, keys []SSHAdminKey, hosts []string) ([]byte, error) {
	keys = withoutComments(keys)
	if _, iss := parseMapFile(allVarsFile, content); len(iss) > 0 {
		return nil, &EditError{Err: fmt.Errorf("%s cannot be edited here: %s: edit it in Git", allVarsFile, iss[0].Message)}
	}
	// What the file must hold afterwards: its data as it is, with the two variables replaced. Neither result below
	// is accepted unless it decodes to exactly this; a re-encoding by yaml.v3 can change other values (a folded
	// scalar gains a newline), and that must never reach a commit.
	var orig any
	if err := yaml.Unmarshal(content, &orig); err != nil {
		return nil, &EditError{Err: fmt.Errorf("%s: not valid YAML%s", allVarsFile, yamlLine(err))}
	}
	want, _ := asMap(orig)
	want2 := make(map[string]any, len(want)+2)
	for k, v := range want {
		want2[k] = v
	}
	want2[sshKeysVar] = decodeAny(sshKeysNode(keys))
	want2[sshHostsVar] = decodeAny(sshHostsNode(hosts))
	holds := func(b []byte) bool {
		var got any
		if yaml.Unmarshal(b, &got) != nil {
			return false
		}
		m, _ := asMap(got)
		return reflect.DeepEqual(normalize(m), normalize(want2))
	}
	if spliced, ok := spliceSSHAdmin(content, keys, hosts); ok && holds(spliced) {
		return spliced, nil
	}
	return nil, &EditError{Err: errors.New(allVarsFile + " cannot be edited here without changing other lines of it (its layout is one the editor cannot edit without re-encoding the file): edit it in Git")}
}

func quoted(s string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s, Style: yaml.DoubleQuotedStyle}
}

func plainStr(s string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s} }

func sshKeyNode(k SSHAdminKey) *yaml.Node {
	m := newMapping()
	m.Content = append(m.Content, scalarKey("name"), quoted(k.Name), scalarKey("key"), quoted(k.Key))
	if len(k.Options) > 0 {
		seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Style: yaml.FlowStyle}
		for _, o := range k.Options {
			seq.Content = append(seq.Content, plainStr(o))
		}
		m.Content = append(m.Content, scalarKey("options"), seq)
	}
	if k.From != "" {
		m.Content = append(m.Content, scalarKey("from"), quoted(k.From))
	}
	return m
}

func sshKeysNode(keys []SSHAdminKey) *yaml.Node {
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, k := range keys {
		seq.Content = append(seq.Content, sshKeyNode(k))
	}
	return seq
}

func sshHostsNode(hosts []string) *yaml.Node {
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, h := range hosts {
		seq.Content = append(seq.Content, quoted(h))
	}
	return seq
}

// seqItem is one element of a list being rebuilt: id says what it is, so an element that is already there keeps its text.
type seqItem struct {
	id   string
	node *yaml.Node // how a new element is rendered
}

func spliceSSHAdmin(content []byte, keys []SSHAdminKey, hosts []string) ([]byte, bool) {
	var ki, hi []seqItem
	for _, k := range keys {
		ki = append(ki, seqItem{sshKeyID2(k), sshKeyNode(k)})
	}
	for _, h := range hosts {
		hi = append(hi, seqItem{h, quoted(h)})
	}
	out, ok := spliceSeqVar(content, sshKeysVar, ki, func(n *yaml.Node) string {
		var k SSHAdminKey
		if m, isMap := asMap(decodeAny(n)); isMap {
			k.Name, _ = m["name"].(string)
			k.Key, _ = m["key"].(string)
			k.From, _ = m["from"].(string)
			if ol, isList := m["options"].([]any); isList {
				for _, o := range ol {
					s, _ := o.(string)
					k.Options = append(k.Options, s)
				}
			}
			if len(m) > 4 || (m["options"] != nil && len(k.Options) == 0) {
				return "\x00unknown"
			}
		} else {
			return "\x00unknown"
		}
		return sshKeyID2(k)
	})
	if !ok {
		return nil, false
	}
	return spliceSeqVar(out, sshHostsVar, hi, func(n *yaml.Node) string {
		if n.Kind != yaml.ScalarNode {
			return "\x00unknown"
		}
		return n.Value
	})
}

// seqEnd is the index of the last line of the top-level block that starts at line `from`: the lines after it that are
// blank, indented, or (a list written at the key's own column) start with a dash.
func seqEnd(lines []string, from int) int {
	end := from
	for i := from + 1; i < len(lines); i++ {
		l := lines[i]
		switch {
		case blank(l):
			continue
		case indentOf(l) > 0, strings.HasPrefix(l, "- "), l == "-":
			end = i
			continue
		}
		break
	}
	return end
}

func lastLine(n *yaml.Node) int {
	m := n.Line
	if n.Kind == yaml.ScalarNode && (n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 || strings.Contains(n.Value, "\n")) {
		m += strings.Count(n.Value, "\n") + 1
	}
	for _, c := range n.Content {
		m = max(m, lastLine(c))
	}
	return m
}

// spliceSeqVar sets the top-level list `key` to items, keeping the text of every element that is already there
// (comments above it included) and the text of everything else. false = the layout is not one it understands.
func spliceSeqVar(content []byte, key string, items []seqItem, idOf func(*yaml.Node) string) ([]byte, bool) {
	_, root, err := parseDoc(content)
	if err != nil || (root != nil && (flowOrAlias(root) || root.Column != 1)) {
		return nil, false
	}
	lines := splitKeepLines(content)
	i := -1 // an empty file, or one of comments only, has no mapping yet: the variable is appended
	if root != nil {
		i = mapKeyIndex(root, key)
	}
	if i < 0 {
		head, body := key+":", []string(nil)
		for _, it := range items {
			one, ok := renderItem(it.node, 2)
			if !ok {
				return nil, false
			}
			body = append(body, one...)
		}
		if len(items) == 0 {
			head = key + ": []"
		}
		if len(lines) > 0 && !blank(lines[len(lines)-1]) {
			lines = append(lines, "")
		}
		return joinLines(append(append(lines, head), body...)), true
	}
	kk, vv := root.Content[i], root.Content[i+1]
	kline := kk.Line - 1
	end := seqEnd(lines, kline)
	if end < lastLine(vv)-1 {
		return nil, false // part of the value lies outside what this reads as the block (a comment at column 0, say)
	}
	if vv.Kind == yaml.SequenceNode && !flowOrAlias(vv) && len(vv.Content) > 0 {
		first := lines[vv.Content[0].Line-1]
		if !strings.HasPrefix(strings.TrimLeft(first, " "), "-") || vv.Content[0].Line == kk.Line {
			return nil, false
		}
		dcol := indentOf(first)
		old := map[string][]string{}
		for j, e := range vv.Content {
			if e.Line-1 <= kline || indentOf(lines[e.Line-1]) != dcol || !strings.HasPrefix(strings.TrimLeft(lines[e.Line-1], " "), "-") {
				return nil, false
			}
			start := headStart(lines, e.Line-1, dcol)
			stop := end
			if j+1 < len(vv.Content) {
				stop = headStart(lines, vv.Content[j+1].Line-1, dcol) - 1
			}
			if stop < lastLine(e)-1 || stop < start {
				return nil, false
			}
			id := idOf(e)
			if _, dup := old[id]; !dup && id != "\x00unknown" {
				old[id] = lines[start : stop+1]
			}
		}
		if len(items) == 0 {
			return joinLines(splice(lines, kline, end, []string{key + ": []"})), true
		}
		var body []string
		for _, it := range items {
			if chunk, ok := old[it.id]; ok {
				body = append(body, chunk...)
				delete(old, it.id)
				continue
			}
			one, ok := renderItem(it.node, dcol)
			if !ok {
				return nil, false
			}
			body = append(body, one...)
		}
		return joinLines(splice(lines, kline+1, end, body)), true
	}
	// a flow list (`key: []`, `key: [a, b]`) on the key's own line becomes the block form
	if end != kline || vv.Line != kk.Line || lastLine(vv) != kk.Line || vv.Kind == yaml.AliasNode || (vv.Kind != yaml.SequenceNode && !isNull(vv)) {
		return nil, false
	}
	comment := ""
	if vv.Kind == yaml.SequenceNode {
		// the list's closing bracket, found by scanning from its opening one (quotes and nested brackets respected)
		close, ok := flowEnd(lines[kline], vv.Column-1)
		if !ok {
			return nil, false
		}
		if c := strings.TrimSpace(lines[kline][close+1:]); strings.HasPrefix(c, "#") {
			comment = "   " + c // an inline comment stays
		} else if c != "" {
			return nil, false
		}
	}
	if len(items) == 0 {
		return joinLines(splice(lines, kline, kline, []string{key + ": []" + comment})), true
	}
	head := key + ":" + comment
	body := []string{head}
	for _, it := range items {
		one, ok := renderItem(it.node, 2)
		if !ok {
			return nil, false
		}
		body = append(body, one...)
	}
	return joinLines(splice(lines, kline, kline, body)), true
}

// flowEnd returns the index of the bracket that closes the flow collection opening at line[start].
func flowEnd(line string, start int) (int, bool) {
	if start < 0 || start >= len(line) || (line[start] != '[' && line[start] != '{') {
		return 0, false
	}
	depth := 0
	prev := byte('[') // the last byte that is not a space: a quote opens a string only where an item starts
	for i := start; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '[' || c == '{':
			depth++
		case c == ']' || c == '}':
			if depth--; depth == 0 {
				return i, true
			}
		case (c == '"' || c == '\'') && strings.IndexByte("[{,:", prev) >= 0:
			for i++; i < len(line); i++ {
				if c == '"' && line[i] == '\\' {
					i++
				} else if line[i] == c {
					if c == '\'' && i+1 < len(line) && line[i+1] == '\'' {
						i++
						continue
					}
					break
				}
			}
			c = line[min(i, len(line)-1)]
		}
		if c != ' ' && c != '\t' {
			prev = c
		}
	}
	return 0, false
}

// renderItem renders one element of a list whose dashes are at column dcol (0 or at least 2), as lines.
func renderItem(node *yaml.Node, dcol int) ([]string, bool) {
	if dcol != 0 && dcol < 2 {
		return nil, false
	}
	wrap := newMapping()
	wrap.Content = []*yaml.Node{scalarKey("x"), {Kind: yaml.SequenceNode, Tag: "!!seq", Content: []*yaml.Node{node}}}
	b, err := encodeNode(&yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{wrap}}, 2)
	if err != nil {
		return nil, false
	}
	var out []string
	for _, l := range splitKeepLines(b)[1:] {
		if dcol == 0 {
			l = strings.TrimPrefix(l, "  ")
		} else {
			l = strings.Repeat(" ", dcol-2) + l
		}
		out = append(out, l)
	}
	return out, true
}
