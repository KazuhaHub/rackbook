package ansiblerepo

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
	"golang.org/x/crypto/ssh"
)

// Keys for the tests, made fresh: the checks decode them.
func keyLine(t *testing.T, kind, comment string) string {
	t.Helper()
	var pub ssh.PublicKey
	switch kind {
	case "ed25519":
		p, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, _ = ssh.NewPublicKey(p)
	case "ecdsa":
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, _ = ssh.NewPublicKey(&k.PublicKey)
	case "rsa":
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		pub, _ = ssh.NewPublicKey(&k.PublicKey)
	case "sk-ed25519":
		p, _, _ := ed25519.GenerateKey(rand.Reader)
		blob := ssh.Marshal(struct {
			Name, Key, App string
		}{"sk-ssh-ed25519@openssh.com", string(p), "ssh:"})
		var err error
		if pub, err = ssh.ParsePublicKey(blob); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal(kind)
	}
	l := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	if comment != "" {
		l += " " + comment
	}
	return l
}

func decode(t *testing.T, y string) (keys, hosts any, kp, hp bool) {
	t.Helper()
	var m map[string]any
	if err := yaml.Unmarshal([]byte(y), &m); err != nil {
		t.Fatal(err)
	}
	keys, kp = m[sshKeysVar]
	hosts, hp = m[sshHostsVar]
	return
}

func sshCodes(is []Issue) string {
	var out []string
	for _, i := range is {
		out = append(out, i.Code)
	}
	return strings.Join(out, ",")
}

func managedAB(h string) bool { return h == "a" || h == "b" }

// Each rule of the role's validate() (roles/ssh_admin_keys/filter_plugins/ssh_admin_keys.py).
func TestValidateSSHAdminRules(t *testing.T) {
	t.Parallel()
	ed1, ed2 := keyLine(t, "ed25519", "x"), keyLine(t, "ed25519", "")
	ecd, sk := keyLine(t, "ecdsa", ""), keyLine(t, "sk-ed25519", "")
	rsaKey := keyLine(t, "rsa", "")
	q := func(s string) string { return `"` + s + `"` }
	entry := func(name, key, extra string) string {
		return "  - name: " + name + "\n    key: " + q(key) + "\n" + extra
	}
	list := func(entries ...string) string { return sshKeysVar + ":\n" + strings.Join(entries, "") }
	cases := []struct {
		name, yaml, want string
	}{
		{"valid ed25519, ecdsa, sk with options and from", list(entry("a-1", ed1, ""), entry("b", ecd, "    from: \"100.64.0.0/10,fd00::/8,10.0.0.1\"\n"), entry("c", sk, "    options: [verify-required, no-touch-required]\n")) + sshHostsVar + ": [a, b]\n", ""},
		{"valid without hosts", list(entry("a", ed1, "")), ""},
		{"empty list", sshKeysVar + ": []\n", "ssh.empty"},
		{"not a list", sshKeysVar + ": x\n", "ssh.list_type"},
		{"keys null", sshKeysVar + ":\n", "ssh.list_type"},
		{"hosts without keys", sshHostsVar + ": [a]\n", "ssh.empty"},
		{"entry not a mapping", sshKeysVar + ":\n  - x\n", "ssh.entry_type"},
		{"unknown field", list(entry("a", ed1, "    comment: hi\n")), "ssh.unknown_field"},
		{"name upper case", list(entry("Alice", ed1, "")), "ssh.name"},
		{"name starts with dash", list(entry("-a", ed1, "")), "ssh.name"},
		{"name too long", list(entry(strings.Repeat("a", 65), ed1, "")), "ssh.name"},
		{"name 64 is fine", list(entry(strings.Repeat("a", 64), ed1, "")), ""},
		{"name not a string", sshKeysVar + ":\n  - name: 12\n    key: " + q(ed1) + "\n", "ssh.name"},
		{"name twice", list(entry("a", ed1, ""), entry("a", ed2, "")), "ssh.name_dup"},
		{"rsa", list(entry("a", rsaKey, "")), "ssh.key_format"},
		{"options before the key", list(entry("a", `no-pty `+ed1, "")), "ssh.key_format"},
		{"key with a newline", list(entry("a", ed1+`\nssh-ed25519 AAAA`, "")), "ssh.key_format"},
		{"key with a control character", list(entry("a", ed1+`\t`, "")), "ssh.key_format"},
		{"key that does not decode", list(entry("a", "ssh-ed25519 AAAAAAAA x", "")), "ssh.key_decode"},
		{"type that does not match the blob", list(entry("a", strings.Replace(ed1, "ssh-ed25519", "ecdsa-sha2-nistp256", 1), "")), "ssh.key_decode"},
		{"same key twice", list(entry("a", ed1, ""), entry("b", ed1+" other comment", "")), "ssh.key_dup"},
		{"options on a plain key", list(entry("a", ed1, "    options: [verify-required]\n")), "ssh.options_not_sk"},
		{"unknown option", list(entry("a", sk, "    options: [no-pty]\n")), "ssh.options_bad"},
		{"option twice", list(entry("a", sk, "    options: [verify-required, verify-required]\n")), "ssh.options_dup"},
		{"options not a list", list(entry("a", sk, "    options: verify-required\n")), "ssh.options_type"},
		{"options null is empty", list(entry("a", ed1, "    options:\n")), ""},
		{"empty options on a plain key", list(entry("a", ed1, "    options: []\n")), ""},
		{"from with a host name", list(entry("a", ed1, "    from: example.com\n")), "ssh.from_format"},
		{"from with a wildcard", list(entry("a", ed1, "    from: \"10.0.*\"\n")), "ssh.from_format"},
		{"from negated", list(entry("a", ed1, "    from: \"!10.0.0.1\"\n")), "ssh.from_format"},
		{"from empty", list(entry("a", ed1, "    from: \"\"\n")), "ssh.from_format"},
		{"from list with an empty item", list(entry("a", ed1, "    from: \"10.0.0.1,\"\n")), "ssh.from_format"},
		{"from not a string", list(entry("a", ed1, "    from: 5\n")), "ssh.from_format"},
		{"from octet 256", list(entry("a", ed1, "    from: 10.0.0.256\n")), "ssh.from_format"},
		{"from v4 prefix 33", list(entry("a", ed1, "    from: 10.0.0.0/33\n")), "ssh.from_format"},
		{"from v6 needs a colon", list(entry("a", ed1, "    from: abcd\n")), "ssh.from_format"},
		{"from host bits set", list(entry("a", ed1, "    from: 10.0.0.1/24\n")), "ssh.from_item"},
		{"from v6 host bits set", list(entry("a", ed1, "    from: \"fd00::1/8\"\n")), "ssh.from_item"},
		{"from v6 that does not parse", list(entry("a", ed1, "    from: \"1:2\"\n")), "ssh.from_item"},
		{"hosts not a list", list(entry("a", ed1, "")) + sshHostsVar + ": a\n", "ssh.hosts_type"},
		{"hosts with a number", list(entry("a", ed1, "")) + sshHostsVar + ": [1]\n", "ssh.hosts_type"},
		{"host twice", list(entry("a", ed1, "")) + sshHostsVar + ": [a, a]\n", "ssh.hosts_dup"},
		{"host not managed", list(entry("a", ed1, "")) + sshHostsVar + ": [a, zzz]\n", "ssh.host_unmanaged"},
	}
	for _, c := range cases {
		k, h, kp, hp := decode(t, c.yaml)
		got := sshCodes(ValidateSSHAdmin("f", k, kp, h, hp, managedAB))
		if got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	// the managed check is off when the rules name no managed group
	k, h, kp, hp := decode(t, list(entry("a", ed1, ""))+sshHostsVar+": [zzz]\n")
	if got := ValidateSSHAdmin("f", k, kp, h, hp, nil); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

// Validate on the tree: the rules run on group_vars/all.yml, and a repository that does not use the feature is untouched.
func TestValidateTreeSSHAdmin(t *testing.T) {
	t.Parallel()
	ed := keyLine(t, "ed25519", "")
	tree := func(all string) memTree {
		m := goodTree()
		m["inventory/group_vars/all.yml"] = all
		return m
	}
	has := func(is []Issue, code string) bool {
		for _, i := range is {
			if i.Code == code {
				return true
			}
		}
		return false
	}
	if is := Validate(tree("ntp: pool\n"), DefaultRules(), nil); len(is) != 0 {
		t.Fatalf("not configured: %+v", is)
	}
	good := "infra_ssh_admin_keys:\n  - name: me\n    key: \"" + ed + "\"\ninfra_ssh_admin_hosts: [a, b]\n"
	if is := Validate(tree(good), DefaultRules(), nil); len(is) != 0 {
		t.Fatalf("good: %+v", is)
	}
	if is := Validate(tree("infra_ssh_admin_keys: []\n"), DefaultRules(), nil); !has(is, "ssh.empty") {
		t.Fatalf("%+v", is)
	}
	// no hosts: a warning, nothing refused
	is := Validate(tree("infra_ssh_admin_keys:\n  - name: me\n    key: \""+ed+"\"\n"), DefaultRules(), nil)
	if len(is) != 1 || is[0].Code != "ssh.no_hosts" || is[0].Severity != SevWarning {
		t.Fatalf("%+v", is)
	}
	// a host that is not managed
	if is := Validate(tree(strings.Replace(good, "[a, b]", "[a, zzz]", 1)), DefaultRules(), nil); !has(is, "ssh.host_unmanaged") {
		t.Fatalf("%+v", is)
	}
	// a managed host that is only in a child group of managed counts as managed
	// the variables anywhere else: host_vars, group_vars of another group, group_vars/all/ directory
	for name, files := range map[string]map[string]string{
		"host_vars":       {"inventory/host_vars/a.yml": "ip: 1.2.3.4\ninfra_ssh_admin_hosts: [a]\n"},
		"other group":     {"inventory/group_vars/derp.yml": "infra_ssh_admin_hosts: [a]\n"},
		"all.yaml":        {"inventory/group_vars/all.yaml": "infra_ssh_admin_keys: []\n"},
		"upper case name": {"inventory/group_vars/derp.yml": "Infra_SSH_admin_hosts: [a]\n"},
	} {
		m := tree(good)
		for k, v := range files {
			m[k] = v
		}
		if name == "all.yaml" {
			m["inventory/group_vars/all.yml"] = "ntp: pool\n"
		}
		is := Validate(m, DefaultRules(), nil)
		if !has(is, "ssh.location") && !has(is, "vars.infra_key") {
			t.Errorf("%s: %+v", name, is)
		}
	}
}

func parseTop(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := yaml.Unmarshal(b, &m); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	return m
}

func someKeys(t *testing.T) (a, b, c SSHAdminKey) {
	return SSHAdminKey{Name: "alice-laptop", Key: keyLine(t, "ed25519", "")},
		SSHAdminKey{Name: "bob-yubikey", Key: keyLine(t, "sk-ed25519", ""), Options: []string{"verify-required"}, From: "100.64.0.0/10"},
		SSHAdminKey{Name: "new-laptop", Key: keyLine(t, "ed25519", "")}
}

// Only the two variables change; comments, other keys and the other entries' own lines stay.
func TestSetSSHAdminKeepsEverythingElse(t *testing.T) {
	t.Parallel()
	a, b, c := someKeys(t)
	file := `# Fleet-wide variables.

ntp: pool   # time source
tags:
  - one
  - two

# Public keys that may log in as root (roles/ssh_admin_keys).
infra_ssh_admin_keys:
  # Alice's laptop
  - name: alice-laptop   # who
    key: "` + a.Key + `"

  - name: bob-yubikey
    key: "` + b.Key + `"
    options: [verify-required]
    from: "100.64.0.0/10"

# Hosts that get the list.
infra_ssh_admin_hosts:
  - a   # production
  - b

after: 1
`
	out, err := SetSSHAdmin([]byte(file), []SSHAdminKey{a, c}, []string{"a"})
	if err != nil {
		t.Fatal(err)
	}
	want := `# Fleet-wide variables.

ntp: pool   # time source
tags:
  - one
  - two

# Public keys that may log in as root (roles/ssh_admin_keys).
infra_ssh_admin_keys:
  # Alice's laptop
  - name: alice-laptop   # who
    key: "` + a.Key + `"

  - name: "new-laptop"
    key: "` + c.Key + `"

# Hosts that get the list.
infra_ssh_admin_hosts:
  - a   # production

after: 1
`
	if string(out) != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out, want)
	}
	m := parseTop(t, out)
	if m["ntp"] != "pool" || m["after"] != 1 || len(m["tags"].([]any)) != 2 {
		t.Fatalf("other keys changed: %v", m)
	}
	// no change = the same bytes
	same, err := SetSSHAdmin([]byte(file), []SSHAdminKey{a, b}, []string{"a", "b"})
	if err != nil || string(same) != file {
		t.Fatalf("%v\n%s", err, same)
	}
	// an entry that changed is rewritten, the order follows the list
	b2 := b
	b2.Options, b2.From = nil, ""
	out, err = SetSSHAdmin([]byte(file), []SSHAdminKey{b2, a}, []string{"b", "a"})
	if err != nil {
		t.Fatal(err)
	}
	m = parseTop(t, out)
	ks := m[sshKeysVar].([]any)
	if len(ks) != 2 || ks[0].(map[string]any)["name"] != "bob-yubikey" || ks[0].(map[string]any)["options"] != nil || !strings.Contains(string(out), "# Alice's laptop") || !strings.Contains(string(out), "# who") {
		t.Fatalf("%s", out)
	}
	if !reflect.DeepEqual(m[sshHostsVar], []any{"b", "a"}) {
		t.Fatalf("%v", m[sshHostsVar])
	}
}

func TestSetSSHAdminLayouts(t *testing.T) {
	t.Parallel()
	a, b, _ := someKeys(t)
	keys := []SSHAdminKey{a, b}
	cases := map[string]string{
		"not there yet":       "# vars\nntp: pool\n",
		"empty file":          "",
		"comments only":       "# nothing\n",
		"flow empty hosts":    "ntp: pool\ninfra_ssh_admin_keys: []\ninfra_ssh_admin_hosts: []   # none yet\nz: 1\n",
		"flow lists":          "infra_ssh_admin_keys: []\ninfra_ssh_admin_hosts: [x, y]\n",
		"null values":         "infra_ssh_admin_keys:\ninfra_ssh_admin_hosts:\nz: 1\n",
		"dashes at column 0":  "infra_ssh_admin_keys:\n- name: old\n  key: \"" + keyLine(t, "ed25519", "") + "\"\ninfra_ssh_admin_hosts:\n- a\nz: 1\n",
		"no trailing newline": "ntp: pool\ninfra_ssh_admin_hosts:\n  - a",
		"four-space indent":   "infra_ssh_admin_keys:\n    - name: old\n      key: \"" + keyLine(t, "ed25519", "") + "\"\nz: 1\n",
		"quoted key names":    "\"infra_ssh_admin_keys\": []\nz: 1\n",
	}
	for name, file := range cases {
		out, err := SetSSHAdmin([]byte(file), keys, []string{"a", "b"})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		got, hosts, conf, err := SSHAdminOf(out)
		if err != nil || !conf || !reflect.DeepEqual(got, keys) || !reflect.DeepEqual(hosts, []string{"a", "b"}) {
			t.Errorf("%s: %v %v %v\n%s", name, err, got, hosts, out)
			continue
		}
		before, after := parseTop(t, []byte(file)), parseTop(t, out)
		for k, v := range before {
			if k != sshKeysVar && k != sshHostsVar && !reflect.DeepEqual(v, after[k]) {
				t.Errorf("%s: %s changed", name, k)
			}
		}
		if len(after) != len(before)+map[bool]int{true: 2, false: 0}[before[sshKeysVar] == nil && !strings.Contains(file, `"infra_ssh_admin_keys"`)] && name == "not there yet" {
			t.Errorf("%s: %v", name, after)
		}
		if iss := Validate(func() memTree { m := goodTree(); m["inventory/group_vars/all.yml"] = string(out); return m }(), DefaultRules(), nil); len(blocking(iss, false)) != 0 {
			t.Errorf("%s: %+v\n%s", name, iss, out)
		}
	}
	// emptying the hosts keeps the key
	out, err := SetSSHAdmin([]byte("infra_ssh_admin_keys:\n  - name: x\n    key: k\ninfra_ssh_admin_hosts:\n  - a\nz: 1\n"), keys, nil)
	if err != nil || !strings.Contains(string(out), "infra_ssh_admin_hosts: []\nz: 1\n") {
		t.Fatalf("%v\n%s", err, out)
	}
	// a file that is not a mapping is not edited
	if _, err := SetSSHAdmin([]byte("- a\n"), keys, nil); err == nil {
		t.Fatal("a list at the top level")
	}
	// the inline comment of the flow case is the only thing the splice may drop
	out, _ = SetSSHAdmin([]byte(cases["flow empty hosts"]), keys, []string{"a"})
	if !strings.Contains(string(out), "ntp: pool\n") || !strings.HasSuffix(string(out), "z: 1\n") {
		t.Fatalf("%s", out)
	}
}

func TestInspectSSHKey(t *testing.T) {
	t.Parallel()
	ed := keyLine(t, "ed25519", "me@host")
	info, iss := InspectSSHKey("  " + strings.Replace(ed, " ", "   ", 1) + "\n")
	if iss != nil || info.Type != "ssh-ed25519" || !strings.HasPrefix(info.Fingerprint, "SHA256:") || info.Comment != "me@host" || info.Key != ed {
		t.Fatalf("%+v %+v", info, iss)
	}
	pub, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(ed))
	if info.Fingerprint != ssh.FingerprintSHA256(pub) {
		t.Fatal("fingerprint")
	}
	for line, code := range map[string]string{
		"":                           "ssh.key_format",
		keyLine(t, "rsa", ""):        "ssh.key_rsa",
		"no-pty " + ed:               "ssh.key_format",
		"ssh-ed25519 AAAA":           "ssh.key_decode",
		"ssh-dss AAAA x":             "ssh.key_format",
		"-----BEGIN OPENSSH PRIVATE": "ssh.key_format",
	} {
		if _, iss := InspectSSHKey(line); iss == nil || iss.Code != code {
			t.Errorf("%q: %+v", line, iss)
		}
	}
	if _, iss := InspectSSHKey(keyLine(t, "ecdsa", "")); iss != nil {
		t.Errorf("ecdsa: %+v", iss)
	}
	if _, iss := InspectSSHKey(keyLine(t, "sk-ed25519", "")); iss != nil {
		t.Errorf("sk: %+v", iss)
	}
}

func (w *wfix) sshEdit(t *testing.T, keys []SSHAdminKey, hosts []string) Edit {
	t.Helper()
	st, err := w.repo.SSHAdmin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return w.repo.SSHAdminEdit(alice, st.Base, keys, hosts, false)
}

func TestSSHAdminEditThroughTheRepo(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWFix(t, true)
	a, b, c := someKeys(t)
	st, err := w.repo.SSHAdmin(ctx)
	if err != nil || st.Configured || len(st.Keys) != 0 || !reflect.DeepEqual(st.Managed, []string{"a", "b"}) {
		t.Fatalf("%v %+v", err, st)
	}
	// the file does not exist yet: the first edit creates it
	pv, err := w.repo.Apply(ctx, w.sshEdit(t, []SSHAdminKey{a, b}, []string{"a"}), true)
	if err != nil || pv.Blocked || len(pv.Diffs) != 1 || pv.Diffs[0].Path != allVarsFile || pv.Diffs[0].Status != "added" {
		t.Fatalf("%v %+v", err, pv)
	}
	if got := w.log(t, "%s"); got != "seed" {
		t.Fatal("a preview committed: " + got)
	}
	out, err := w.repo.Apply(ctx, w.sshEdit(t, []SSHAdminKey{a, b}, []string{"a"}), false)
	if err != nil || out.Commit == "" {
		t.Fatalf("%v %+v", err, out)
	}
	if got := w.log(t, "%s"); got != "infra(group_vars/all): ssh admin keys +alice-laptop +bob-yubikey; hosts +a" {
		t.Fatalf("%s", got)
	}
	st, err = w.repo.SSHAdmin(ctx)
	if err != nil || !st.Configured || len(st.Keys) != 2 || st.Keys[0].Fingerprint == "" || st.Keys[1].Type != "sk-ssh-ed25519@openssh.com" || !reflect.DeepEqual(st.Hosts, []string{"a"}) || len(st.Problems) != 0 {
		t.Fatalf("%v %+v", err, st)
	}
	// add one, remove one, add a host; the commit names what changed
	out, err = w.repo.Apply(ctx, w.sshEdit(t, []SSHAdminKey{b, c}, []string{"a", "b"}), false)
	if err != nil || out.Commit == "" {
		t.Fatalf("%v %+v", err, out)
	}
	if got := w.log(t, "%s"); got != "infra(group_vars/all): ssh admin keys +new-laptop -alice-laptop; hosts +b" {
		t.Fatalf("%s", got)
	}
	if got := git(t, w.bare, "show", "HEAD:inventory/group_vars/all.yml"); !strings.Contains(got, c.Key) || strings.Contains(got, a.Key) {
		t.Fatalf("%s", got)
	}
}

func TestSSHAdminEditRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWFix(t, true)
	a, b, _ := someKeys(t)
	if _, err := w.repo.Apply(ctx, w.sshEdit(t, []SSHAdminKey{a}, []string{"a"}), false); err != nil {
		t.Fatal(err)
	}
	head := w.log(t, "%H")
	rsaKey := SSHAdminKey{Name: "old-rsa", Key: keyLine(t, "rsa", "")}
	for name, c := range map[string]struct {
		keys  []SSHAdminKey
		hosts []string
		code  string
	}{
		"empty list (lockout)":   {nil, []string{"a"}, "ssh.empty"},
		"empty list, no hosts":   {[]SSHAdminKey{}, nil, "ssh.empty"},
		"RSA key":                {[]SSHAdminKey{a, rsaKey}, []string{"a"}, "ssh.key_format"},
		"host not managed":       {[]SSHAdminKey{a}, []string{"a", "ghost"}, "ssh.host_unmanaged"},
		"host listed twice":      {[]SSHAdminKey{a}, []string{"a", "a"}, "ssh.hosts_dup"},
		"name twice":             {[]SSHAdminKey{a, {Name: a.Name, Key: b.Key}}, []string{"a"}, "ssh.name_dup"},
		"same key twice":         {[]SSHAdminKey{a, {Name: "copy", Key: a.Key}}, []string{"a"}, "ssh.key_dup"},
		"bad name":               {[]SSHAdminKey{{Name: "Bad Name", Key: a.Key}}, []string{"a"}, "ssh.name"},
		"options on a plain key": {[]SSHAdminKey{{Name: "x", Key: a.Key, Options: []string{"verify-required"}}}, []string{"a"}, "ssh.options_not_sk"},
		"from host name":         {[]SSHAdminKey{{Name: "x", Key: a.Key, From: "example.com"}}, []string{"a"}, "ssh.from_format"},
		"key with options":       {[]SSHAdminKey{{Name: "x", Key: "command=\"x\" " + a.Key}}, []string{"a"}, "ssh.key_format"},
	} {
		_, err := w.repo.Apply(ctx, w.sshEdit(t, c.keys, c.hosts), false)
		var ve *ValidationError
		if !errors.As(err, &ve) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		found := false
		for _, i := range ve.Issues {
			found = found || (i.Code == c.code && i.Severity == SevError)
		}
		if !found {
			t.Errorf("%s: %+v", name, ve.Issues)
		}
		// and as a preview: blocked, with the same issue
		pv, err := w.repo.Apply(ctx, w.sshEdit(t, c.keys, c.hosts), true)
		if err != nil || !pv.Blocked {
			t.Errorf("%s preview: %v %+v", name, err, pv)
		}
	}
	if w.log(t, "%H") != head {
		t.Fatal("a refused edit committed")
	}
	if got := w.audit.outcomes(); len(got) == 0 || got[len(got)-1] != "validation_failed" {
		t.Fatalf("%v", got)
	}
	// nothing changed
	if _, err := w.repo.Apply(ctx, w.sshEdit(t, []SSHAdminKey{a}, []string{"a"}), false); !errors.Is(err, ErrNoChange) {
		t.Fatalf("%v", err)
	}
	// a hosts-only change is fine, with a warning that nothing is enabled
	pv, err := w.repo.Apply(ctx, w.sshEdit(t, []SSHAdminKey{a}, nil), true)
	if err != nil || pv.Blocked {
		t.Fatalf("%v %+v", err, pv)
	}
	warned := false
	for _, i := range pv.Issues {
		warned = warned || (i.Code == "ssh.no_hosts" && i.Severity == SevWarning)
	}
	if !warned {
		t.Fatalf("%+v", pv.Issues)
	}
}

func TestSSHAdminEditConflict(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWFix(t, true)
	a, b, c := someKeys(t)
	if _, err := w.repo.Apply(ctx, w.sshEdit(t, []SSHAdminKey{a}, []string{"a"}), false); err != nil {
		t.Fatal(err)
	}
	e := w.sshEdit(t, []SSHAdminKey{a, b}, []string{"a"}) // loaded now...
	// ...somebody else changes the file before it is saved
	st, _ := w.repo.SSHAdmin(ctx)
	w.upstream(t, "someone else", map[string]string{allVarsFile: "ntp: other\n"})
	if err := w.repo.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	_ = st
	_ = c
	_, err := w.repo.Apply(ctx, e, false)
	var ce *ConflictError
	if !errors.As(err, &ce) || ce.Reason != "changed" || len(ce.Files) != 1 || ce.Files[0] != allVarsFile {
		t.Fatalf("%v", err)
	}
	if got := w.audit.outcomes(); got[len(got)-1] != "conflict" {
		t.Fatalf("%v", got)
	}
}

// all.yml is not reachable by any other edit, and the variables are refused in the other places.
func TestSSHAdminVarsAreOnlyEditedThroughTheirEditor(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWFix(t, true)
	a, _, _ := someKeys(t)
	// the generic edit path does not take group_vars/all.yml, with or without the variables
	for _, body := range []string{"infra_ssh_admin_keys: []\n", "ntp: x\n"} {
		e := w.rawEdit(allVarsFile, body)
		e.Files[0].Base = ""
		if _, err := w.repo.Apply(ctx, e, true); err == nil || errors.Is(err, ErrNoChange) {
			t.Errorf("%q: %v", body, err)
		}
	}
	// host_vars and hosts.yml
	hv := w.rawEdit(aPath, wVarsA+"infra_ssh_admin_hosts: [a]\n")
	pv, err := w.repo.Apply(ctx, hv, true)
	if err != nil || !pv.Blocked {
		t.Fatalf("host_vars: %v %+v", err, pv)
	}
	found := false
	for _, i := range pv.Issues {
		if i.Code == "vars.infra_key" && i.Params["name"] == "infra_ssh_admin_hosts" && strings.Contains(i.Message, "/infra/ssh-keys") {
			found = true
		}
	}
	if !found {
		t.Fatalf("%+v", pv.Issues)
	}
	inv := w.rawEdit("inventory/hosts.yml", strings.Replace(wInv, "    derp:\n", "    derp:\n      vars:\n        infra_ssh_admin_keys: []\n", 1))
	if pv, err := w.repo.Apply(ctx, inv, true); err != nil || !pv.Blocked {
		t.Fatalf("hosts.yml: %v %+v", err, pv)
	}
	// the directory form of the all group is not the file the role reads either
	w.upstream(t, "all directory", map[string]string{"inventory/group_vars/all/ssh.yml": "infra_ssh_admin_keys: []\n"})
	if err := w.repo.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	found = false
	for _, i := range Validate(dirTree{w.repo}, DefaultRules(), nil) {
		found = found || i.Code == "ssh.location"
	}
	if !found {
		t.Fatal("group_vars/all/ssh.yml")
	}
	// the dedicated edit cannot be pointed at another file
	e := w.sshEdit(t, []SSHAdminKey{a}, []string{"a"})
	e.Files[0].Path = "inventory/group_vars/derp.yml"
	if _, err := w.repo.Apply(ctx, e, true); err == nil {
		t.Fatal("another group_vars file")
	}
	// an Edit written outside SSHAdminEdit cannot claim the right
	e2 := w.rawEdit(allVarsFile, "x: 1\n")
	if _, err := w.repo.Apply(ctx, e2, true); err == nil {
		t.Fatal("all.yml by the raw path")
	}
	// the revert path still refuses all.yml (and so a commit of this editor)
	if _, err := w.repo.Apply(ctx, w.sshEdit(t, []SSHAdminKey{a}, []string{"a"}), false); err != nil {
		t.Fatal(err)
	}
	var rf *RefusedError
	if _, err := w.repo.Revert(ctx, w.log(t, "%H"), alice, false); !errors.As(err, &rf) || rf.Code != "not_editable" {
		t.Fatalf("%v", err)
	}
}

// An anonymised all.yml with the shapes of a real one (a folded scalar with more-indented lines, blank lines, comments, flow mappings, long token and pin values): a save
// changes the two variables and nothing else, however often it is repeated.
func realAllYML(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("testdata/all_group_vars.yml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRepeatedSavesOnTheRealAllYmlChangeOnlyTheTwoVariables(t *testing.T) {
	t.Parallel()
	orig := realAllYML(t)
	a, b, c := someKeys(t)
	sets := [][]SSHAdminKey{{a}, {a, b}, {b, c}, {c}, {a, c}}
	hostSets := [][]string{{"a"}, {"a", "b"}, {"b"}, nil, {"a"}}
	cur := []byte(orig)
	for i := range sets {
		out, err := SetSSHAdmin(cur, sets[i], hostSets[i])
		if err != nil {
			t.Fatalf("save %d: %v", i+1, err)
		}
		// everything before the first of the two variables is the original text exactly
		if !strings.HasPrefix(string(out), orig+"\n") {
			t.Fatalf("save %d changed the original text:\n%s", i+1, out)
		}
		rest := strings.TrimPrefix(string(out), orig+"\n")
		if !strings.HasPrefix(rest, sshKeysVar+":\n") {
			t.Fatalf("save %d: %q", i+1, rest)
		}
		got, hosts, _, err := SSHAdminOf(out)
		if err != nil || !reflect.DeepEqual(got, withoutComments(sets[i])) || (len(hostSets[i]) > 0 && !reflect.DeepEqual(hosts, hostSets[i])) {
			t.Fatalf("save %d: %v %v %v", i+1, err, got, hosts)
		}
		var before, after map[string]any
		_ = yaml.Unmarshal([]byte(orig), &before)
		_ = yaml.Unmarshal(out, &after)
		delete(after, sshKeysVar)
		delete(after, sshHostsVar)
		if !reflect.DeepEqual(before, after) {
			t.Fatalf("save %d changed other data", i+1)
		}
		cur = out
	}
}

// A layout the splice cannot edit is refused rather than re-encoded (yaml.v3 adds a newline to a folded scalar).
func TestAnUneditableLayoutIsRefusedNotReEncoded(t *testing.T) {
	t.Parallel()
	a, _, _ := someKeys(t)
	file := "folded: >-\n  one\n  two\ninfra_ssh_admin_keys:\n  - name: x\n    key: k\n# between\n  - name: y\n    key: k2\n"
	out, err := SetSSHAdmin([]byte(file), []SSHAdminKey{a}, []string{"a"})
	var ee *EditError
	if err == nil {
		// then it must have kept the data exactly
		var before, after map[string]any
		_ = yaml.Unmarshal([]byte(file), &before)
		_ = yaml.Unmarshal(out, &after)
		if before["folded"] != after["folded"] {
			t.Fatalf("other data changed:\n%s", out)
		}
		return
	}
	if !errors.As(err, &ee) {
		t.Fatalf("%v", err)
	}
}

func TestNamesHostsAndFromAreWrittenQuotedAndPlainOnesAreRefused(t *testing.T) {
	t.Parallel()
	a, b, _ := someKeys(t)
	a.Name, b.Name = "yes", "off"
	b.From = "1:2:3:4:5:6:7:8"
	out, err := SetSSHAdmin([]byte("x: 1\n"), []SSHAdminKey{a, b}, []string{"on", "no"})
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{`- name: "yes"`, `- name: "off"`, `from: "1:2:3:4:5:6:7:8"`, `- "on"`, `- "no"`} {
		if !strings.Contains(string(out), w) {
			t.Errorf("%s missing:\n%s", w, out)
		}
	}
	got, hosts, _, _ := SSHAdminOf(out)
	if got[0].Name != "yes" || got[1].From != "1:2:3:4:5:6:7:8" || !reflect.DeepEqual(hosts, []string{"on", "no"}) {
		t.Fatalf("%v %v", got, hosts)
	}
	tree := func(all string) memTree {
		m := goodTree()
		m["inventory/group_vars/all.yml"] = all
		return m
	}
	// quoted: no problem with the form (the hosts are not managed here, which is another issue)
	for _, i := range Validate(tree(string(out)), DefaultRules(), nil) {
		if i.Code == "ssh.plain_scalar" {
			t.Errorf("quoted: %+v", i)
		}
	}
	for name, c := range map[string]struct{ field, yaml string }{
		"name yes":         {"name", "infra_ssh_admin_keys:\n  - name: yes\n    key: \"" + a.Key + "\"\n"},
		"name Off":         {"name", "infra_ssh_admin_keys:\n  - name: Off\n    key: \"" + a.Key + "\"\n"},
		"name null":        {"name", "infra_ssh_admin_keys:\n  - name: null\n    key: \"" + a.Key + "\"\n"},
		"name tilde":       {"name", "infra_ssh_admin_keys:\n  - name: ~\n    key: \"" + a.Key + "\"\n"},
		"name hex":         {"name", "infra_ssh_admin_keys:\n  - name: 0x1f\n    key: \"" + a.Key + "\"\n"},
		"name date":        {"name", "infra_ssh_admin_keys:\n  - name: 2001-01-01\n    key: \"" + a.Key + "\"\n"},
		"from sexagesimal": {"from", "infra_ssh_admin_keys:\n  - name: x\n    key: \"" + a.Key + "\"\n    from: 1:2:3:4:5:6:7:8\n"},
		"host no":          {"host", "infra_ssh_admin_keys:\n  - name: x\n    key: \"" + a.Key + "\"\ninfra_ssh_admin_hosts:\n  - no\n"},
		"host y":           {"host", "infra_ssh_admin_keys:\n  - name: x\n    key: \"" + a.Key + "\"\ninfra_ssh_admin_hosts:\n  - y\n"},
	} {
		found := false
		for _, i := range Validate(tree(c.yaml), DefaultRules(), nil) {
			found = found || (i.Code == "ssh.plain_scalar" && i.Severity == SevError && i.Params["field"] == c.field)
			found = found || (c.field == "name" && (i.Code == "ssh.name") && strings.Contains(name, "null"))
		}
		if !found {
			t.Errorf("%s: not refused: %v", name, sshCodes(Validate(tree(c.yaml), DefaultRules(), nil)))
		}
	}
	// ordinary text is fine plain
	ok := "infra_ssh_admin_keys:\n  - name: alice-1\n    key: \"" + a.Key + "\"\n    from: 10.0.0.0/8\ninfra_ssh_admin_hosts:\n  - a\n"
	for _, i := range Validate(tree(ok), DefaultRules(), nil) {
		if i.Code == "ssh.plain_scalar" {
			t.Errorf("%+v", i)
		}
	}
}

// A comment in the key line is not written, and a commented key is scanned like any value.
func TestKeyCommentsAreDropped(t *testing.T) {
	t.Parallel()
	k := SSHAdminKey{Name: "a", Key: keyLine(t, "ed25519", "someone@host free text")}
	out, err := SetSSHAdmin(nil, []SSHAdminKey{k}, nil)
	if err != nil || strings.Contains(string(out), "someone") {
		t.Fatalf("%v\n%s", err, out)
	}
	m := goodTree()
	m["inventory/group_vars/all.yml"] = "infra_ssh_admin_keys:\n  - name: a\n    key: \"" + k.Key + "\"\n"
	found := false
	for _, i := range Validate(m, DefaultRules(), nil) {
		found = found || i.Code == "secret.found"
	}
	if !found {
		t.Fatal("a key with a comment is scanned as text")
	}
}

// The role checks hosts against the group named managed, whatever the rules call theirs.
func TestHostsAreCheckedAgainstTheLiteralManagedGroup(t *testing.T) {
	t.Parallel()
	a, _, _ := someKeys(t)
	m := goodTree()
	m["inventory/hosts.yml"] = strings.Replace(goodInv, "managed:", "fleet:", 1)
	m["inventory/group_vars/all.yml"] = "infra_ssh_admin_keys:\n  - name: x\n    key: \"" + a.Key + "\"\ninfra_ssh_admin_hosts: [\"a\"]\n"
	rules := DefaultRules()
	rules.ManagedGroup = "fleet"
	found := false
	for _, i := range Validate(m, rules, nil) {
		found = found || i.Code == "ssh.host_unmanaged"
	}
	if !found {
		t.Fatal("a host of fleet is not in managed")
	}
}

// With the real all.yml (confirm-level findings in content the edit does not touch) a save needs no confirmation and the
// commit carries no secret-scan trailer; the audit action never carries unvalidated names or hosts.
func TestSaveOnTheRealAllYmlNeedsNoConfirmationAndTheAuditActionIsSafe(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWFix(t, true)
	w.upstream(t, "all.yml", map[string]string{allVarsFile: realAllYML(t)})
	if err := w.repo.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	findings := 0
	for _, i := range Validate(dirTree{w.repo}, DefaultRules(), nil) {
		if i.Code == "secret.found" {
			findings++
		}
	}
	if findings == 0 {
		t.Fatal("the sample file is meant to hold confirm-level secret findings")
	}
	a, b, _ := someKeys(t)
	out, err := w.repo.Apply(ctx, w.sshEdit(t, []SSHAdminKey{a, b}, []string{"a"}), false)
	if err != nil || out.Commit == "" {
		t.Fatalf("%v %+v", err, out)
	}
	if msg := w.log(t, "%B"); strings.Contains(msg, "Secret-scan") {
		t.Fatalf("%s", msg)
	}
	if got := git(t, w.bare, "show", "HEAD:"+allVarsFile); !strings.HasPrefix(got, strings.TrimRight(realAllYML(t), "\n")) {
		t.Fatal("the original text changed")
	}
	// a refused edit is audited with placeholders for what was not validated
	bad := SSHAdminKey{Name: "Bad;Name", Key: "ssh-ed25519 AAAA"}
	if _, err := w.repo.Apply(ctx, w.sshEdit(t, []SSHAdminKey{a, bad}, []string{"a", "evil;host"}), false); err == nil {
		t.Fatal("refused edit expected")
	}
	w.audit.mu.Lock()
	defer w.audit.mu.Unlock()
	last := w.audit.e[len(w.audit.e)-1]
	if last.Outcome != "validation_failed" || !strings.Contains(last.Action, "(invalid name)") || !strings.Contains(last.Action, "(unknown host)") || strings.Contains(last.Action, "Bad;Name") || strings.Contains(last.Action, "evil") {
		t.Fatalf("%+v", last)
	}
}

// A one-line flow list becomes the block form; the rest of the (anonymised) file keeps its text.
func TestFlowListOnTheKeyLineBecomesBlockFormOnTheSampleFile(t *testing.T) {
	t.Parallel()
	a, _, _ := someKeys(t)
	orig := realAllYML(t)
	for _, tail := range []string{"infra_ssh_admin_hosts: [beta]   # where\n", "infra_ssh_admin_hosts: []\n"} {
		file := orig + "\n" + tail + "after: 1\n"
		out, err := SetSSHAdmin([]byte(file), []SSHAdminKey{a}, []string{"beta", "alpha"})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(string(out), orig+"\n") || !strings.Contains(string(out), "after: 1\n") {
			t.Fatalf("%s", out)
		}
		_, hosts, _, _ := SSHAdminOf(out)
		if !reflect.DeepEqual(hosts, []string{"beta", "alpha"}) || !strings.Contains(string(out), "infra_ssh_admin_hosts:") || strings.Contains(string(out), "[beta]") {
			t.Fatalf("%v\n%s", hosts, out)
		}
		if strings.Contains(tail, "# where") && !strings.Contains(string(out), "infra_ssh_admin_hosts:   # where\n") {
			t.Fatalf("the comment: %s", out)
		}
	}
}

func TestSaveThatOnlyDropsKeyCommentsSaysSo(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWFix(t, true)
	a, _, _ := someKeys(t)
	commented := a
	commented.Key = a.Key + " me@laptop"
	w.upstream(t, "all.yml", map[string]string{allVarsFile: "infra_ssh_admin_keys:\n  - name: \"alice-laptop\"\n    key: \"" + commented.Key + "\"\ninfra_ssh_admin_hosts:\n  - \"a\"\n"})
	if err := w.repo.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	out, err := w.repo.Apply(ctx, w.sshEdit(t, []SSHAdminKey{commented}, []string{"a"}), false)
	if err != nil || out.Commit == "" {
		t.Fatalf("%v %+v", err, out)
	}
	if got := w.log(t, "%s"); got != "infra(group_vars/all): ssh admin keys ~alice-laptop (comment dropped)" {
		t.Fatalf("%s", got)
	}
}

// A save that cannot keep the rest of the file is refused (never re-encoded), and a file that is not one plain
// document with a mapping on top is refused before anything is spliced.
func TestSetSSHAdminRefusesWhatItCannotKeep(t *testing.T) {
	t.Parallel()
	a, _, _ := someKeys(t)
	for name, file := range map[string]string{
		"extra document":      "pre: 1\ninfra_ssh_admin_hosts: [a]\n...\npost: 2\n",
		"second document":     "pre: 1\n---\npost: 2\n",
		"duplicate key":       "x: 1\nx: 2\n",
		"two-line flow list":  "pre: 1\ninfra_ssh_admin_hosts: [a,\n  b]\npost: 2\n",
		"a string, not list":  "infra_ssh_admin_hosts: \"[a]\"\npost: 2\n",
		"one flow mapping":    "{pre: 1, post: 2}\n",
		"comment at column 0": "infra_ssh_admin_keys:\n  - name: old\n    key: \"" + keyLine(t, "ed25519", "") + "\"\n# between\n  - name: old2\n    key: \"" + keyLine(t, "ed25519", "") + "\"\nz: 1\n",
		"text after the list": "infra_ssh_admin_hosts: [a] x\n",
	} {
		out, err := SetSSHAdmin([]byte(file), []SSHAdminKey{a}, []string{"a"})
		var ee *EditError
		if err == nil || !errors.As(err, &ee) {
			t.Errorf("%s: %v %q", name, err, out)
		}
	}
}

func TestFlowListKeepsItsCommentWithBracketsInIt(t *testing.T) {
	t.Parallel()
	a, _, _ := someKeys(t)
	for _, tail := range []string{"# see [docs]", "# a ] b", ""} {
		file := "pre: 1\ninfra_ssh_admin_hosts: [\"a]\", 'b'']'] " + tail + "\npost: 2\n"
		out, err := SetSSHAdmin([]byte(file), []SSHAdminKey{a}, []string{"a"})
		if err != nil {
			t.Fatalf("%q: %v", tail, err)
		}
		want := "infra_ssh_admin_hosts:"
		if tail != "" {
			want += "   " + tail
		}
		if !strings.Contains(string(out), want+"\n") || !strings.Contains(string(out), "post: 2\n") || strings.Contains(string(out), "']'") {
			t.Errorf("%q: %s", tail, out)
		}
	}
}

// A quote opens a string only where an item starts: inside a plain item it is a literal character.
func TestFlowListQuotesOpenOnlyAtTheStartOfAnItem(t *testing.T) {
	t.Parallel()
	a, _, _ := someKeys(t)
	for line, comment := range map[string]string{
		"[it's, x] # it's here]":     "# it's here]",
		"[a'b, \"x' ] # y\", z] # c": "# c",
	} {
		out, err := SetSSHAdmin([]byte("pre: 1\ninfra_ssh_admin_hosts: "+line+"\npost: 2\n"), []SSHAdminKey{a}, []string{"a"})
		if err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		if !strings.Contains(string(out), "infra_ssh_admin_hosts:   "+comment+"\n  - \"a\"\n") {
			t.Errorf("%q: %s", line, out)
		}
	}
}

// An ECDSA blob does not end on a base64 boundary, so its last character has unused bits. Were they ignored, one key
// could be written several ways with one fingerprint and pass the duplicate check, which compares the text.
func TestInspectSSHKeyRefusesUnusedBase64Bits(t *testing.T) {
	t.Parallel()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	line := keyLine(t, "ecdsa", "")
	body := strings.TrimRight(line, "=")
	if body == line {
		t.Fatalf("expected padding: %s", line)
	}
	last := strings.IndexByte(alphabet, body[len(body)-1])
	other := body[:len(body)-1] + string(alphabet[last^1]) + line[len(body):]
	_, b64, _ := strings.Cut(other, " ")
	if _, err := base64.StdEncoding.DecodeString(b64); err != nil {
		t.Fatal("a lenient decoder should read it: ", err)
	}
	if _, iss := InspectSSHKey(other); iss == nil || iss.Code != "ssh.key_decode" {
		t.Fatalf("%v", iss)
	}
}
