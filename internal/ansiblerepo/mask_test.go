package ansiblerepo

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"regexp"
	"strings"
	"testing"
)

// Every value that must never be shown starts with "zq", so a leak is one string search.
var maskCases = map[string]struct {
	in    string
	shows []string // lines that must stay visible
}{
	"scalar":            {"ip: 1\napi_token: zqAAA111\nport: 2\n", []string{"ip: 1", "api_token: (hidden-1)", "port: 2"}},
	"quoted key":        {"\"api_token\": zqAAA111\nip: 1\n", []string{"\"api_token\": (hidden-1)"}},
	"block scalar":      {"api_token: |\n  zqline1\n  # zqline2\n\n  zqline3\nip: 1\n", []string{"api_token: (hidden-1)", "ip: 1"}},
	"block then note":   {"api_token: >-\n  zqfold\n# plain note\nip: 1\n", []string{"api_token: (hidden-1)", "# plain note"}},
	"pem":               {"ip: 1\nssh: |\n  -----BEGIN OPENSSH PRIVATE KEY-----\n  zqpembody\n  -----END OPENSSH PRIVATE KEY-----\nz: 2\n", []string{"ssh: (hidden-1)", "z: 2"}},
	"quoted column 0":   {"api_token: \"zqfirst\nzqsecond\"\nip: 1\n", []string{"api_token: (hidden-1)", "ip: 1"}},
	"plain multi-line":  {"api_token: zqfirst\n  zqsecond\n\n  zqthird\nip: 1\n", []string{"api_token: (hidden-1)", "ip: 1"}},
	"list under secret": {"tokens:\n- zqone1\n- zqtwo2\nip: 1\n", []string{"tokens: (hidden-1)", "ip: 1"}},
	"map under secret":  {"credentials:\n  user: zqbob\n  deep:\n    a: [zqc]\n\nip: 1\n", []string{"credentials: (hidden-1)", "ip: 1"}},
	"nested":            {"features:\n  demo:\n    name: x\n    token: zqAAA111\n    port: 1\n", []string{"    token: (hidden-1)", "    port: 1"}},
	"sequence":          {"users:\n  - name: a\n    password: zqpw01\n  - token: zqpw02\n    name: b\n  - -----BEGIN PRIVATE KEY----- zqx\n", []string{"    password: (hidden-1)", "  - token: (hidden-2)", "    name: b", "  - (hidden-3)"}},
	"dash alone":        {"users:\n  -\n    password: zqpw01\n  -\n    ghp_note\n", []string{"    password: (hidden-1)"}},
	"flow map":          {"a: {user: zqu, token: zqAAA111}\nb: [1, 2]\n", []string{"a: (hidden-1)", "b: [1, 2]"}},
	"comments":          {"# head\n\n# token: zqAAA111\n# more zqBBB222\nip: 1\n  # password=zqCCC333\nport: 2 # secret: zqDDD444\n", []string{"# head", "# (hidden-1)", "ip: 1", "  # (hidden-2)", "port: (hidden-3)"}},
	"comment below":     {"api_token: zqAAA111\n# keep me\n\nip: 1\n", []string{"api_token: (hidden-1)", "# keep me"}},
	"crlf":              {"ip: 1\r\napi_token: |\r\n  zqAAA111\r\nz: 2\r\n", []string{"api_token: (hidden-1)\r", "z: 2\r"}},
	"no final newline":  {"ip: 1\napi_token: zqAAA111", []string{"api_token: (hidden-1)"}},
	"tabs":              {"api_token:\tzqAAA111\t# x\nip:\t1\n", []string{"api_token: (hidden-1)", "ip:\t1"}},
	"trailing blanks":   {"api_token: zqAAA111\n\n\n", []string{"api_token: (hidden-1)"}},
	"block in list":     {"l:\n  - |\n    -----BEGIN PRIVATE KEY-----\n    zqpembody\n    -----END PRIVATE KEY-----\n  - ok\n", []string{"  - (hidden-1)", "  - ok"}},
	"secret in note":    {"note: |\n  password: zqAAA111\n  text\nip: 1\n", []string{"note: (hidden-1)", "ip: 1"}},
	"anchor":            {"user: &u zqAAA111\npassword: *u\n", []string{"user: (hidden-1)"}},
	"unicode":           {"é: {a: 1}\nñ_token: zqAAA111\n", []string{"ñ_token: (hidden-1)"}},
}

// maskFile, unmaskFile and unifiedDiff are the mask, the edit and the diff of stored files.
func maskFile(b []byte) (masked []byte, kept []keptBlock, ok bool) {
	v := viewFile(b, true)
	switch {
	case v.mask != nil:
		return v.mask.text, v.mask.kept, true
	case v.parts != nil && !v.withheld:
		return b, nil, true
	}
	return nil, nil, false
}

func unmaskFile(cur, edited []byte) ([]byte, error) {
	v := viewFile(cur, true)
	if v.withheld || v.parts == nil {
		return nil, errNotMasked
	}
	return v.parts.unmask(cur, edited)
}

func unifiedDiff(path string, before, after []byte) FileDiff {
	d, _ := compareFiles(path, before, after, true)
	return d
}

var markRe = regexp.MustCompile(`\(hidden\):[0-9a-f]{6}`)

// unmarked is a diff without the marks of its hidden lines, which differ in every diff.
func unmarked(d string) string { return markRe.ReplaceAllString(d, Hidden) }

func hiddenAlike(a, b []byte) bool {
	return sameHidden(viewFile(a, false).parts, viewFile(b, false).parts)
}

func TestMaskFile(t *testing.T) {
	t.Parallel()
	for name, c := range maskCases {
		masked, kept, ok := maskFile([]byte(c.in))
		if !ok {
			t.Errorf("%s: not masked", name)
			continue
		}
		if strings.Contains(string(masked), "zq") || len(kept) == 0 {
			t.Errorf("%s: leaks:\n%q", name, masked)
		}
		have := "\n" + string(masked) + "\n"
		for _, l := range c.shows {
			if !strings.Contains(have, "\n"+l+"\n") {
				t.Errorf("%s: line %q missing:\n%q", name, l, masked)
			}
		}
		// unchanged, as the API sends it back
		sent := strings.ReplaceAll(string(masked), "\r\n", "\n")
		if !strings.HasSuffix(sent, "\n") {
			sent += "\n"
		}
		for _, edited := range []string{string(masked), sent} {
			got, err := unmaskFile([]byte(c.in), []byte(edited))
			if err != nil || string(got) != c.in {
				t.Errorf("%s: round trip: %v\n%q", name, err, got)
			}
		}
		for _, d := range []string{
			unifiedDiff("inventory/host_vars/a.yml", nil, []byte(c.in)).Diff,
			unifiedDiff("inventory/host_vars/a.yml", []byte(c.in), []byte("ip: 9\n")).Diff,
			unifiedDiff("inventory/host_vars/a.yml", []byte(c.in), []byte(strings.Replace(c.in, "zq", "zqNEW", 1))).Diff,
		} {
			if strings.Contains(d, "zq") {
				t.Errorf("%s: diff leaks:\n%s", name, d)
			}
		}
		changed := strings.Replace(c.in, "zq", "zqNEW", 1)
		if hiddenAlike([]byte(c.in), []byte(changed)) {
			t.Errorf("%s: a changed value counts as the same", name)
		}
		if d := unifiedDiff("inventory/host_vars/a.yml", []byte(c.in), []byte(changed)).Diff; !strings.Contains(d, "\n-") {
			t.Errorf("%s: a changed value does not show as a change:\n%s", name, d)
		}
	}
}

func TestMaskFailsClosed(t *testing.T) {
	t.Parallel()
	for name, in := range map[string]string{
		"not yaml":         "api_token: [zqAAA111\n",
		"two documents":    "api_token: zqAAA111\n---\nb: 1\n",
		"marker":           "api_token: zqAAA111\nx: (hidden-1)\n",
		"bare marker":      "api_token: zqAAA111\n# (hidden)\n",
		"duplicate keys":   "api_token: zqAAA111\napi_token: zqBBB222\n",
		"flow root":        "{api_token: zqAAA111}\n",
		"value elsewhere":  "api_token: zqAAA111\nother: zqAAA111\n",
		"secret as key":    "ghp_abcdefghijklmnopqrstuvwxyz012345: 1\n",
		"lone CR":          "api_token: zqAAA111\rb: 1\n",
		"hash in quoted":   "api_token: \"zqfirst\n#zqsecond\"\nip: 1\n",
		"complex key":      "? api_token\n: zqAAA111\n",
		"byte order mark":  "\ufeffapi_token: zqAAA111\n",
		"unicode newline":  "api_token: zqAAA111\u2028b: 1\n",
		"nothing":          "",
		"not a mapping":    "- zqAAA111\n",
		"keep chomping":    "api_token: |+\n  zqAAA111\n\n\nip: 1\n",
		"note about value": "api_token: zqAAA111\n# was zqAAA111\n",
	} {
		masked, _, ok := maskFile([]byte(in))
		if ok && (strings.Contains(string(masked), "zq") || name != "keep chomping" && name != "hash in quoted") {
			t.Errorf("%s: masked:\n%q", name, masked)
		}
		if d := unifiedDiff("inventory/host_vars/a.yml", []byte(in), []byte("ip: 9\n")).Diff; strings.Contains(d, "zqsecond") {
			t.Errorf("%s: diff:\n%s", name, d)
		}
	}
}

const maskEditFile = "ip: 1\n# token: zqAAA111\napi_token: |\n  zqBBB222\nother:\n  password: zqCCC333\nnote: |\n  hello\n"

func TestUnmaskEdits(t *testing.T) {
	t.Parallel()
	masked, _, ok := maskFile([]byte(maskEditFile))
	m := string(masked)
	if !ok || m != "ip: 1\n# (hidden-1)\napi_token: (hidden-2)\nother:\n  password: (hidden-3)\nnote: |\n  hello\n" {
		t.Fatalf("%q", m)
	}
	rep := func(old, new string) string { return strings.Replace(m, old, new, 1) }
	for name, c := range map[string]struct{ edited, want string }{
		"before":  {"new: 1\n" + m, "new: 1\n" + maskEditFile},
		"between": {rep("other:\n", "x: 2\nother:\n"), strings.Replace(maskEditFile, "other:\n", "x: 2\nother:\n", 1)},
		"after":   {m + "z: 3\n", maskEditFile + "z: 3\n"},
		"sibling": {rep("ip: 1", "ip: 2"), strings.Replace(maskEditFile, "ip: 1", "ip: 2", 1)},
		"inside":  {rep("note: |", "  user: bob\nnote: |"), strings.Replace(maskEditFile, "note: |", "  user: bob\nnote: |", 1)},
	} {
		got, err := unmaskFile([]byte(maskEditFile), []byte(c.edited))
		if err != nil || string(got) != c.want {
			t.Errorf("%s: %v\n%q", name, err, got)
		}
	}
	for name, edited := range map[string]string{
		"removed":          rep("api_token: (hidden-2)\n", ""),
		"all removed":      "ip: 1\n",
		"edited":           rep("api_token: (hidden-2)", "api_token: mine"),
		"renumbered":       rep("(hidden-2)", "(hidden-7)"),
		"renamed":          rep("api_token: (hidden-2)", "api_tokens: (hidden-2)"),
		"reindented":       rep("  password: (hidden-3)", "    password: (hidden-3)"),
		"moved":            rep("api_token: (hidden-2)\n", "") + "api_token: (hidden-2)\n",
		"duplicated":       rep("api_token: (hidden-2)\n", "api_token: (hidden-2)\napi_token: (hidden-2)\n"),
		"reordered":        "ip: 1\napi_token: (hidden-2)\n# (hidden-1)\nother:\n  password: (hidden-3)\nnote: |\n  hello\n",
		"into a block":     rep("# (hidden-1)\n", "") + "  # (hidden-1)\n",
		"token into block": rep("other:\n  password: (hidden-3)\n", "other:\n") + "  password: (hidden-3)\n",
		"parent renamed":   rep("other:\n", "another:\n"),
		"parent added":     rep("other:\n", "other: 1\nwrap:\n"),
		"extended":         rep("api_token: (hidden-2)\n", "api_token: (hidden-2)\n  more\n"),
		"new secret":       m + "db_password: zqNEW999\n",
		"new comment":      m + "# password: zqNEW999\n",
		"second marker":    m + "x: \"(hidden-9)\"\n",
		"not yaml":         m + "[\n",
		"second document":  m + "---\na: 1\n",
	} {
		got, err := unmaskFile([]byte(maskEditFile), []byte(edited))
		if err == nil {
			t.Errorf("%s: accepted:\n%q", name, got)
		} else if strings.Contains(err.Error(), "zq") {
			t.Errorf("%s: the error quotes a value", name)
		}
	}
	if _, err := EditRaw([]byte("ip: 1\n"), []byte("a: (hidden-1)\n")); err == nil {
		t.Error("a placeholder in a file with nothing hidden")
	}
}

func TestMaskGenerated(t *testing.T) {
	t.Parallel()
	r := rand.New(rand.NewSource(1))
	n := 0
	secret := func() string { n++; return fmt.Sprintf("zq%05d", n) }
	keys := []string{"a", "name", "token", "password", "list", "private_key", "b c", "\"q\""}
	var gen func(sb *strings.Builder, pad string, depth int, under bool)
	gen = func(sb *strings.Builder, pad string, depth int, under bool) {
		used := map[string]bool{}
		for range 1 + r.Intn(4) {
			k := keys[r.Intn(len(keys))]
			if used[k] {
				continue
			}
			used[k] = true
			hid := under || secretKeyRe.MatchString(k)
			val := func() string {
				if hid {
					return secret()
				}
				return "v" + fmt.Sprint(r.Intn(9))
			}
			if r.Intn(5) == 0 {
				fmt.Fprintf(sb, "%s# %s\n", pad, []string{"note", "token: " + secret()}[r.Intn(2)])
			}
			switch c := r.Intn(8); {
			case c == 0 && depth < 3:
				fmt.Fprintf(sb, "%s%s:\n", pad, k)
				gen(sb, pad+"  ", depth+1, hid)
			case c == 1:
				fmt.Fprintf(sb, "%s%s: |\n%s  %s\n\n%s  %s\n", pad, k, pad, val(), pad, val())
			case c == 2:
				fmt.Fprintf(sb, "%s%s:\n%s- %s\n%s- x: %s\n%s  token: %s\n", pad, k, pad, val(), pad, val(), pad, secret())
			case c == 3:
				fmt.Fprintf(sb, "%s%s: \"%s\n%s\"\n", pad, k, val(), val())
			case c == 4:
				fmt.Fprintf(sb, "%s%s: [%s, %s]\n", pad, k, val(), val())
			case c == 5:
				fmt.Fprintf(sb, "%s%s: %s # why\n\n", pad, k, val())
			default:
				fmt.Fprintf(sb, "%s%s: %s\n", pad, k, val())
			}
		}
	}
	done := 0
	for range 3000 {
		var sb strings.Builder
		gen(&sb, "", 0, false)
		in := sb.String()
		if r.Intn(4) == 0 {
			in = strings.ReplaceAll(in, "\n", "\r\n")
		}
		if r.Intn(4) == 0 {
			in = strings.TrimRight(in, "\r\n")
		}
		masked, _, ok := maskFile([]byte(in))
		if !ok {
			continue
		}
		done++
		if strings.Contains(string(masked), "zq") {
			t.Fatalf("leak:\n%q\n%q", in, masked)
		}
		got, err := unmaskFile([]byte(in), masked)
		if err != nil || string(got) != in {
			t.Fatalf("round trip: %v\n%q\n%q", err, in, got)
		}
	}
	if done < 2700 {
		t.Errorf("only %d of 3000 files were masked", done)
	}
}

func TestEditFeatureAroundHiddenValues(t *testing.T) {
	t.Parallel()
	in := []byte("ip: 1\nfeatures:\n  demo:\n    name: x\n    hub_token: zqAAA111\n  other:\n    name: y\n")
	for name, c := range map[string]struct {
		feature  string
		enabled  bool
		settings []Setting
		known    []string
		ok       bool
	}{
		"update around":  {"demo", true, []Setting{{Name: "name", Value: "z"}}, []string{"name"}, true},
		"other off":      {"other", false, nil, nil, true},
		"new feature on": {"third", true, []Setting{{Name: "name", Value: "z"}}, []string{"name"}, true},
		"holder off":     {"demo", false, nil, nil, false},
		"value reset":    {"demo", true, nil, []string{"hub_token"}, false},
		"value replaced": {"demo", true, []Setting{{Name: "hub_token", Value: "mine"}}, []string{"hub_token"}, false},
		"new secret":     {"other", true, []Setting{{Name: "api_token", Value: "zqNEW999"}}, []string{"api_token"}, false},
	} {
		out, err := EditFeature(in, c.feature, c.enabled, c.settings, c.known)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
		if err == nil && !hiddenAlike(in, out) {
			t.Errorf("%s: hidden parts changed\n%s", name, out)
		}
		if err != nil && strings.Contains(err.Error(), "zq") {
			t.Errorf("%s: the error quotes a value", name)
		}
	}
}

func TestHiddenValuesThroughTheRepo(t *testing.T) {
	t.Parallel()
	w := newWFix(t, true)
	ctx := context.Background()
	// a value the secret scan reports too
	const value = "ghp_zq0123456789abcdefghijklmnopqrstuv"
	seed := "ip: 100.64.0.2\napi_token: " + value + "\n"
	w.upstream(t, "a secret in b", map[string]string{"inventory/host_vars/b.yml": seed})
	if err := w.repo.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	const b = "inventory/host_vars/b.yml"
	fs, err := w.repo.HostFile(ctx, "b")
	if err != nil || !fs.Masked || fs.Hidden != 1 || strings.Contains(fs.Content, "zq") {
		t.Fatalf("%v %+v", err, fs)
	}
	edit := func(content string) Edit {
		return Edit{Scope: "host_vars/b", Action: "edit", Who: alice, Files: []FileEdit{{Path: b, Base: w.baseOf(b),
			Make: func(cur []byte) ([]byte, error) { return EditRaw(cur, []byte(content)) }}}}
	}
	next := fs.Content + "extra: 1\n"
	for _, preview := range []bool{true, false} {
		out, err := w.repo.Apply(ctx, edit(next), preview)
		if err != nil {
			t.Fatal(err)
		}
		if out.Blocked || strings.Contains(out.Diffs[0].Diff, "zq") {
			t.Fatalf("%+v", out)
		}
		found := false
		for _, i := range out.Issues {
			if i.Code == "secret.found" {
				found = true
				if i.Severity != SevWarning {
					t.Fatalf("%+v", i)
				}
			}
		}
		if !found {
			t.Fatalf("the scan did not report the old value: %+v", out.Issues)
		}
	}
	if got := git(t, w.bare, "show", "HEAD:"+b); !strings.HasPrefix(got, strings.TrimSuffix(seed, "\n")) || !strings.Contains(got, "extra: 1") {
		t.Fatalf("%q", got)
	}
	if strings.Contains(w.log(t, "%B"), "Secret-scan") {
		t.Fatalf("%s", w.log(t, "%B"))
	}
	edited := w.log(t, "%H")

	// a new secret still blocks: one the page would hide is refused as an edit,
	// one only the scan knows by the checks
	fs, _ = w.repo.HostFile(ctx, "b")
	var ee *EditError
	if _, err := w.repo.Apply(ctx, edit(fs.Content+"thing: ghp_NEWNEWNEWNEWNEWNEWNEWNEWNEWNEW12\n"), false); !errors.As(err, &ee) {
		t.Fatalf("%v", err)
	}
	var ve *ValidationError
	if _, err := w.repo.Apply(ctx, edit(fs.Content+"thing: AKIAQ3EGRT5Y7U2WXZ4B\n"), false); !errors.As(err, &ve) {
		t.Fatalf("%v", err)
	}

	// an edit from an old base is a conflict whose diff shows no value
	stale := edit(fs.Content + "mine: 1\n")
	stale.Files[0].Base = "0000000000000000000000000000000000000000"
	var ce *ConflictError
	if _, err := w.repo.Apply(ctx, stale, true); !errors.As(err, &ce) || len(ce.Diffs) != 1 || strings.Contains(ce.Diffs[0].Diff, "zq") {
		t.Fatalf("%v %+v", err, ce)
	}

	// reverting the edit leaves the hidden value where it is
	out, err := w.repo.Revert(ctx, edited, alice, false)
	if err != nil || strings.Contains(out.Diffs[0].Diff, "zq") {
		t.Fatalf("%v %+v", err, out)
	}
	if got := git(t, w.bare, "show", "HEAD:"+b); got != strings.TrimSuffix(seed, "\n") && got != seed {
		t.Fatalf("%q", got)
	}
}

const awsLooking = "AKIAQ3EGRT5Y7U2WXZ4B" // the scan knows it, hide does not

func TestTrailingCommentsBelongToAHiddenValue(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ in, want string }{
		"deeper than the key":   {"tokens:\n  - zq1111\n  # - zqOLD1\nport: 2\n", "tokens: (hidden-1)\nport: 2\n"},
		"at the dash column":    {"tokens:\n- zq1111\n# - zqOLD1\nport: 2\n", "tokens: (hidden-1)\nport: 2\n"},
		"in a mapping":          {"credentials:\n  user: zqbob\n\n    # zqOLD1\n\n# note\nport: 2\n", "credentials: (hidden-1)\n\n# note\nport: 2\n"},
		"at the key's column":   {"x:\n  tokens:\n    - zq1111\n  # note\n  port: 2\n", "x:\n  tokens: (hidden-1)\n  # note\n  port: 2\n"},
		"left of the key":       {"x:\n  tokens:\n    - zq1111\n# note\nport: 2\n", "x:\n  tokens: (hidden-1)\n# note\nport: 2\n"},
		"last in the file":      {"tokens:\n  - zq1111\n  # zqOLD1", "tokens: (hidden-1)"},
		"below a value visible": {"list:\n  - 1111\n  # - 2222\ntoken: zq1\n", "list:\n  - 1111\n  # - 2222\ntoken: (hidden-1)\n"},
	} {
		masked, _, ok := maskFile([]byte(c.in))
		if !ok || string(masked) != c.want {
			t.Errorf("%s: %v %q", name, ok, masked)
			continue
		}
		if got, err := unmaskFile([]byte(c.in), masked); err != nil || string(got) != c.in {
			t.Errorf("%s: round trip: %v %q", name, err, got)
		}
	}
}

// The parser joins comments that stand apart, and hide hides all of them: a mask that shows one is refused.
func TestMaskCoversTheCommentsHideHides(t *testing.T) {
	t.Parallel()
	in := "b:\r\n- x: 1\r\n  password: p\r\n# zq19676z\r\n- \r\n  v\r\n# password: q\r\n"
	doc, _, iss := parseMapDoc("", []byte(in))
	values, joined := hiddenValues(doc), false
	for _, v := range values {
		joined = joined || v.comment && strings.Contains(v.value, "zq19676z")
	}
	if len(iss) > 0 || !joined {
		t.Fatalf("the parser no longer joins these comments: %v", values)
	}
	if masked, _, ok := maskFile([]byte(in)); ok {
		t.Fatalf("%q", masked)
	}
	// a line that is also elsewhere, such as a rule, is no reason to refuse
	if masked, _, ok := maskFile([]byte("# ----\n# token: zq1\n# ----\na: 1\n\n# ----\n# note\n# ----\nb: 1\n")); !ok || strings.Contains(string(masked), "zq") || !strings.Contains(string(masked), "# note") {
		t.Fatalf("%v %q", ok, masked)
	}
}

// What the editor answers must not tell whether typed text equals something hidden.
func TestUnmaskIsNoOracle(t *testing.T) {
	t.Parallel()
	const cur = "ip: 1\npassword: hunter777;\n# innocent line\n# token: zqAAA111\ncredentials:\n  user: zqbob\n"
	masked, _, ok := maskFile([]byte(cur))
	if !ok {
		t.Fatal("not masked")
	}
	for name, c := range map[string][2]string{ // the right guess, a wrong one
		"comment":          {"# hunter777;\n", "# hunter778;\n"},
		"value":            {"guess: hunter777;\n", "guess: hunter778;\n"},
		"nested value":     {"guess: zqbob\n", "guess: zqbab\n"},
		"comment line":     {"\n# innocent line\nz: 1\n", "\n# innocent lime\nz: 1\n"},
		"hidden key again": {"  user: 1\n", "  usar: 1\n"},
	} {
		right, err1 := unmaskFile([]byte(cur), []byte(string(masked)+c[0]))
		wrong, err2 := unmaskFile([]byte(cur), []byte(string(masked)+c[1]))
		if fmt.Sprint(err1) != fmt.Sprint(err2) {
			t.Errorf("%s: %v / %v", name, err1, err2)
		}
		if err1 == nil && (string(right) != cur+c[0] || string(wrong) != cur+c[1]) {
			t.Errorf("%s: %q %q", name, right, wrong)
		}
		if name != "hidden key again" && err1 != nil {
			t.Errorf("%s: refused: %v", name, err1)
		}
		if err1 == nil {
			// the preview's diff differs only in what was typed
			d1, shown1 := compareFiles(bVars, []byte(cur), right, false)
			d2, shown2 := compareFiles(bVars, []byte(cur), wrong, false)
			if !shown1 || !shown2 || strings.NewReplacer("hunter778", "hunter777", "zqbab", "zqbob", "lime", "line").Replace(unmarked(d2.Diff)) != unmarked(d1.Diff) {
				t.Errorf("%s: the diffs differ:\n%s\n%s", name, d1.Diff, d2.Diff)
			}
		}
	}
	// stored, the value shows elsewhere: nothing of the file is shown
	if v := viewFile([]byte(cur+"# hunter777;\n"), true); !v.withheld {
		t.Error("a hidden value that also shows elsewhere in the stored file")
	}
	in := []byte("features:\n  demo:\n    name: x\n    hub_token: zqAAA111\n")
	for _, guess := range []string{"zqAAA111", "zqAAA112"} {
		if _, err := EditFeature(in, "demo", true, []Setting{{Name: "name", Value: guess}}, []string{"name"}); err != nil {
			t.Errorf("feature: %v", err)
		}
	}
}

const bVars = "inventory/host_vars/b.yml"

// One rule says what of a file is shown, for the editor, the features, a revert and the host page.
func TestFilesThatAreNotOneMapping(t *testing.T) {
	t.Parallel()
	w := newWFix(t, true)
	ctx := context.Background()
	const base = "ip: 100.64.0.2\n"
	for _, c := range []struct {
		name, in string
		hidden   bool
		content  string // "" = nothing shown
	}{
		{"two documents", "ip: 1\n---\napi_token: zqAAA111\n", true, ""},
		{"two documents, nested", "ip: 1\n---\ntokens:\n  - zqAAA111\n", true, ""},
		{"first document", "tokens:\n  - zqAAA111\n---\nip: 1\n", true, ""},
		{"second document broken", "ip: 1\n---\ntokens:\n  - zqAAA111\nbad: [1\n", true, ""},
		{"not YAML", "api_token: zqAAA111\nbad: [1\n", true, ""},
		{"not YAML, nested", "tokens:\n  - zqAAA111\nbad: [1\n", true, ""},
		{"not YAML, flow", "x: {\"api_token\": zqAAA111\n", true, ""},
		{"a list", "- api_token: zqAAA111\n", true, ""},
		{"repeated key", "api_token: zqAAA111\nip: 1\nip: 2\n", true, ""},
		{"line in a note", "note: |\n  password: zqAAA111\n", true, "note: (hidden-1)\n"},
		{"two documents, nothing secret", "ip: 1\n---\nport: 2\n", false, "ip: 1\n---\nport: 2\n"},
		{"not YAML, nothing secret", "ip: 1\nport: [2\n", false, "ip: 1\nport: [2\n"},
		{"plain values", "use_token: true\napi_key: \"\"\ntokens: []\n", false, "use_token: true\napi_key: \"\"\ntokens: []\n"},
	} {
		w.upstream(t, c.name, map[string]string{bVars: c.in})
		if err := w.repo.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		broke := w.log(t, "%H")
		fs, err := w.repo.HostFile(ctx, "b")
		if err != nil {
			t.Fatal(err)
		}
		if fs.Content != c.content || (fs.Hidden > 0) != c.hidden || fs.Masked != (c.hidden && c.content != "") {
			t.Errorf("%s: %+v", c.name, fs)
		}
		editable := c.content != ""
		if _, err := EditRaw([]byte(c.in), []byte(c.content+"new: 1\n")); (err == nil) != editable {
			t.Errorf("%s: edit: %v", c.name, err)
		}
		if _, err := EditFeature([]byte(c.in), "demo", true, nil, nil); !editable && (err == nil || err.Error() != errNotMasked.Error()) {
			t.Errorf("%s: feature: %v", c.name, err)
		}
		if d, err := w.repo.Host("b"); err == nil && strings.Contains(fmt.Sprint(d.Vars, d.Features), "zq") {
			t.Errorf("%s: host page: %+v", c.name, d)
		} else if err == nil && strings.HasPrefix(c.name, "two documents") && c.hidden && (d.Vars != "" || d.Hidden == 0) {
			t.Errorf("%s: host page: %+v", c.name, d)
		}
		if d, err := w.repo.CommitDiff(ctx, broke); err != nil || strings.Contains(fmt.Sprint(d.Files), "zq") {
			t.Errorf("%s: commit diff: %v %+v", c.name, err, d)
		}
		// going back to a file with nothing hidden removes what is hidden now
		_, err = w.repo.Revert(ctx, broke, alice, true)
		var ee *EditError
		if errors.As(err, &ee) != c.hidden {
			t.Errorf("%s: revert: %v", c.name, err)
		}
		w.upstream(t, "back", map[string]string{bVars: base})
	}
}

func TestDiffOfABrokenFile(t *testing.T) {
	t.Parallel()
	const good, bad = "ip: 1\nport: 2\n", "ip: 1\nport: [2\n"
	for name, c := range map[string]struct {
		a, b  string
		shown bool
	}{
		"breaks":                     {good, bad, true},
		"repaired":                   {bad, good, true},
		"breaks beside hidden":       {"tokens:\n  - zq1\n" + good, bad, false},
		"repaired beside hidden":     {bad, "tokens:\n  - zq1\n" + good, false},
		"broken with a secret":       {good, "tokens:\n  - zq1\n" + bad, false},
		"two documents, no secret":   {good, good + "---\na: 1\n", true},
		"two documents and a secret": {good, good + "---\ntokens: [zq1]\n", false},
	} {
		d := unifiedDiff(bVars, []byte(c.a), []byte(c.b)).Diff
		if strings.Contains(d, "zq") || strings.Contains(d, "not shown") == c.shown {
			t.Errorf("%s:\n%s", name, d)
		}
	}
}

// A setting named like a secret that is a plain boolean is shown, so it can be switched.
func TestABooleanIsNotHidden(t *testing.T) {
	t.Parallel()
	in := []byte("features:\n  demo:\n    use_token: true # why\n    api_token: zq1\n")
	masked, _, ok := maskFile(in)
	if !ok || !strings.Contains(string(masked), "use_token: true # why") {
		t.Fatalf("%q", masked)
	}
	if _, err := EditFeature(in, "demo", true, []Setting{{Name: "use_token", Value: false}}, []string{"use_token"}); err != nil {
		t.Fatal(err)
	}
	if l := redactLine("use_token: true # password: zq1", nil); strings.Contains(l, "zq") {
		t.Fatalf("%q", l)
	}
}

func TestKeptSecretFindings(t *testing.T) {
	t.Parallel()
	const pg = "postgres://user:hunter2hunter@db/x"
	r := &Repo{}
	// as evaluate asks for them
	findings := func(old, next []byte) map[string]bool {
		a, b := viewFile(old, true).parts, viewFile(next, true).parts
		if !sameHidden(a, b) {
			return nil
		}
		return r.keptSecretFindings(bVars, old, next, b.places)
	}
	for name, c := range map[string]struct {
		old, add string // add goes at the end
		path     string // of the issue
		kept     bool
	}{
		// the place is new, though the lines are not
		"moved in a list":        {"b: 1\nl:\n  - v: " + awsLooking + " # password: foo\n", "", "l.1.v", false},
		"plain value":            {"api_token: " + awsLooking + "\n", "extra: 1\n", "api_token", true},
		"flow mapping":           {"m: {url: \"" + pg + "\", token: x}\n", "extra: 1\n", "m.url", true},
		"flow list":              {"m: [{token: x}, \"" + pg + "\"]\n", "extra: 1\n", "m.1", true},
		"trailing comment":       {"dsn: " + pg + " # password: foo\n", "extra: 1\n", "dsn", true},
		"block scalar":           {"api_token: abc\nnote: |\n  password: hunter2hunter\n", "extra: 1\n", "note", true},
		"a key in a hidden part": {"credentials:\n  " + awsLooking + ": abc\n", "extra: 1\n", "credentials", true},
		"outside, was there":     {"api_token: abc\ndsn: " + pg + "\n", "extra: 1\n", "dsn", false},
		"outside, new":           {"api_token: abc\n", "dsn: " + pg + "\n", "dsn", false},
		"a key outside":          {"api_token: abc\nm:\n  " + awsLooking + ": 1\n", "extra: 1\n", "m", false},
		// two places that read the same with dots: the new one is not hidden
		"shared dotted name":                  {"x:\n  id.k: " + awsLooking + " # password: foo\n", "x.id:\n  k: " + awsLooking + "\n", "x.id.k", false},
		"shared dotted name, the other order": {"x.id:\n  k: " + awsLooking + " # password: foo\n", "x:\n  id.k: " + awsLooking + "\n", "x.id.k", false},
		// a sibling of a hidden value whose path starts the same
		"longer name": {"dsn: a # password: foo\ndsn2: " + pg + "\n", "extra: 1\n", "dsn2", false},
	} {
		next := []byte(c.old + c.add)
		if c.add == "" {
			next = []byte(strings.Replace(c.old, "l:\n", "l:\n  - v: 1\n", 1))
		}
		got := findings([]byte(c.old), next)
		found := false
		for k, kept := range got {
			if strings.HasPrefix(k, "secret.found|"+bVars+"|"+c.path+"|") {
				found = true
				if kept != c.kept {
					t.Errorf("%s: kept %v", name, kept)
				}
			}
		}
		if !found && c.add != "" { // a moved part is not the same one: nothing is kept
			t.Errorf("%s: no finding at %s: %v", name, c.path, got)
		}
	}
	// a hidden part that changed keeps nothing
	if got := findings([]byte("api_token: "+awsLooking+"\n"), []byte("api_token: "+awsLooking[:19]+"C\n")); len(got) != 0 {
		t.Errorf("%v", got)
	}
}

func TestScanFindingsBesideHiddenPartsStillAsk(t *testing.T) {
	t.Parallel()
	w := newWFix(t, true)
	ctx := context.Background()
	w.upstream(t, "hidden", map[string]string{bVars: "ip: 100.64.0.2\napi_token: hunter5hunter\nnote: |\n  password: hunter2hunter\nm: {url: \"postgres://user:hunter2hunter@db/x\", token: x}\n"})
	if err := w.repo.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	try := func(add string) *Outcome {
		t.Helper()
		fs, err := w.repo.HostFile(ctx, "b")
		if err != nil || !fs.Masked {
			t.Fatalf("%v %+v", err, fs)
		}
		out, err := w.repo.Apply(ctx, Edit{Scope: "host_vars/b", Action: "edit", Who: alice, Files: []FileEdit{{Path: bVars, Base: fs.Base,
			Make: func(cur []byte) ([]byte, error) { return EditRaw(cur, []byte(fs.Content+add)) }}}}, true)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if out := try("extra: 1\n"); out.Blocked || hasConfirm(out.Issues) {
		t.Fatalf("%+v", out.Issues)
	}
	if out := try("text: \"pwd=hunter2hunter9\"\n"); !out.Blocked || !hasConfirm(out.Issues) {
		t.Fatalf("%+v", out.Issues)
	}
	// typing a hidden value is answered like typing anything else
	right, wrong := try("# hunter5hunter\n"), try("# hunter5huntex\n")
	if right.Blocked != wrong.Blocked || fmt.Sprint(right.Issues) != fmt.Sprint(wrong.Issues) ||
		strings.ReplaceAll(unmarked(right.Diffs[0].Diff), "# hunter5hunter", "") != strings.ReplaceAll(unmarked(wrong.Diffs[0].Diff), "# hunter5huntex", "") {
		t.Fatalf("%+v\n%+v", right, wrong)
	}
}

func TestRevertThatChangesAHiddenValueIsRefused(t *testing.T) {
	t.Parallel()
	w := newWFix(t, true)
	ctx := context.Background()
	for _, body := range []string{"ip: 1\napi_token: zqOLD111\n", "ip: 1\napi_token: zqNEW222\n"} {
		w.upstream(t, "set", map[string]string{bVars: body})
	}
	if err := w.repo.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	var ee *EditError
	if _, err := w.repo.Revert(ctx, w.log(t, "%H"), alice, true); !errors.As(err, &ee) || strings.Contains(err.Error(), "zq") {
		t.Fatalf("%v", err)
	}
}
