package ansiblerepo

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
)

// The host page shows nothing the editor hides, and keeps the features' names and state.
func TestHostPageShowsWhatTheEditorShows(t *testing.T) {
	t.Parallel()
	w := newWFix(t, true)
	ctx := context.Background()
	const demo = "features:\n  demo:\n    enabled: false\n    name: x\n"
	for _, c := range []struct {
		name, in string
		vars     []string // lines that show; nil = no vars at all
		settings string   // of demo, as printed; "" = no such feature
	}{
		{"line in a note", demo + "note: |\n  password: zqAAA1\n", []string{"note: (hidden)", "    name: x"}, "map[enabled:false name:x]"},
		{"line in a note of a feature", demo + "    note: |\n      password: zqAAA1\n", []string{"    note: (hidden)"}, "map[enabled:false name:x note:(hidden)]"},
		{"trailing comment", demo + "password: x # zqAAA1\n", []string{"password: (hidden)"}, "map[enabled:false name:x]"},
		{"key below", demo + "password:\n  zqAAA1: 1\n", []string{"password: (hidden)"}, "map[enabled:false name:x]"},
		{"comment", "# token: zqAAA1\n" + demo, []string{"# (hidden)"}, "map[enabled:false name:x]"},
		{"withheld", demo + "password: zqAAA1\nother: zqAAA1\n", nil, "map[]"},
		{"withheld, not YAML", demo + "password: *zqAAA1\n", nil, ""},
		{"withheld, a name that is a hidden value", demo + "  zqaaa1: {}\npassword: zqaaa1\n", nil, "map[]"},
		{"features in one hidden part", "features: {demo: {enabled: false, token: zqAAA1}}\n", []string{"features: (hidden)"}, "map[]"},
		{"one feature hidden", "features:\n  demo: {enabled: false, token: zqAAA1}\n", []string{"  demo: (hidden)"}, "map[]"},
	} {
		w.upstream(t, c.name, map[string]string{bVars: c.in})
		if err := w.repo.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		d, err := w.repo.Host("b")
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		fs, err := w.repo.HostFile(ctx, "b")
		if err != nil || fs.Hidden != d.Hidden || d.Hidden == 0 || fs.Masked != (c.vars != nil) {
			t.Errorf("%s: %v editor %+v page %+v", c.name, err, fs, d)
		}
		if strings.Contains(strings.ToLower(fmt.Sprint(d.Vars, d.Features)), "zq") || strings.Contains(d.Vars, "(hidden-") || (d.Vars == "") != (c.vars == nil) {
			t.Errorf("%s: %+v", c.name, d)
		}
		for _, l := range c.vars {
			if !strings.Contains("\n"+d.Vars, "\n"+l+"\n") {
				t.Errorf("%s: no line %q in\n%s", c.name, l, d.Vars)
			}
		}
		if got := fmt.Sprint(d.Features); c.settings == "" && got != "[]" || c.settings != "" && got != "[{demo false "+c.settings+"}]" {
			t.Errorf("%s: %s", c.name, got)
		}
		if want := c.name == "line in a note of a feature"; fs.HidesSetting("demo", "note") != want {
			t.Errorf("%s: HidesSetting is not %v", c.name, want)
		}
	}
}

// A mark tells a change inside one diff and nothing in another.
func TestMarksOfTwoDiffsCannotBeCompared(t *testing.T) {
	t.Parallel()
	a, b := []byte("ip: 1\ntokens:\n  - zq1\npassword: hunter777\n"), []byte("ip: 2\ntokens:\n  - zq2\npassword: hunter777\n")
	marks := func(d string) []string { return markRe.FindAllString(d, -1) }
	d1, d2 := marks(unifiedDiff(bVars, a, b).Diff), marks(unifiedDiff(bVars, a, b).Diff)
	if len(d1) != 3 || len(d2) != 3 || d1[0] == d1[1] || d1[0] == d2[0] || d1[1] == d2[1] || d1[2] == d2[2] {
		t.Errorf("%v %v", d1, d2)
	}
	const patch = "@@ -1,2 +1,2 @@\n-password: hunter777\n+password: hunter777\n"
	p1, p2 := marks(redactPatch(patch)), marks(redactPatch(patch))
	if len(p1) != 2 || p1[0] != p1[1] || p1[0] == p2[0] {
		t.Errorf("%v %v", p1, p2)
	}
}

// The YAML parser quotes the file in its errors: none of that is passed on.
func TestParserErrorsDoNotQuoteTheFile(t *testing.T) {
	t.Parallel()
	w := newWFix(t, true)
	ctx := context.Background()
	w.upstream(t, "broken", map[string]string{bVars: "password: *zqAAA1\n"})
	if err := w.repo.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	fs, err := w.repo.HostFile(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	out, err := w.repo.Apply(ctx, Edit{Scope: "host_vars/a", Action: "edit", Who: alice, Files: []FileEdit{{Path: aPath, Base: fs.Base,
		Make: func(cur []byte) ([]byte, error) { return EditRaw(cur, []byte(fs.Content+"extra: 1\n")) }}}}, true)
	if err != nil || strings.Contains(fmt.Sprintf("%+v", out), "zq") {
		t.Fatalf("%v %+v", err, out)
	}
	found := false
	for _, i := range out.Issues {
		found = found || i.Code == "yaml.invalid" && i.File == bVars && i.Message == "not valid YAML"
	}
	if !found {
		t.Fatalf("%+v", out.Issues)
	}
	// one with nothing that looks like a secret is an error of the page, and is logged
	w.upstream(t, "broken", map[string]string{bVars: "ip: *zqAAA1\n"})
	if err := w.repo.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := w.repo.Host("b"); err == nil || strings.Contains(err.Error(), "zq") {
		t.Errorf("%v", err)
	}

	const alias, tag = "x: 1\ny: *zqAAA1\n", "all: 1\ny: !!int zqAAA1\n"
	for name, f := range map[string]func(in string) error{
		"inventory":  func(in string) error { _, err := ParseInventory([]byte(in), nil); return err },
		"membership": func(in string) error { _, err := MembershipOf([]byte(in)); return err },
		"set membership": func(in string) error {
			_, err := SetMembership([]byte(in), []MembershipChange{{Host: "a", Group: "g", Member: true}})
			return err
		},
		"feature.yml": func(in string) error { _, err := ParseFeatureSpec([]byte(in)); return err },
		"feature setting": func(in string) error {
			_, err := ParseFeatureSpec([]byte("settings:\n  a:\n    type: !!int zqAAA1\n"))
			return err
		},
		"feature pattern": func(in string) error {
			_, err := ParseFeatureSpec([]byte("settings:\n  a: {type: string, pattern: \"(zqAAA1\"}\n"))
			return err
		},
		"set feature": func(in string) error { _, err := SetFeature([]byte(in), "demo", true, nil, nil); return err },
		"ssh keys":    func(in string) error { _, err := SetSSHAdmin([]byte(in), nil, nil); return err },
		"ssh list":    func(in string) error { _, _, _, err := SSHAdminOf([]byte(in)); return err },
	} {
		if err := f(alias); err == nil || strings.Contains(err.Error(), "zq") {
			t.Errorf("%s: %v", name, err)
		}
		if err := f(tag); err != nil && strings.Contains(err.Error(), "zq") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, iss := parseMapFile("", []byte("a: 1\nb: 2\n\tc: 3\n")); len(iss) != 1 || !strings.HasPrefix(iss[0].Message, "not valid YAML (line ") {
		t.Errorf("the line is lost: %+v", iss)
	}
}

// Every YAML or JSON file of the repository is judged as a whole, before and after the commit.
func TestCommitDiffHidesNestedValuesEverywhere(t *testing.T) {
	t.Parallel()
	w := newWFix(t, true)
	ctx := context.Background()
	paths := []string{"playbooks/group_vars/all.yml", "roles/x/defaults/main.yml", "other.YAML", "inventory/extra.yml"}
	body := func(ip string) map[string]string {
		out := map[string]string{"x.json": "{\n \"tokens\": [\n  \"zq1\"\n ],\n \"ip\": " + ip + "\n}\n", "clean.yml": "ip: " + ip, "play.yml": "- hosts: all\n  vars:\n    tokens:\n      - zq1\n    ip: " + ip + "\n"}
		for _, p := range paths {
			out[p] = "tokens:\n  - zq1\nip: " + ip + "\n"
		}
		return out
	}
	w.upstream(t, "one", body("1"))
	w.upstream(t, "two", body("2"))
	if err := w.repo.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	files := commitFiles(t, w.repo, w.log(t, "%H"))
	for _, p := range paths {
		if f := files[p]; f.Hidden || !strings.Contains(f.Patch, "\n tokens: (hidden):") || !strings.Contains(f.Patch, "\n-ip: 1\n+ip: 2\n") {
			t.Errorf("%s: %+v", p, f)
		}
	}
	for _, p := range []string{"x.json", "play.yml"} { // cannot be masked
		if f := files[p]; !f.Hidden || f.Patch != "" {
			t.Errorf("%s: %+v", p, f)
		}
	}
	// nothing hidden: git's own patch
	if f := files["clean.yml"]; !strings.Contains(f.Patch, "\nindex ") || !strings.HasSuffix(f.Patch, "-ip: 1\n\\ No newline at end of file\n+ip: 2\n\\ No newline at end of file\n") {
		t.Errorf("%+v", f)
	}
}

func TestCommitDiffOfAMovedFile(t *testing.T) {
	t.Parallel()
	w := newWFix(t, true)
	ctx := context.Background()
	const from = "inventory/group_vars/derp/x"
	for _, to := range []string{"docs/x.yml", "x.yml.old", "notes"} {
		w.upstream(t, "add", map[string]string{from: "tokens:\n  - zq1\nip: 1\n"})
		git(t, w.seed, "rm", "-q", from)
		w.upstream(t, "move", map[string]string{to: "tokens:\n  - zq1\nip: 1\n"})
		if err := w.repo.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
		files := commitFiles(t, w.repo, w.log(t, "%H"))
		if f := files[from]; f.Status != "D" || !strings.Contains(f.Patch, "-tokens: (hidden):") {
			t.Errorf("%s: %+v", to, f)
		}
		if f := files[to]; f.Status != "A" || !strings.Contains(f.Patch, "+tokens: (hidden):") {
			t.Errorf("%s: %+v", to, f)
		}
	}
}

// The previews of the other files the console edits are masked too.
func TestPreviewsOfTheInventoryAndTheSSHKeysAreMasked(t *testing.T) {
	t.Parallel()
	for _, p := range []string{inventoryFile, allVarsFile} {
		d, shown := compareFiles(p, []byte("ip: 1\ntokens:\n  - zq1\n"), []byte("ip: 2\ntokens:\n  - zq1\n"), false)
		if !shown || strings.Contains(d.Diff, "zq") || !strings.Contains(d.Diff, "\n tokens: (hidden):") || !strings.Contains(d.Diff, "+ip: 2") {
			t.Errorf("%s: %s", p, d.Diff)
		}
	}
}

// A part hidden only for one of its lines cannot be put in another place either.
func TestAHiddenBlockCannotMove(t *testing.T) {
	t.Parallel()
	const cur = "a:\n  note: |\n    password: zq1\nip: 1\n"
	masked, _, ok := maskFile([]byte(cur))
	if !ok || string(masked) != "a:\n  note: (hidden-1)\nip: 1\n" {
		t.Fatalf("%q", masked)
	}
	if _, err := unmaskFile([]byte(cur), []byte(strings.Replace(string(masked), "a:", "b:", 1))); !errors.Is(err, errHiddenMoved) {
		t.Errorf("%v", err)
	}
	if _, err := unmaskFile([]byte(cur), []byte(strings.Replace(string(masked), "ip: 1", "ip: 2", 1))); err != nil {
		t.Errorf("%v", err)
	}
}

// What one stored version hides, the other must not show.
func TestADiffDoesNotShowWhatItsOtherSideHides(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		a, b  string
		shown bool
	}{
		"key renamed":           {"dbpass: zqX123\n", "db_password: zqX123\n", false},
		"parent renamed":        {"creds:\n  user: zqX123\n", "credentials:\n  user: zqX123\n", false},
		"written another way":   {"dbpass: \"zq\\x58123\"\n", "db_password: zqX123\n", false},
		"line of a note":        {"note: |\n  pass: zqX123\n", "note: |\n  password: zqX123\n", false},
		"comment":               {"# tok: zqX123\nip: 1\n", "# token: zqX123\nip: 1\n", false},
		"short":                 {"dbpass: abc\n", "db_password: abc\n", true},
		"another value":         {"dbpass: other\n", "db_password: zqX123\n", true},
		"shown in both already": {"user: root\n# password: root\nip: 1\n", "user: root\n# password: root\nip: 2\n", true},
	} {
		for _, turned := range []bool{false, true} {
			a, b := []byte(c.a), []byte(c.b)
			if turned {
				a, b = b, a
			}
			d, shown := compareFiles(bVars, a, b, true)
			if shown != c.shown || strings.Contains(d.Diff, "zq") {
				t.Errorf("%s (%v): %v\n%s", name, turned, shown, d.Diff)
			}
		}
	}
	// not for typed text: that would confirm a guess
	for _, guess := range []string{"zqX123", "zqX124"} {
		if _, shown := compareFiles(bVars, []byte("password: zqX123\n"), []byte("password: zqX123\nx: "+guess+"\n"), false); !shown {
			t.Errorf("%s: withheld", guess)
		}
	}
}

func flat(n int) string {
	var sb strings.Builder
	for i := range n {
		fmt.Fprintf(&sb, "key%06d: text\n", i)
	}
	return sb.String()
}

func TestDiffOfALongFile(t *testing.T) {
	t.Parallel()
	w := newWFix(t, true)
	ctx := context.Background()
	body := func(v string) map[string]string {
		long := "first: " + v + "\n" + flat(2100) + "last: " + v
		return map[string]string{"inventory/group_vars/clean.yml": long + "\n", "inventory/group_vars/masked.yml": "tokens:\n  - zq1\n" + long + "\n"}
	}
	w.upstream(t, "one", body("1"))
	w.upstream(t, "two", body("2"))
	if err := w.repo.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	for p, f := range commitFiles(t, w.repo, w.log(t, "%H")) {
		if n := strings.Count(f.Patch, "\n"); n > 20 || strings.Count(f.Patch, "\n@@ ") != 2 || !strings.Contains(f.Patch, "\n-last: 1\n+last: 2\n") {
			t.Errorf("%s: %d lines", p, n)
		}
	}
	// the script turns one side into the other, whatever moved
	a := strings.Split(flat(5000), "\n")
	b := append(append(append([]string{"new"}, a[3000:4000]...), a[:3000]...), "text", "text")
	var left, right []string
	same := 0
	for _, o := range diffOps(a, b) {
		if o.kind != '+' {
			left = append(left, o.line)
		}
		if o.kind != '-' {
			right = append(right, o.line)
		}
		if o.kind == ' ' {
			same++
		}
	}
	if strings.Join(left, "\n") != strings.Join(a, "\n") || strings.Join(right, "\n") != strings.Join(b, "\n") || same != 3000 {
		t.Errorf("%d lines kept", same)
	}
}

func TestDiffShowsTheMissingFinalNewline(t *testing.T) {
	t.Parallel()
	w := newWFix(t, true)
	ctx := context.Background()
	const clean, masked = "inventory/host_vars/c.yml", "inventory/host_vars/d.yml"
	w.upstream(t, "one", map[string]string{clean: "ip: 1", masked: "token: zq1\nip: 1"})
	w.upstream(t, "two", map[string]string{clean: "ip: 1\n", masked: "token: zq1\nip: 1\n"})
	if err := w.repo.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	files := commitFiles(t, w.repo, w.log(t, "%H"))
	for _, p := range []string{clean, masked} {
		if f := files[p]; !strings.HasSuffix(f.Patch, "\n-ip: 1\n\\ No newline at end of file\n+ip: 1\n") {
			t.Errorf("%s: %s", p, f.Patch)
		}
	}
}

// A large file is masked only up to a limit; one with nothing to hide stays cheap. Not parallel: it compares two times, and the
// other tests of the package would run during one of them and not during the other.
func TestSizeOfMaskedFiles(t *testing.T) {
	if v := viewFile([]byte("a: |\n  password: zq1\nb: |\n  password: zq2\n"), true); v.hidden != 2 {
		t.Errorf("two hidden parts: %d", v.hidden)
	}
	const line = len("key000000: text\n")
	// Four times the lines take about four times as long. Decoding the mapping into Go values would compare every key with every other:
	// about fifty times at this size. The best times of both sizes are compared, measured in turns, until they show it: a busy machine makes a turn
	// slower, and only code that is really slower stays so in every turn.
	took := func(n int) time.Duration {
		clean := []byte(flat(n))
		start := time.Now()
		v := viewFile(clean, true)
		d := time.Since(start)
		if v.hidden != 0 || v.withheld || v.parts == nil {
			t.Fatalf("%d lines with nothing to hide: %d hidden, withheld %v", n, v.hidden, v.withheld)
		}
		return d
	}
	const many = 32000
	small, large := time.Duration(math.MaxInt64), time.Duration(math.MaxInt64)
	for turn := 1; ; turn++ {
		small, large = min(small, took(many/4)), min(large, took(many))
		if large <= 15*small {
			break
		}
		if turn == 4 {
			t.Errorf("%d lines: %v, %d lines: %v", many/4, small, many, large)
			break
		}
	}
	if v := viewFile([]byte(flat(maxMasked/line+1000)), true); v.hidden != 0 || v.withheld {
		t.Errorf("over the limit, nothing to hide: %v %v", v.withheld, v.hidden)
	}
	if v := viewFile([]byte("token: zq1\n"+flat(maxMasked/line)), true); !v.withheld || v.hidden != 1 {
		t.Errorf("over the limit: %v %v", v.withheld, v.hidden)
	}
	if v := viewFile([]byte("token: zq1\n"+flat(maxMasked/line-2)), true); v.mask == nil {
		t.Error("under the limit: not masked")
	}
}

func TestEditFeatureKeepsCRLF(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ in, want string }{
		"hidden beside":    {"features:\n  demo:\n    name: x\n    token: zqa\nz: 1\n", "features:\n  demo:\n    name: new\n    token: zqa\nz: 1\n"},
		"nothing hidden":   {"features:\n  demo:\n    name: x\nz: 1\n", "features:\n  demo:\n    name: new\nz: 1\n"},
		"no final newline": {"features:\n  demo:\n    name: x\n    token: zqa", "features:\n  demo:\n    name: new\n    token: zqa"},
	} {
		crlf := func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }
		got, err := EditFeature([]byte(crlf(c.in)), "demo", true, []Setting{{Name: "name", Value: "new"}}, []string{"name"})
		if err != nil || string(got) != crlf(c.want) {
			t.Errorf("%s: %v %q", name, err, got)
		}
	}
}
