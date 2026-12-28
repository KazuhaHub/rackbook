package ansiblerepo

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/gitstore"
)

func TestIsSecretFile(t *testing.T) {
	t.Parallel()
	for p, want := range map[string]bool{
		"secrets/alpha.sops.yaml":        true,
		"secrets/anything.txt":           true,
		"inventory/group_vars/vault.yml": true,
		"inventory/host_vars/a.sops.yml": true,
		"Secrets/Alpha.SOPS.yaml":        true,
		"roles/x/files/key.sops":         true,
		".sops.yaml":                     false,
		"inventory/host_vars/alpha.yml":  false,
		"inventory/hosts.yml":            false,
		"docs/secretsmanagement.md":      false,
		"a/secrets.d/x":                  false,
	} {
		if got := IsSecretFile(p); got != want {
			t.Errorf("%s: %v", p, got)
		}
	}
}

func TestRedactPatchHidesSecretLookingValuesAndKeepsTheHeaders(t *testing.T) {
	t.Parallel()
	secret := "gh" + "p_" + strings.Repeat("a1B2", 9)
	patch := "diff --git a/x.yml b/x.yml\nindex 1..2 100644\n--- a/x.yml\n+++ b/x.yml\n@@ -1,3 +1,3 @@\n host: a\n-password: hunter22hunter\n+api_token: " + secret + "\n--- not a header\n"
	got := redactPatch(patch)
	if strings.Contains(got, "hunter22") || strings.Contains(got, secret) {
		t.Fatalf("%s", got)
	}
	for _, keep := range []string{"diff --git a/x.yml b/x.yml", "--- a/x.yml", "+++ b/x.yml", "@@ -1,3 +1,3 @@", " host: a"} {
		if !strings.Contains(got, keep) {
			t.Errorf("lost %q in\n%s", keep, got)
		}
	}
	if !strings.Contains(got, Hidden) {
		t.Fatalf("%s", got)
	}
}

func TestRedactPatchDropsTheFunctionContextOfHunkHeaders(t *testing.T) {
	t.Parallel()
	patch := "diff --git a/x.yml b/x.yml\n--- a/x.yml\n+++ b/x.yml\n@@ -7,5 +7,5 @@ ansible_become_password: hunter2hunter2\n a: 1\n-b: 2\n+b: 3\n"
	got := redactPatch(patch)
	if strings.Contains(got, "hunter2") || !strings.Contains(got, "@@ -7,5 +7,5 @@\n") {
		t.Fatalf("%s", got)
	}
}

// commitFiles are the files of the diff of a commit by path, after checking that no hidden value is in it.
func commitFiles(t *testing.T, r *Repo, hash string) map[string]gitstore.FileDiff {
	t.Helper()
	d, err := r.CommitDiff(context.Background(), hash)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]gitstore.FileDiff{}
	total := 0
	for _, f := range d.Files {
		out[f.Path] = f
		total += len(f.Patch)
		if strings.Contains(f.Patch, "zq") {
			t.Errorf("%s leaks:\n%s", f.Path, f.Patch)
		}
	}
	if total > gitstore.MaxDiffBytes {
		t.Errorf("%d bytes of patches", total)
	}
	return out
}

const spanning = "api_token: |\n  zqline1\n  zqline2\ncredentials:\n  user: zqbob\n"

// A value that spans lines is hidden where it is only context of a change.
func TestCommitDiffHidesValuesThatSpanLines(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWFix(t, true)
	const e = "inventory/host_vars/e.yml"
	paths := []string{e, "inventory/host_vars/c/main.yml", "inventory/group_vars/managed.yaml", "inventory/group_vars/derp/x", "inventory/host_vars/d.json"}
	body := func(port string) map[string]string {
		out := map[string]string{}
		for _, p := range paths {
			out[p] = spanning + "port: " + port + "\n"
		}
		out["inventory/host_vars/d.json"] = "{\n \"credentials\": {\n  \"user\": \"zqbob\"\n },\n \"port\": " + port + "\n}\n"
		return out
	}
	w.upstream(t, "add", body("1"))
	added := w.log(t, "%H")
	w.upstream(t, "edit", body("2"))
	edited := w.log(t, "%H")
	git(t, w.seed, "rm", "-q", e)
	w.upstream(t, "remove", map[string]string{"inventory/host_vars/two.yml": "ip: 1\n---\ntokens:\n  - zq1\n"})
	removed := w.log(t, "%H")
	if err := w.repo.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	for p, f := range commitFiles(t, w.repo, added) {
		if strings.HasSuffix(p, ".json") { // one {...} mapping cannot be masked
			if !f.Hidden || f.Patch != "" || f.Status != "A" {
				t.Errorf("%+v", f)
			}
			continue
		}
		if f.Hidden || f.Status != "A" || !strings.HasPrefix(f.Patch, "diff --git a/"+p+" b/"+p+"\nnew file mode 100644\n--- /dev/null\n+++ b/"+p+"\n@@ ") || !strings.Contains(f.Patch, "+api_token: (hidden)") || !strings.Contains(f.Patch, "+port: 1") {
			t.Errorf("%+v", f)
		}
	}
	files := commitFiles(t, w.repo, edited)
	if len(files) != len(paths) {
		t.Fatalf("%v", files)
	}
	for p, f := range files {
		if strings.HasSuffix(p, ".json") {
			if !f.Hidden || f.Patch != "" {
				t.Errorf("%+v", f)
			}
		} else if f.Hidden || !strings.Contains(f.Patch, "\n credentials: (hidden)") || !strings.Contains(f.Patch, "\n-port: 1\n+port: 2\n") {
			t.Errorf("%+v", f)
		}
	}
	files = commitFiles(t, w.repo, removed)
	if f := files[e]; f.Status != "D" || !strings.Contains(f.Patch, "deleted file mode") || !strings.Contains(f.Patch, "+++ /dev/null") || !strings.Contains(f.Patch, "\n-port: 2") {
		t.Errorf("%+v", f)
	}
	if f := files["inventory/host_vars/two.yml"]; !f.Hidden || f.Patch != "" {
		t.Errorf("%+v", f)
	}
}

// The commit an edit in the console makes shows no more than its preview did.
func TestCommitDiffOfAMaskedEdit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWFix(t, true)
	w.upstream(t, "add", map[string]string{bVars: spanning + "port: 1\n"})
	if err := w.repo.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	fs, err := w.repo.HostFile(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}
	out, err := w.repo.Apply(ctx, Edit{Scope: "host_vars/b", Action: "edit", Who: alice, Files: []FileEdit{{Path: bVars, Base: fs.Base,
		Make: func(cur []byte) ([]byte, error) {
			return EditRaw(cur, []byte(strings.Replace(fs.Content, "port: 1", "port: 2", 1)))
		}}}}, false)
	if err != nil {
		t.Fatal(err)
	}
	f := commitFiles(t, w.repo, out.Commit)[bVars]
	if !strings.HasSuffix(unmarked(f.Patch), unmarked(out.Diffs[0].Diff)) || !strings.Contains(f.Patch, "+port: 2") {
		t.Fatalf("%s\n%s", f.Patch, out.Diffs[0].Diff)
	}
}

func TestCommitDiffOfVariablesInASubdirectoryAndARootCommit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newSharedFix(t, false)
	f.push(t, "infra", map[string]string{"infra/" + bVars: spanning + "port: 1\n", "notes.txt": "n\n"})
	f.push(t, "edit", map[string]string{"infra/" + bVars: spanning + "port: 2\n"})
	f.pull(t)
	head := git(t, f.server, "rev-parse", "HEAD")
	files := commitFiles(t, f.repo, head)
	if len(files) != 1 || !strings.Contains(files[bVars].Patch, "diff --git a/"+bVars+" b/"+bVars+"\n--- a/"+bVars) || !strings.Contains(files[bVars].Patch, "+port: 2") {
		t.Fatalf("%+v", files)
	}
	if files = commitFiles(t, f.repo, git(t, f.server, "rev-parse", "HEAD~1")); len(files) != 1 || files[bVars].Status != "M" {
		t.Fatalf("%+v", files)
	}

	root := git(t, f.server, "rev-list", "--max-parents=0", "HEAD")
	files = commitFiles(t, f.repo, root)
	if a := files[aPath]; a.Status != "A" || !strings.Contains(a.Patch, "--- /dev/null") || !strings.Contains(a.Patch, "+ip: 100.64.0.1") {
		t.Fatalf("%+v", a)
	}
	if _, err := f.repo.CommitDiff(ctx, "0000000000000000000000000000000000000000"); err == nil {
		t.Fatal("no such commit")
	}
}

func TestCommitDiffLimitsOfVariables(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWFix(t, true)
	long := func(prefix string, n int) string {
		var sb strings.Builder
		for i := 0; sb.Len() < n; i++ {
			fmt.Fprintf(&sb, "%s%06d: value\n", prefix, i)
		}
		return sb.String()
	}
	w.upstream(t, "large", map[string]string{
		"inventory/group_vars/huge.yml": long("k", gitstore.MaxBuiltBytes),
		"inventory/group_vars/long.yml": long("k", maxMasked) + "tokens:\n  - zq1\n",
		"inventory/host_vars/x1.yml":    "tokens:\n  - zq1\n" + long("k", 200<<10),
		"inventory/host_vars/x2.yml":    "tokens:\n  - zq1\n" + long("k", 200<<10),
		"inventory/host_vars/x3.yml":    "ip: 1\n",
		"notes.txt":                     "n\n",
	})
	large := w.log(t, "%H")
	if err := os.Chmod(filepath.Join(w.seed, bVars), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(w.seed, aPath)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("b.yml", filepath.Join(w.seed, aPath)); err != nil {
		t.Fatal(err)
	}
	w.upstream(t, "modes", map[string]string{"inventory/host_vars/bin.yml": "a\x00zq\n"})
	modes := w.log(t, "%H")
	if err := w.repo.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	files := commitFiles(t, w.repo, large)
	for _, p := range []string{"huge", "long"} { // not read in full; too large to mask
		if f := files["inventory/group_vars/"+p+".yml"]; !f.Hidden || f.Patch != "" {
			t.Errorf("%s: %v %d", p, f.Hidden, len(f.Patch))
		}
	}
	if f := files["inventory/host_vars/x1.yml"]; f.Truncated || f.Hidden || len(f.Patch) < 200<<10 {
		t.Errorf("%v %v %d", f.Truncated, f.Hidden, len(f.Patch))
	}
	if f := files["inventory/host_vars/x2.yml"]; !f.Truncated || f.Hidden || f.Patch == "" {
		t.Errorf("%v %v %d", f.Truncated, f.Hidden, len(f.Patch))
	}
	for _, p := range []string{"inventory/host_vars/x3.yml", "notes.txt"} {
		if f := files[p]; !f.Truncated || f.Patch != "" {
			t.Errorf("%+v", f)
		}
	}
	files = commitFiles(t, w.repo, modes)
	if p := files[bVars].Patch; p != "diff --git a/"+bVars+" b/"+bVars+"\nold mode 100644\nnew mode 100755\n" {
		t.Errorf("%q", p)
	}
	if f := files[aPath]; f.Status != "T" || !strings.Contains(f.Patch, "new file mode 120000") || !strings.Contains(f.Patch, "+b.yml") {
		t.Errorf("%+v", f)
	}
	if f := files["inventory/host_vars/bin.yml"]; !strings.Contains(f.Patch, "Binary files /dev/null and b/") {
		t.Errorf("%+v", f)
	}

	many := map[string]string{}
	for i := range gitstore.MaxDiffFiles + 5 {
		many[fmt.Sprintf("inventory/host_vars/m%03d.yml", i)] = "ip: 1\n"
	}
	w.upstream(t, "many", many)
	if err := w.repo.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	d, err := w.repo.CommitDiff(ctx, w.log(t, "%H"))
	if err != nil || len(d.Files) != gitstore.MaxDiffFiles || !d.MoreFiles || d.Files[199].Patch == "" {
		t.Fatalf("%v %d", err, len(d.Files))
	}
}
