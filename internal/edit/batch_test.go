package edit_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/kazuhahub/rackbook/internal/edit"
	"github.com/kazuhahub/rackbook/internal/ledger"
	"github.com/kazuhahub/rackbook/internal/testutil"
)

const webDev = "web-hostco-ashburn-va-us-dc"

func batch(t *testing.T, dir string, dryRun bool, ops ...edit.Op) (*edit.Result, error) {
	t.Helper()
	return edit.ApplyBatch(testutil.LoadConfig(t, dir), ops, dryRun)
}

func addOp(coll string, data map[string]any) edit.Op {
	return edit.Op{Kind: edit.Add, Collection: coll, Data: data}
}

// editOp replaces record id with its current data and the given changes.
func editOp(t *testing.T, dir, coll, id string, set map[string]any) edit.Op {
	t.Helper()
	r := ledger.Load(testutil.LoadConfig(t, dir), nil).Collection(coll).Get(id)
	if r == nil {
		t.Fatalf("%s/%s missing", coll, id)
	}
	data := map[string]any{}
	for k, v := range r.Data {
		data[k] = v
	}
	for k, v := range set {
		data[k] = v
	}
	return edit.Op{Kind: edit.Edit, Collection: coll, ID: id, Hash: r.Hash, Data: data}
}

// problems maps each item of a refused batch to its error text.
func problems(t *testing.T, err error) map[int]string {
	t.Helper()
	var be *edit.BatchError
	if !errors.As(err, &be) {
		t.Fatalf("want *BatchError, got %v", err)
	}
	out := map[int]string{}
	for _, it := range be.Items {
		out[it.Index] += it.Err.Error()
	}
	return out
}

func TestBatchTakesReferencesInAnyOrder(t *testing.T) {
	t.Parallel()
	ops := []edit.Op{
		addOp("devices", map[string]any{"name": "new-box", "category": "server"}),
		addOp("addresses", map[string]any{"device": "new-box", "network": "Tailscale", "address": "100.88.99.1"}),
		addOp("services", map[string]any{"device": "new-box", "service": "SSH", "port": "TCP 22"}),
	}
	for _, order := range [][]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
		dir := testutil.CopyExample(t)
		res, err := batch(t, dir, false, ops[order[0]], ops[order[1]], ops[order[2]])
		if err != nil {
			t.Fatalf("%v: %v", order, err)
		}
		if len(res.Records) != 3 || len(res.Files) != 3 || !strings.HasPrefix(res.Subject(), "ledger: apply 3 changes (") {
			t.Fatalf("%v: %+v", order, res)
		}
		for i, it := range res.Items {
			if !it.Changed || it.Hash != hashOf(t, dir, it.Collection, it.ID) || it.Collection != ops[order[i]].Collection {
				t.Fatalf("%v: %+v", order, res.Items)
			}
		}
	}
}

func TestBatchRefusesEverythingAndNamesEveryProblem(t *testing.T) {
	t.Parallel()
	dir := testutil.CopyExample(t)
	before := snapshot(t, dir)
	ssh := webDev + "/SSH"
	stale := editOp(t, dir, "devices", webDev, map[string]any{"notes": "x"})
	stale.Hash = "deadbeef"
	_, err := batch(t, dir, false,
		addOp("todo", map[string]any{"item": "fine", "status": "待办"}),
		stale,
		editOp(t, dir, "services", ssh, map[string]any{"port": "TCP 1"}),
		editOp(t, dir, "services", ssh, map[string]any{"port": "TCP 2"}),
		addOp("todo", map[string]any{"item": "twice", "status": "待办"}),
		addOp("todo", map[string]any{"item": "twice", "status": "待办"}),
		edit.Op{Kind: edit.Edit, Collection: "todo", ID: "fine", Hash: "x", Data: map[string]any{"item": "fine", "status": "待办"}},
		addOp("nope", map[string]any{"a": "b"}),
		addOp("devices", map[string]any{"name": "laptop-me-pc", "category": "server"}),
	)
	got := problems(t, err)
	want := map[int]string{
		1: "changed by someone else",
		3: "items 2 and 3 change the same record",
		5: "items 4 and 5 end with the same id",
		6: "put the final data in the create",
		7: "unknown collection",
		8: "already exists",
	}
	if len(got) != len(want) {
		t.Fatalf("%v", got)
	}
	for i, w := range want {
		if !strings.Contains(got[i], w) {
			t.Errorf("item %d: %q, want %q", i, got[i], w)
		}
	}
	sameTree(t, before, snapshot(t, dir))

	// A validation problem goes to the item it is on; a dry run still has the diff.
	ops := []edit.Op{
		addOp("todo", map[string]any{"item": "fine", "status": "待办"}),
		addOp("services", map[string]any{"device": "no-such-device", "service": "x", "port": "TCP 1"}),
	}
	res, err := batch(t, dir, true, ops...)
	if got := problems(t, err); len(got) != 1 || got[1] == "" || res == nil || len(res.After) != 2 {
		t.Fatalf("%v %+v", got, res)
	}
	if res, err := batch(t, dir, false, ops...); res != nil || err == nil {
		t.Fatal("an invalid batch must not be written")
	}
	sameTree(t, before, snapshot(t, dir))
}

func TestBatchNoOpItemsAndDryRun(t *testing.T) {
	t.Parallel()
	dir := testutil.CopyExample(t)
	before := snapshot(t, dir)
	same := editOp(t, dir, "devices", webDev, nil)
	add := addOp("todo", map[string]any{"item": "one", "status": "待办"})
	res, err := batch(t, dir, true, same, add)
	if err != nil || !res.Changed() || res.Items[0].Changed || !res.Items[1].Changed {
		t.Fatalf("%v %+v", err, res)
	}
	sameTree(t, before, snapshot(t, dir))
	// One changed record: the subject and trailer of a single change, no trailer for the other.
	res, err = batch(t, dir, false, same, add)
	if err != nil || res.Subject() != "ledger(todo): add one" || strings.Join(res.Records, "|") != "todo/one" {
		t.Fatalf("%v %+v", err, res)
	}
	res, err = batch(t, dir, false, same)
	if err != nil || res.Changed() || len(res.Records) != 0 || res.Items[0].Hash != hashOf(t, dir, "devices", webDev) {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestBatchRenames(t *testing.T) {
	t.Parallel()
	dir := testutil.CopyExample(t)
	l := ledger.Load(testutil.LoadConfig(t, dir), nil)
	// A device together with its addresses; neither file alone would be valid.
	const dev = "laptop-me-pc"
	ops := []edit.Op{}
	for _, r := range l.Collection("addresses").Records {
		if r.Data["device"] == dev {
			ops = append(ops, editOp(t, dir, "addresses", r.ID, map[string]any{"device": "renamed-box"}))
		}
	}
	if len(ops) == 0 {
		t.Fatal("the device has no addresses")
	}
	ops = append(ops, editOp(t, dir, "devices", dev, map[string]any{"name": "renamed-box"}))
	if _, err := batch(t, dir, false, ops...); err != nil {
		t.Fatal(err)
	}

	// Two records swap their ids.
	a, b := webDev+"/SSH", webDev+"/主站（www.example.com）"
	x := editOp(t, dir, "services", a, map[string]any{"service": "主站（www.example.com）"})
	y := editOp(t, dir, "services", b, map[string]any{"service": "SSH"})
	res, err := batch(t, dir, false, x, y)
	if err != nil || res.Items[0].ID != b || res.Items[1].ID != a {
		t.Fatalf("%v %+v", err, res)
	}
	if res.Items[0].Hash != hashOf(t, dir, "services", b) || res.Items[1].Hash != hashOf(t, dir, "services", a) {
		t.Fatalf("%+v", res.Items)
	}
}

// two collections in one file, and a second file in its own directory
func sharedFileLedger(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for rel, s := range map[string]string{
		"rackbook.yml": `collections:
  people: {file: data/all.yml, path: people, schema: s.json, key: [name]}
  pets: {file: data/all.yml, path: pets, schema: s.json, key: [name]}
  other: {file: zz/other.yml, schema: s.json, key: [name]}
`,
		"s.json":       `{"type": "object", "required": ["name"], "properties": {"name": {"type": "string"}, "tag": {"type": "string"}}}`,
		"data/all.yml": "people:\n  - {name: ann}\n  - {name: bob}\npets:\n  - {name: rex}\n",
		"zz/other.yml": "- {name: one}\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, rel)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestBatchOnTwoCollectionsOfOneFile(t *testing.T) {
	t.Parallel()
	dir := sharedFileLedger(t)
	_, err := batch(t, dir, false,
		addOp("people", map[string]any{"name": "cy"}),
		editOp(t, dir, "pets", "rex", map[string]any{"tag": "1"}),
		editOp(t, dir, "people", "bob", map[string]any{"tag": "2"}),
		addOp("pets", map[string]any{"name": "tom"}))
	if err != nil {
		t.Fatal(err)
	}
	want := "people:\n  - {name: ann}\n  - {name: bob, tag: \"2\"}\n  - {name: cy}\npets:\n  - {name: rex, tag: \"1\"}\n  - {name: tom}\n"
	if got := read(t, dir, "data/all.yml"); got != want {
		t.Fatalf("%q", got)
	}
}

func TestAFailedSecondWriteLeavesEveryFileAsItWas(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory that cannot be written to")
	}
	dir := sharedFileLedger(t)
	before := snapshot(t, dir)
	ops := []edit.Op{addOp("people", map[string]any{"name": "cy"}), addOp("other", map[string]any{"name": "two"})}
	// data/all.yml is written first, then zz/other.yml fails.
	if err := os.Chmod(filepath.Join(dir, "zz"), 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(filepath.Join(dir, "zz"), 0o755) })
	if _, err := batch(t, dir, false, ops...); err == nil {
		t.Fatal("the write must fail")
	}
	sameTree(t, before, snapshot(t, dir))
}

// Updates run before creates: a create lands in the middle of the file and would
// move the records that later updates point at.
func TestBatchUpdatesKeepTheirRecordsWhenACreateMovesThem(t *testing.T) {
	t.Parallel()
	dir := testutil.CopyExample(t)
	standby := "standby-vpsco-sanjose-ca-us-vps/SSH"
	nas := "nas-example-springfield-or-us-home/SMB 共享"
	res, err := batch(t, dir, false,
		addOp("services", map[string]any{"device": webDev, "service": "nginx", "port": "TCP 80"}),
		editOp(t, dir, "services", standby, map[string]any{"port": "TCP 1111"}),
		editOp(t, dir, "services", nas, map[string]any{"port": "TCP 2222"}))
	if err != nil {
		t.Fatal(err)
	}
	s := read(t, dir, "docs/ledger/services.yml")
	if strings.Index(s, "service: nginx") > strings.Index(s, "standby-vpsco") {
		t.Fatalf("the create must land before the updated records:\n%s", s)
	}
	l := ledger.Load(testutil.LoadConfig(t, dir), nil).Collection("services")
	for id, port := range map[string]string{webDev + "/nginx": "TCP 80", standby: "TCP 1111", nas: "TCP 2222"} {
		if r := l.Get(id); r == nil || r.Data["port"] != port {
			t.Fatalf("%s: %+v", id, r)
		}
	}
	if len(res.Records) != 3 {
		t.Fatalf("%v", res.Records)
	}
}

func TestBatchThatBreaksAnAnchorIsInvalid(t *testing.T) {
	t.Parallel()
	dir := sharedFileLedger(t)
	testutil.Replace(t, dir, "s.json", `"tag": {"type": "string"}`, `"tag": {}`)
	testutil.Replace(t, dir, "data/all.yml", "- {name: ann}\n  - {name: bob}", "- {name: ann, tag: &t [a]}\n  - {name: bob, tag: *t}")
	before := snapshot(t, dir)
	_, err := batch(t, dir, false, editOp(t, dir, "people", "ann", map[string]any{"tag": "x"}), editOp(t, dir, "people", "bob", map[string]any{"tag": "y"}))
	var be *edit.BatchError
	if !errors.As(err, &be) || !errors.Is(be.Items[0].Err, edit.ErrBadRequest) || !strings.Contains(be.Items[0].Err.Error(), "anchor") {
		t.Fatalf("%v", err)
	}
	sameTree(t, before, snapshot(t, dir))
}
