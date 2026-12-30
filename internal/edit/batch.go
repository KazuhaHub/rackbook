package edit

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/ledger"
	"github.com/kazuhahub/rackbook/internal/yamledit"
)

// BatchItem is what happened to one op of a batch.
type BatchItem struct {
	Kind       Kind
	Collection string
	ID         string // id after the change
	Hash       string
	Changed    bool
}

// ItemError is one problem of a batch.
type ItemError struct {
	Index      int // position in the ops, -1 for a record outside the batch
	Collection string
	ID         string
	Err        error
}

// BatchError means a batch is refused; nothing was written.
type BatchError struct{ Items []ItemError }

func (e *BatchError) Error() string {
	parts := make([]string, len(e.Items))
	for i, it := range e.Items {
		parts[i] = it.Err.Error()
		if it.Index >= 0 {
			parts[i] = fmt.Sprintf("item %d: %s", it.Index, parts[i])
		}
	}
	return "the changes are refused: " + strings.Join(parts, "; ")
}

type recordKey struct{ collection, id string }

type batchOp struct {
	op      Op
	c       *ledger.Collection
	cur     *ledger.Record // edit: the record in the base, nil when it is not there
	newID   string
	confirm string // Secret-scan trailer of a used confirmation
	changed bool
}

// ApplyBatch performs adds and edits as one change: every op is checked against
// the same base, the resulting ledger is validated once, and either all files
// are written or none. Ops may refer to each other in any order. Deletes are
// not supported. Refusals come as a *BatchError; with dryRun a validation
// failure also returns the result, which holds the diffs.
func ApplyBatch(cfg *config.Config, ops []Op, dryRun bool) (*Result, error) {
	if len(ops) == 0 {
		return nil, fmt.Errorf("%w: no changes", ErrBadRequest)
	}
	base := ledger.Load(cfg, nil)
	var errs []ItemError
	fail := func(i int, id string, err error) {
		errs = append(errs, ItemError{Index: i, Collection: ops[i].Collection, ID: ledger.SafeID(cfg, ops[i].Collection, id), Err: err})
	}

	// Find what every op touches and what it ends as, so that ops can be checked
	// against each other whatever their order.
	items := make([]batchOp, len(ops))
	touched := map[recordKey]int{} // existing record -> first edit of it
	final := map[recordKey]int{}   // id after the change -> first op ending with it
	created := map[recordKey]int{} // id -> the add that creates it
	renamed := map[recordKey]bool{}
	adds := map[string]int{}
	first := func(m map[recordKey]int, k recordKey, i int) {
		if _, ok := m[k]; !ok {
			m[k] = i
		}
	}
	for i, op := range ops {
		it := &items[i]
		it.op, it.newID = op, op.ID
		if it.c = base.Collection(op.Collection); it.c == nil || (op.Kind != Add && op.Kind != Edit) {
			continue
		}
		it.op.Data = Normalize(op.Data)
		if op.Kind == Add {
			it.newID = ledger.ID(it.c.Collection, len(it.c.Records)+adds[op.Collection], it.op.Data)
			adds[op.Collection]++
			first(created, recordKey{op.Collection, it.newID}, i)
		} else {
			cur, err := findRecord(it.c, Op{Kind: Edit, ID: op.ID})
			if err != nil {
				continue
			}
			it.cur, it.newID = cur, ledger.ID(it.c.Collection, cur.Index, it.op.Data)
			first(touched, recordKey{op.Collection, cur.ID}, i)
			if it.newID != cur.ID {
				renamed[recordKey{op.Collection, cur.ID}] = true
			}
		}
		if len(it.c.Key) > 0 {
			first(final, recordKey{op.Collection, it.newID}, i)
		}
	}

	for i := range items {
		it := &items[i]
		op, c := it.op, it.c
		if c == nil {
			fail(i, op.ID, fmt.Errorf("%w %q", ErrUnknownCollection, op.Collection))
			continue
		}
		if op.Kind != Add && op.Kind != Edit {
			fail(i, op.ID, fmt.Errorf("%w: a batch only adds and edits records", ErrBadRequest))
			continue
		}
		if len(op.Data) == 0 {
			fail(i, it.newID, fmt.Errorf("%w: data must not be empty", ErrBadRequest))
			continue
		}
		// Secrets first, as in Apply.
		line, err := checkSecrets(cfg, c, op, it.newID)
		if err != nil {
			fail(i, it.newID, err)
			continue
		}
		it.confirm = line
		safe := ledger.SafeID(cfg, c.Name, it.newID)
		if op.Kind == Edit {
			if j, ok := created[recordKey{c.Name, op.ID}]; ok && it.cur == nil {
				fail(i, op.ID, fmt.Errorf("%w: item %d updates the record that item %d creates; put the final data in the create", ErrBadRequest, i, j))
				continue
			}
			cur, err := findRecord(c, op)
			if err != nil {
				fail(i, op.ID, err)
				continue
			}
			if j := touched[recordKey{c.Name, cur.ID}]; j != i {
				fail(i, op.ID, fmt.Errorf("%w: items %d and %d change the same record", ErrBadRequest, j, i))
				continue
			}
			if op.Module != nil {
				if err := op.Module.checkEdit(cur.Data, op.Data); err != nil {
					fail(i, op.ID, err)
					continue
				}
			}
		} else if op.Module != nil {
			if err := op.Module.checkAdd(op.Data); err != nil {
				fail(i, it.newID, err)
				continue
			}
		}
		if len(c.Key) == 0 {
			continue
		}
		if j := final[recordKey{c.Name, it.newID}]; j != i {
			fail(i, it.newID, fmt.Errorf("%w: items %d and %d end with the same id %q", ErrBadRequest, j, i, safe))
			continue
		}
		// An id is free when its holder is renamed away by this batch.
		if ex := c.Get(it.newID); ex != nil && ex != it.cur && !renamed[recordKey{c.Name, ex.ID}] {
			fail(i, it.newID, &ConflictError{Message: fmt.Sprintf("%s %q already exists", c.Name, safe), Current: ex})
		}
	}
	if len(errs) > 0 {
		return nil, &BatchError{Items: errs}
	}

	// Edits first: they keep record positions, so the positions of the base stay
	// valid. Adds insert records and therefore come last.
	files := map[string][]byte{}
	for _, kind := range []Kind{Edit, Add} {
		for i := range items {
			it := &items[i]
			if it.op.Kind != kind {
				continue
			}
			src, ok := files[it.c.File]
			if !ok {
				var err error
				if src, err = base.ReadFile(it.c.File); err != nil {
					return nil, err
				}
			}
			opts := yamledit.Opts{Order: it.c.Schema.Order(), ItemOrder: it.c.Schema.ItemOrders()}
			if len(it.c.Key) > 0 {
				opts.GroupField = it.c.Key[0]
			}
			var out []byte
			var err error
			if kind == Add {
				out, err = yamledit.Add(src, it.c.Path, it.op.Data, opts)
			} else {
				out, err = yamledit.Edit(src, it.c.Path, it.cur.Index, it.op.Data, opts)
			}
			if err != nil {
				// Changes are applied one by one, so a file with anchors can break half way.
				if strings.Contains(err.Error(), "unknown anchor") {
					err = fmt.Errorf("%w: this would remove a YAML anchor that is still used; edit the file by hand", ErrBadRequest)
				}
				fail(i, it.newID, err)
				continue
			}
			it.changed = string(out) != string(src)
			files[it.c.File] = out
		}
	}
	if len(errs) > 0 {
		return nil, &BatchError{Items: errs}
	}

	res := &Result{Items: make([]BatchItem, len(items))}
	var colls, source []string
	var one *batchOp // the changed op, when there is only one
	for i := range items {
		it := &items[i]
		res.Items[i] = BatchItem{Kind: it.op.Kind, Collection: it.c.Name, ID: it.newID, Changed: it.changed}
		if !it.changed {
			res.Items[i].Hash = it.cur.Hash
			continue
		}
		one = it
		ref := RecordRef(it.c.Name, ledger.SafeID(cfg, it.c.Name, it.newID))
		res.Records = append(res.Records, ref)
		if it.confirm != "" {
			// named, so that it confirms this record and no other one of the commit
			res.Trailers = append(res.Trailers, it.confirm+" record "+ref)
		}
		if !slices.Contains(colls, it.c.Name) {
			colls = append(colls, it.c.Name)
		}
		if it.op.Module != nil {
			source = []string{"Source: " + it.op.Module.Name}
		}
	}
	if len(res.Records) == 0 {
		return res, nil
	}
	res.Trailers = append(res.Trailers, source...)
	if len(res.Records) == 1 {
		res.Kind, res.Collection, res.ID, res.SubjectID = one.op.Kind, one.c.Name, one.newID, ledger.SafeID(cfg, one.c.Name, one.newID)
	} else {
		res.SubjectText = fmt.Sprintf("ledger: apply %d changes (%s)", len(res.Records), sanitizeSubject(strings.Join(colls, ", ")))
		res.RecordText = strings.Join(res.Records, ",")
	}

	overlay := map[string][]byte{}
	for f, b := range files {
		if old, err := base.ReadFile(f); err != nil || string(old) != string(b) {
			overlay[f] = b
		}
	}
	after, err := finish(cfg, base, overlay, dryRun, res)
	var invalid *InvalidError
	if errors.As(err, &invalid) {
		if !dryRun {
			res = nil
		}
		return res, byItem(cfg, items, invalid.Issues)
	}
	if err != nil {
		return nil, err
	}
	for i := range res.Items {
		if ac := after.Collection(res.Items[i].Collection); ac != nil && items[i].changed {
			if r := ac.Get(res.Items[i].ID); r != nil {
				res.Items[i].Hash = r.Hash
			}
		}
	}
	return res, nil
}

// byItem splits validation problems by the op that ends as the record they are
// on; a problem on another record has index -1.
func byItem(cfg *config.Config, items []batchOp, issues []ledger.Issue) *BatchError {
	owner := map[recordKey]int{}
	for i, it := range items {
		owner[recordKey{it.c.Name, ledger.SafeID(cfg, it.c.Name, it.newID)}] = i
	}
	out := &BatchError{}
	at := map[recordKey]*InvalidError{}
	for _, is := range issues {
		k := recordKey{is.Collection, is.ID}
		inv := at[k]
		if inv == nil {
			inv = &InvalidError{}
			at[k] = inv
			index, ok := owner[k]
			if !ok {
				index = -1
			}
			out.Items = append(out.Items, ItemError{Index: index, Collection: is.Collection, ID: is.ID, Err: inv})
		}
		inv.Issues = append(inv.Issues, is)
	}
	return out
}
