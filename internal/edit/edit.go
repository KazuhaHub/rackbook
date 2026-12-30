// Package edit applies one semantic change (add, edit or delete a record) to
// the YAML files of a ledger: it checks the base hash, splices the file,
// validates the whole ledger and only then writes.
package edit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/kazuhahub/rackbook/internal/config"
	"github.com/kazuhahub/rackbook/internal/fsutil"
	"github.com/kazuhahub/rackbook/internal/ledger"
	"github.com/kazuhahub/rackbook/internal/secretscan"
	"github.com/kazuhahub/rackbook/internal/validate"
	"github.com/kazuhahub/rackbook/internal/yamledit"
)

// Kind is the type of change.
type Kind string

const (
	Add    Kind = "add"
	Edit   Kind = "edit"
	Delete Kind = "delete"
)

// Op is a semantic edit. It carries no file positions, so it can be replayed
// on a newer checkout.
type Op struct {
	Kind       Kind
	Collection string
	ID         string         // edit, delete: the record being changed
	Hash       string         // edit, delete: base hash; empty skips the check
	Data       map[string]any // add, edit: the full new record
	// ClearReferences (delete): remove the references to the record from the
	// records that hold them, in the same change. Without it a record that is
	// still referenced is not deleted (*ReferencedError).
	ClearReferences bool
	// MayUpdate says whether the caller may update records of a collection. It is
	// asked for every collection whose records ClearReferences would edit; nil
	// means yes. A "no" refuses the delete with a *ForbiddenError.
	MayUpdate func(collection string) bool
	// ConfirmNotSecret accepts confirm-tier secret findings (heuristics) on add and
	// edit: the editor said "this is not a secret". Block-tier findings ignore
	// it. Callers set it only when they may accept it (never for a token write
	// that becomes a pull request). ConfirmedBy names who confirmed.
	ConfirmNotSecret bool
	ConfirmedBy      string
	// RestoredFrom (add, edit) marks the change as the restore of a version of the
	// record from that commit (the full hash): the commit subject says "restore" and
	// the commit carries a "Restored-from:" trailer.
	RestoredFrom string
	// Module, when set, applies the write rules of a module token (ModuleRule).
	Module *ModuleRule
	// DryRun runs every check but writes nothing: Result.Before and Result.After
	// hold the files the change would rewrite.
	DryRun bool
}

// ModuleRule is what a module's write may do (docs/modules.md, section 2.3):
// create records tagged source=Name, and update records that carry that source,
// changing only Fields (and source). A module never deletes.
type ModuleRule struct {
	Name   string
	Fields []string
}

// ModuleError means a module write breaks its rules. It is reported as 403
// forbidden.
type ModuleError struct{ Message string }

func (e *ModuleError) Error() string { return e.Message }

func (m *ModuleRule) checkAdd(data map[string]any) error {
	if data["source"] != m.Name {
		return &ModuleError{fmt.Sprintf("module %q may only create records with source %q", m.Name, m.Name)}
	}
	return nil
}

// checkEdit compares the new record with the current one, both normalized, so a
// key that was added or removed counts as a change.
func (m *ModuleRule) checkEdit(cur, data map[string]any) error {
	if cur["source"] != m.Name {
		return &ModuleError{fmt.Sprintf("module %q may only update records with source %q, not manual records or those of another module", m.Name, m.Name)}
	}
	if data["source"] != m.Name {
		return &ModuleError{fmt.Sprintf("module %q must keep source %q on the records it updates", m.Name, m.Name)}
	}
	own := map[string]bool{"source": true}
	for _, f := range m.Fields {
		own[f] = true
	}
	cur = Normalize(cur)
	var changed []string
	for k, v := range cur {
		if !own[k] && !sameJSON(v, data[k]) {
			changed = append(changed, k)
		}
	}
	for k := range data {
		if _, ok := cur[k]; !ok && !own[k] {
			changed = append(changed, k)
		}
	}
	if len(changed) > 0 {
		sort.Strings(changed)
		return &ModuleError{fmt.Sprintf("module %q may not change %s: only %s are its own", m.Name, strings.Join(changed, ", "), strings.Join(m.Fields, ", "))}
	}
	return nil
}

func sameJSON(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// Result describes a successful change.
type Result struct {
	Kind       Kind
	Collection string
	ID         string // id after the change (the old id for delete)
	Hash       string
	Data       map[string]any
	Files      []string // config-relative files that were written; empty when nothing changed
	// Trailers are extra commit trailers: Secret-scan when a confirmation was used.
	Trailers []string
	// SubjectID is the id shown in the commit subject and the Record trailer: ID,
	// or its redacted form when the key fields hold a secret.
	SubjectID string

	// Restored is the commit a restore took the record from (Op.RestoredFrom).
	Restored string

	// SubjectText and RecordText replace the commit subject and the Record
	// trailer for changes that are not record edits (data type changes).
	SubjectText string
	RecordText  string
	// Records and Items describe a batch (ApplyBatch): Records holds one
	// "Record:" trailer value per changed record, Items one entry per op.
	Records []string
	Items   []BatchItem
	// Cleared lists the references removed by a delete with ClearReferences.
	Cleared []ledger.Reference
	// Before and After are the old and new contents of the files a dry run would
	// write (config-relative paths); nil otherwise.
	Before, After map[string][]byte
}

// Changed reports whether any file was written.
func (r *Result) Changed() bool { return len(r.Files) > 0 }

// Subject is the commit subject for the change.
func (r *Result) Subject() string {
	if r.SubjectText != "" {
		return r.SubjectText
	}
	kind := string(r.Kind)
	if r.Restored != "" {
		kind = "restore"
	}
	return fmt.Sprintf("ledger(%s): %s %s", r.Collection, kind, sanitizeSubject(r.shownID()))
}

// Record is the value of the "Record:" commit trailer for this change.
func (r *Result) Record() string {
	if r.SubjectText != "" {
		return r.RecordText
	}
	return RecordRef(r.Collection, r.shownID())
}

func (r *Result) shownID() string {
	if r.SubjectID != "" {
		return r.SubjectID
	}
	return r.ID
}

// maxRecordID is how many characters of an id the trailer keeps.
const maxRecordID = 100

// RecordRef is the one definition of the "Record:" trailer value:
// "<collection>/<id>" on a single line. Control characters in the id become
// spaces; an id longer than 100 characters is cut to 100 and gets "~" and the
// first 8 hex digits of the SHA-256 of the whole id, so long ids stay stable
// and distinct. Both the commit trailer and the history search call this.
func RecordRef(collection, id string) string {
	clean := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, id)
	if r := []rune(clean); len(r) > maxRecordID {
		sum := sha256.Sum256([]byte(id))
		clean = string(r[:maxRecordID]) + "~" + hex.EncodeToString(sum[:4])
	}
	return strings.TrimSpace(collection + "/" + clean)
}

// sanitizeSubject keeps ids from injecting extra lines or trailers into a
// commit message: control characters become spaces and the length is capped.
func sanitizeSubject(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 120 {
		s = string(r[:120]) + "…"
	}
	return s
}

// Errors returned by Apply.
var (
	ErrUnknownCollection = errors.New("unknown collection")
	ErrBadRequest        = errors.New("bad request")
)

// ConflictError means the record changed (or exists, or vanished) since the base hash.
type ConflictError struct {
	Message string
	Current *ledger.Record // nil when the record no longer exists
}

func (e *ConflictError) Error() string { return e.Message }

// ForbiddenError means a change would edit records the caller may not edit:
// clearing references touches the collections that hold them.
type ForbiddenError struct{ Collection string }

func (e *ForbiddenError) Error() string {
	return fmt.Sprintf("clearing the references would edit records in %s, which you may not update", e.Collection)
}

// ReferencedError means other records still point at the record to delete.
type ReferencedError struct {
	Collection string
	ID         string
	Refs       []ledger.Reference
}

func (e *ReferencedError) Error() string {
	parts := make([]string, 0, len(e.Refs))
	for i, r := range e.Refs {
		if i == 5 {
			parts = append(parts, fmt.Sprintf("and %d more", len(e.Refs)-5))
			break
		}
		parts = append(parts, fmt.Sprintf("%s/%s (%s)", r.Collection, r.ID, r.Field))
	}
	return fmt.Sprintf("%s %q is still referenced by %s", e.Collection, e.ID, strings.Join(parts, ", "))
}

// InvalidError carries the check errors a write would introduce.
type InvalidError struct{ Issues []ledger.Issue }

func (e *InvalidError) Error() string {
	parts := make([]string, len(e.Issues))
	for i, is := range e.Issues {
		parts[i] = is.String()
	}
	return "the change would make the ledger invalid: " + strings.Join(parts, "; ")
}

// Normalize makes request data safe to write: json.Number becomes int64 or
// float64, and null values are dropped (an unset field is an absent key).
func Normalize(data map[string]any) map[string]any {
	out := make(map[string]any, len(data))
	for k, v := range data {
		if v == nil {
			continue
		}
		out[k] = normValue(v)
	}
	return out
}

func normValue(v any) any {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i
		}
		f, _ := x.Float64()
		return f
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = normValue(e)
		}
		return out
	case map[string]any:
		return Normalize(x)
	}
	return v
}

// Apply performs op on the files under cfg.Dir.
func Apply(cfg *config.Config, op Op) (*Result, error) {
	base := ledger.Load(cfg, nil)
	c := base.Collection(op.Collection)
	if c == nil {
		return nil, fmt.Errorf("%w %q", ErrUnknownCollection, op.Collection)
	}
	src, err := base.ReadFile(c.File)
	if err != nil {
		return nil, err
	}
	opts := yamledit.Opts{Order: c.Schema.Order(), ItemOrder: c.Schema.ItemOrders()}
	if len(c.Key) > 0 {
		opts.GroupField = c.Key[0]
	}
	var confirmed []string
	if op.Module != nil && op.Kind == Delete {
		return nil, &ModuleError{fmt.Sprintf("module %q may not delete records; mark the record revoked instead", op.Module.Name)}
	}
	if op.Kind != Delete {
		if len(op.Data) == 0 {
			return nil, fmt.Errorf("%w: data must not be empty", ErrBadRequest)
		}
		op.Data = Normalize(op.Data)
		// Before anything is read further or written: Rackbook runs Git without
		// hooks, so no pre-commit scanner would see this record.
		id := op.ID
		if op.Kind == Add {
			id = ledger.ID(c.Collection, len(c.Records), op.Data)
		}
		line, err := checkSecrets(cfg, c, op, id)
		if err != nil {
			return nil, err
		}
		if line != "" {
			confirmed = []string{line}
		}
	}

	var out []byte
	var cur *ledger.Record
	newID := op.ID
	files := map[string][]byte{} // other files changed by the operation
	var cleared []ledger.Reference
	switch op.Kind {
	case Add:
		if op.Module != nil {
			if err := op.Module.checkAdd(op.Data); err != nil {
				return nil, err
			}
		}
		newID = ledger.ID(c.Collection, len(c.Records), op.Data)
		if ex := c.Get(newID); ex != nil && len(c.Key) > 0 {
			return nil, &ConflictError{Message: fmt.Sprintf("%s %q already exists", c.Name, ledger.SafeID(cfg, c.Name, newID)), Current: ex}
		}
		out, err = yamledit.Add(src, c.Path, op.Data, opts)
	case Edit, Delete:
		if cur, err = findRecord(c, op); err != nil {
			return nil, err
		}
		if op.Kind == Edit {
			if op.Module != nil {
				if err := op.Module.checkEdit(cur.Data, op.Data); err != nil {
					return nil, err
				}
			}
			newID = ledger.ID(c.Collection, cur.Index, op.Data)
			if ex := c.Get(newID); ex != nil && ex != cur && len(c.Key) > 0 {
				return nil, &ConflictError{Message: fmt.Sprintf("%s %q already exists", c.Name, ledger.SafeID(cfg, c.Name, newID)), Current: ex}
			}
			out, err = yamledit.Edit(src, c.Path, cur.Index, op.Data, opts)
		} else {
			delSrc := src
			if refs := base.ReferencesTo(c.Name, cur); len(refs) > 0 {
				if !op.ClearReferences {
					return nil, &ReferencedError{Collection: c.Name, ID: cur.ID, Refs: refs}
				}
				for _, r := range refs {
					if op.MayUpdate != nil && !op.MayUpdate(r.Collection) {
						return nil, &ForbiddenError{Collection: r.Collection}
					}
				}
				if files, err = clearReferences(base, refs, cfg.SecretScanner()); err != nil {
					return nil, err
				}
				cleared = refs
				if b, ok := files[c.File]; ok {
					delSrc = b // the record's own file also holds references to it
					delete(files, c.File)
				}
			}
			out, err = yamledit.Delete(delSrc, c.Path, cur.Index, opts)
		}
	default:
		return nil, fmt.Errorf("%w: unknown operation %q", ErrBadRequest, op.Kind)
	}
	if err != nil {
		return nil, err
	}
	res := &Result{Kind: op.Kind, Collection: op.Collection, ID: newID, Data: op.Data, Cleared: cleared, SubjectID: ledger.SafeID(cfg, op.Collection, newID), Trailers: confirmed}
	if op.Module != nil {
		res.Trailers = append(res.Trailers, "Source: "+op.Module.Name)
	}
	if op.RestoredFrom != "" && op.Kind != Delete {
		res.Restored = op.RestoredFrom
		res.Trailers = append(res.Trailers, "Restored-from: "+op.RestoredFrom)
	}
	if string(out) == string(src) && len(files) == 0 {
		res.Hash = ledger.Hash(op.Data)
		return res, nil
	}

	overlay := map[string][]byte{c.File: out}
	for f, b := range files {
		overlay[f] = b
	}
	after, err := finish(cfg, base, overlay, op.DryRun, res)
	if err != nil {
		return nil, err
	}
	if op.Kind != Delete {
		if ac := after.Collection(op.Collection); ac != nil {
			if r := ac.Get(newID); r != nil {
				res.Hash, res.Data = r.Hash, r.Data
			} else if op.Kind == Add && len(ac.Records) > 0 {
				r := ac.Records[len(ac.Records)-1]
				res.ID, res.Hash, res.Data = r.ID, r.Hash, r.Data
			}
		}
	}
	return res, nil
}

// checkSecrets scans the new data of an add or edit; id names the record in the
// findings. When a confirmation silences the findings, line is the commit
// trailer that records it.
func checkSecrets(cfg *config.Config, c *ledger.Collection, op Op, id string) (line string, err error) {
	sc := cfg.SecretScanner()
	ann := secretscan.AnnotationsOf(c.SchemaRaw)
	bad := sc.ScanRecordWith(c.Name, ledger.SafeID(cfg, c.Name, id), op.Data, ann)
	if op.Kind == Edit && len(bad) > 0 {
		// A secret the record already holds is for `rackbook check` to report;
		// refusing every edit of such a record would also lock out the fix.
		if cur, err := findRecord(c, Op{Kind: Edit, ID: op.ID}); err == nil {
			bad = secretscan.Introduced(sc.ScanRecordWith(c.Name, ledger.SafeID(cfg, c.Name, id), cur.Data, ann), bad)
		}
	}
	if len(bad) == 0 {
		return "", nil
	}
	block, confirm := secretscan.Split(bad)
	if len(block) > 0 || !op.ConfirmNotSecret {
		return "", &secretscan.Error{Findings: bad}
	}
	by := strings.TrimSpace(op.ConfirmedBy)
	if by == "" {
		by = "unknown"
	}
	return "Secret-scan: confirmed-not-secret by " + by + " (" + strings.Join(secretscan.RuleIDs(confirm), ", ") + ")", nil
}

// finish validates the ledger with the new file contents (overlay) and, when no
// new error would appear, writes them; either every file is written or none.
// With dryRun nothing is written, and res.Before and res.After are filled even
// when the validation fails. It returns the ledger as it is with the overlay.
func finish(cfg *config.Config, base *ledger.Ledger, overlay map[string][]byte, dryRun bool, res *Result) (*ledger.Ledger, error) {
	after := ledger.Load(cfg, overlay)
	names := make([]string, 0, len(overlay))
	for f := range overlay {
		names = append(names, f)
	}
	sort.Strings(names)
	if dryRun {
		res.Before, res.After = map[string][]byte{}, map[string][]byte{}
		for _, f := range names {
			old, _ := base.ReadFile(f)
			res.Before[f], res.After[f] = old, overlay[f]
		}
		res.Files = names
	}
	if bad := validate.Introduced(validate.Run(base), validate.Run(after)); len(bad) > 0 {
		return after, &InvalidError{Issues: bad}
	}
	if !dryRun {
		if err := writeAll(cfg.Dir, names, overlay); err != nil {
			return nil, err
		}
		res.Files = names
	}
	return after, nil
}

// writeAll writes the files one by one. When one fails, those already written
// get their old content back (a new file is removed), so a failed change leaves
// the work tree as it was.
func writeAll(dir string, names []string, data map[string][]byte) (err error) {
	type previous struct {
		path string
		data []byte // nil: the file did not exist
	}
	var done []previous
	defer func() {
		if err == nil {
			return
		}
		for _, p := range done {
			var rerr error
			if p.data == nil {
				rerr = os.Remove(p.path)
			} else {
				rerr = writeFile(p.path, p.data)
			}
			if rerr != nil {
				err = errors.Join(err, fmt.Errorf("undo %s: %w", p.path, rerr))
			}
		}
	}()
	for _, f := range names {
		p := previous{path: filepath.Join(dir, filepath.FromSlash(f))}
		old, rerr := os.ReadFile(p.path)
		switch {
		case rerr == nil:
			p.data = append([]byte{}, old...)
		case !errors.Is(rerr, os.ErrNotExist):
			return rerr
		}
		if err := writeFile(p.path, data[f]); err != nil {
			return err
		}
		done = append(done, p)
	}
	return nil
}

// clearReferences removes the references refs from the records that hold them
// and returns the new content of every file it changed (config-relative path).
// Record positions do not move, so the references of one file are applied one
// after the other on the evolving text.
func clearReferences(l *ledger.Ledger, refs []ledger.Reference, sc *secretscan.Scanner) (map[string][]byte, error) {
	type recKey struct{ coll, id string }
	targets := map[recKey]map[string]map[string]bool{} // record -> field -> referenced values
	var order []recKey
	for _, r := range refs {
		k := recKey{r.Collection, r.ID}
		if targets[k] == nil {
			targets[k] = map[string]map[string]bool{}
			order = append(order, k)
		}
		if targets[k][r.Field] == nil {
			targets[k][r.Field] = map[string]bool{}
		}
		targets[k][r.Field][r.Value] = true
	}
	files := map[string][]byte{}
	var bad []secretscan.Finding
	for _, k := range order {
		c := l.Collection(k.coll)
		rec := c.Get(k.id)
		if rec == nil {
			continue
		}
		data := map[string]any{}
		for f, v := range rec.Data {
			data[f] = v
		}
		for field, values := range targets[k] {
			delete(data, field)
			if list, ok := rec.Data[field].([]any); ok { // a many-reference keeps its other values
				keep := []any{}
				for _, v := range list {
					if !values[ledger.Str(v)] {
						keep = append(keep, v)
					}
				}
				if len(keep) > 0 {
					data[field] = keep
				}
			}
		}
		ann := secretscan.AnnotationsOf(c.SchemaRaw)
		// Rewriting a record must not slip a secret in; one that was already
		// there is for `rackbook check` to report, not a reason to refuse.
		bad = append(bad, secretscan.Introduced(sc.ScanRecordWith(k.coll, ledger.SafeID(l.Config, k.coll, k.id), rec.Data, ann), sc.ScanRecordWith(k.coll, ledger.SafeID(l.Config, k.coll, k.id), data, ann))...)
		src, ok := files[c.File]
		if !ok {
			var err error
			if src, err = l.ReadFile(c.File); err != nil {
				return nil, err
			}
		}
		opts := yamledit.Opts{Order: c.Schema.Order(), ItemOrder: c.Schema.ItemOrders()}
		if len(c.Key) > 0 {
			opts.GroupField = c.Key[0]
		}
		out, err := yamledit.Edit(src, c.Path, rec.Index, data, opts)
		if err != nil {
			return nil, err
		}
		files[c.File] = out
	}
	if len(bad) > 0 {
		return nil, &secretscan.Error{Findings: bad}
	}
	return files, nil
}

func findRecord(c *ledger.Collection, op Op) (*ledger.Record, error) {
	var rec *ledger.Record
	if len(c.Key) == 0 {
		if n, err := strconv.Atoi(strings.TrimPrefix(op.ID, "#")); err == nil {
			for _, r := range c.Records {
				if r.Index == n {
					rec = r
				}
			}
		}
	} else {
		rec = c.Get(op.ID)
	}
	if rec == nil {
		return nil, &ConflictError{Message: fmt.Sprintf("%s %q no longer exists", c.Name, op.ID)}
	}
	if op.Hash != "" && op.Hash != rec.Hash {
		return nil, &ConflictError{Message: fmt.Sprintf("%s %q was changed by someone else", c.Name, op.ID), Current: rec}
	}
	return rec, nil
}

// WriteFile replaces path atomically, keeping its permissions (0644 for a new file).
func WriteFile(path string, data []byte) error { return writeFile(path, data) }

func writeFile(path string, data []byte) error {
	mode := os.FileMode(0o644)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".rackbook-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	return fsutil.Rename(tmp.Name(), path)
}
