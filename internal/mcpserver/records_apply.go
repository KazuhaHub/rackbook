package mcpserver

import (
	"context"
	"fmt"
	"slices"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kazuhahub/rackbook/internal/apierr"
	"github.com/kazuhahub/rackbook/internal/auth"
	"github.com/kazuhahub/rackbook/internal/edit"
	"github.com/kazuhahub/rackbook/internal/gitstore"
	"github.com/kazuhahub/rackbook/internal/ledger"
	"github.com/kazuhahub/rackbook/internal/roles"
)

// maxChanges is the most changes one records_apply call takes: room for a
// device with its addresses and services, with a diff a person can still read.
const maxChanges = 50

type applyChange struct {
	Action       string         `json:"action" jsonschema:"create or update"`
	Collection   string         `json:"collection" jsonschema:"collection name from collections_list"`
	ID           string         `json:"id,omitempty" jsonschema:"update only: the record id"`
	ExpectedHash string         `json:"expected_hash,omitempty" jsonschema:"update only, required: the hash from records_get"`
	Data         map[string]any `json:"data" jsonschema:"the full record (not a patch): every field"`
	Confirm      bool           `json:"confirm_not_secret,omitempty" jsonschema:"set true only after a secret_suspected error on this item, when you have checked the value is not a secret"`
}

type recordsApplyIn struct {
	Changes        []applyChange `json:"changes" jsonschema:"1 to 50 creates and updates, written in one change or not at all"`
	DryRun         bool          `json:"dry_run,omitempty" jsonschema:"validate and show the change without writing it"`
	IdempotencyKey string        `json:"idempotency_key,omitempty" jsonschema:"a repeated call with the same key and arguments within 24 hours returns the first result"`
}

type appliedRecord struct {
	Item       int    `json:"item" jsonschema:"position in changes, from 0"`
	Action     string `json:"action"`
	Collection string `json:"collection"`
	ID         string `json:"id"`
	Hash       string `json:"hash"`
	Changed    bool   `json:"changed"`
}

type applyDryRun struct {
	Valid    bool             `json:"valid" jsonschema:"the changes pass validation and the secret scan"`
	Changed  bool             `json:"changed" jsonschema:"false when the write would change nothing"`
	WouldBe  string           `json:"would_be,omitempty" jsonschema:"direct_push or pull_request"`
	Files    []fileDiff       `json:"files"`
	Problems []apierr.Problem `json:"problems"`
}

// applyOut names the records by id and hash and holds no record data, which
// keeps the result of a real write small. A dry run also holds the diffs, and
// can be refused by the size cap; nothing was written then.
type applyOut struct {
	Change   *changeOut      `json:"change,omitempty" jsonschema:"absent when nothing changed or on a dry run"`
	Records  []appliedRecord `json:"records"`
	Message  string          `json:"message"`
	DryRun   *applyDryRun    `json:"dry_run,omitempty"`
	Replayed bool            `json:"replayed,omitempty" jsonschema:"true when this is the first result of the same idempotency_key"`
}

func (t *tools) addApplyTool(s *mcp.Server) {
	addTool[recordsApplyIn, applyOut](t, s, &mcp.Tool{Name: "records_apply",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: new(false), OpenWorldHint: new(false)},
		Description: "Create and update several records in one change, for records that belong together. 1 to 50 changes; they may refer to each other in any order, and either all are written or none. data is the whole record; an update needs id and expected_hash from records_get. Deletes are not taken: use records_delete. result.change tells whether it was committed or opened as a pull request (url): if one change needs a pull request, all of them go into it. A refusal lists the problems of each item; a conflict there gives only the id and current hash, so re-read with records_get. dry_run shows the diff without writing."},
		t.recordsApply)
}

// changeOps turns the arguments into ops; problems are the arguments that are
// wrong by themselves.
func changeOps(changes []applyChange) (ops []edit.Op, problems []apierr.Problem) {
	for i, c := range changes {
		op := edit.Op{Collection: c.Collection, ID: c.ID, Hash: c.ExpectedHash, Data: intify(c.Data), ConfirmNotSecret: c.Confirm}
		msg := ""
		switch c.Action {
		case auth.ActCreate:
			op.Kind = edit.Add
			if c.ID != "" || c.ExpectedHash != "" {
				msg = "a create takes no id and no expected_hash: the id comes from the data"
			}
		case auth.ActUpdate:
			op.Kind = edit.Edit
			if c.ID == "" || c.ExpectedHash == "" {
				msg = "id and expected_hash are required: call records_get first"
			}
		case auth.ActDelete:
			msg = "records_apply does not delete: use records_delete"
		default:
			msg = "action must be create or update"
		}
		if msg != "" {
			problems = append(problems, apierr.Problem{Item: &i, Collection: c.Collection, Code: "invalid", Message: msg})
		}
		ops = append(ops, op)
	}
	return ops, problems
}

func problemsError(code string, problems []apierr.Problem) *mcp.CallToolResult {
	msg := fmt.Sprintf("item %d: %s", *problems[0].Item, problems[0].Message)
	if n := len(problems) - 1; n > 0 {
		msg += fmt.Sprintf(" (and %d more in details.problems)", n)
	}
	return apiError(code, "nothing was written; "+msg, map[string]any{"problems": problems})
}

func (t *tools) recordsApply(ctx context.Context, req *mcp.CallToolRequest, in recordsApplyIn) (*mcp.CallToolResult, any, error) {
	if len(in.Changes) == 0 || len(in.Changes) > maxChanges {
		return apiError("invalid", fmt.Sprintf("changes takes 1 to %d items", maxChanges), nil), nil, nil
	}
	ops, problems := changeOps(in.Changes)
	if len(problems) > 0 {
		return problemsError("invalid", problems), nil, nil
	}

	// Every item passes the gate of its own action. A refused item refuses the
	// batch before anything of the ledger is read.
	var id *auth.Identity
	for i, c := range in.Changes {
		who, g := t.gate(req, c.Action, roles.Write, c.Collection)
		if g != nil {
			// A session that may not write at all is refused as by the other tools.
			if who := identityOf(req); t.readOnly || who == nil || !who.Can(roles.Write) {
				return apiError(g.code, g.msg, nil), nil, nil
			}
			problems = append(problems, apierr.Problem{Item: &i, Collection: c.Collection, ID: ledger.SafeID(t.backend.Config(), c.Collection, c.ID), Code: g.code, Message: g.msg})
			continue
		}
		id = who
	}
	if len(problems) > 0 {
		if in.DryRun {
			return nil, applyOut{Records: []appliedRecord{}, Message: "the write would fail", DryRun: &applyDryRun{Files: []fileDiff{}, Problems: problems}}, nil
		}
		code := problems[0].Code
		if slices.ContainsFunc(problems, func(p apierr.Problem) bool { return p.Code != code }) {
			code = "invalid"
		}
		return problemsError(code, problems), nil, nil
	}

	// One decision for the whole batch, also for who may confirm a secret.
	opts := gitstore.WriteOptionsForAll(id, t.backend.Config(), ops)
	for i := range ops {
		if ops[i].ConfirmNotSecret {
			if gitstore.MayConfirmWith(id, t.backend.Config(), opts) {
				ops[i].ConfirmedBy = id.IDOrEmpty()
			} else {
				ops[i].ConfirmNotSecret = false
			}
		}
	}
	if in.DryRun {
		return t.dryRunApply(ctx, id, ops, opts)
	}

	prev, remember, unlock, clash := t.once(req, id, "records_apply", in.IdempotencyKey)
	defer unlock()
	if clash != nil {
		return clash, nil, nil
	}
	if out, ok := prev.(applyOut); ok {
		out.Replayed = true
		return nil, out, nil
	}
	res, err := t.backend.WriteFunc(ctx, gitstore.ApplyOpsAs(id, ops, false), id, opts)
	if err != nil {
		return t.writeError(err), nil, nil
	}
	out := applyOut{Records: appliedRecords(res.Result)}
	out.Change, out.Message = changeOf(res)
	remember(out)
	return nil, out, nil
}

func (t *tools) dryRunApply(ctx context.Context, id *auth.Identity, ops []edit.Op, opts gitstore.WriteOptions) (*mcp.CallToolResult, any, error) {
	res, pr, err := t.backend.DryRunFunc(ctx, gitstore.ApplyOpsAs(id, ops, true), opts)
	d := &applyDryRun{Files: []fileDiff{}, Problems: []apierr.Problem{}}
	out := applyOut{Records: []appliedRecord{}, DryRun: d}
	if err != nil {
		problems, ok := apierr.Classify(err).Extra["problems"].([]apierr.Problem)
		if !ok {
			return t.writeError(err), nil, nil
		}
		d.Problems, out.Message = problems, "the write would fail"
		// A diff would show the value the secret scan refused.
		secret := slices.ContainsFunc(problems, func(p apierr.Problem) bool { return p.Code == "secret_detected" || p.Code == "secret_suspected" })
		if res != nil && !secret {
			d.Changed, d.Files = res.Changed(), fileDiffs(res)
		}
		return nil, out, nil
	}
	d.Valid, d.Changed, d.Files, d.WouldBe = true, res.Changed(), fileDiffs(res), "direct_push"
	if pr {
		d.WouldBe = "pull_request"
	}
	out.Records, out.Message = appliedRecords(res), "dry run: nothing was written"
	return nil, out, nil
}

func appliedRecords(res *edit.Result) []appliedRecord {
	out := []appliedRecord{}
	for i, it := range res.Items {
		action := auth.ActUpdate
		if it.Kind == edit.Add {
			action = auth.ActCreate
		}
		out = append(out, appliedRecord{Item: i, Action: action, Collection: it.Collection, ID: it.ID, Hash: it.Hash, Changed: it.Changed})
	}
	return out
}
