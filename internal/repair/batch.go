package repair

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/embedharbor/ehbom/internal/format"
	c "github.com/embedharbor/ehbom/pkg/contract"
)

// BatchError identifies the selected item without quoting its private input.
type BatchError struct {
	Item int
	Err  error
}

func (e *BatchError) Error() string { return fmt.Sprintf("repair %d: %v", e.Item, e.Err) }
func (e *BatchError) Unwrap() error { return e.Err }

var errConflict = errors.New("overlapping or incompatible targets")

// ProposeBatch stages only diagnostic-backed actions. Every fact binds to the
// original bytes, while each editor sees prior edits to check preconditions,
// reference uniqueness and overlapping writes. No intermediate is published.
func ProposeBatch(ctx context.Context, raw, facts []byte, assessment object) ([]byte, object, error) {
	// Keep the original JSON for each item. The ordinary facts parser must
	// see duplicate names, invalid strings and the original numeric spelling.
	var entries []json.RawMessage
	if len(raw) > format.MaxBytes || len(facts) > c.MaxFacts || json.Unmarshal(facts, &entries) != nil || len(entries) < 2 || len(entries) > c.MaxBatch {
		return nil, nil, errFacts
	}
	doc, err := format.Parse(raw)
	if err != nil {
		return nil, nil, errTarget
	}
	var staged editor
	snapshots := map[string]object{}
	var items []any
	var revisionSelected bool
	var synthetic bool
	for i, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		refuse := func(reason error) ([]byte, object, error) { return nil, nil, &BatchError{i + 1, reason} }
		f, e := readFacts(raw, entry)
		if e != nil {
			return refuse(errFacts)
		}
		if i == 0 {
			synthetic = f["synthetic"].(bool)
		} else if f["synthetic"] != synthetic {
			return refuse(errFacts)
		}
		target := obj(f["target"])
		action := editor{doc: doc, ops: staged.ops, facts: f, target: target, path: str(target["pointer"]), previous: len(staged.ops), snapshots: snapshots}
		if e = action.bind(); e != nil {
			return refuse(e)
		}
		start := len(action.ops)
		if e = action.prepare(); e != nil {
			return refuse(e)
		}
		if len(action.ops) <= start {
			return refuse(errTarget)
		}
		proposal, e := action.describe(assessment)
		if e != nil {
			return refuse(e)
		}
		if proposal["outcome"] == "EDIT_ONLY" {
			return refuse(errDiagnosis)
		}
		paths := make([]any, 0, len(action.ops)-start)
		for _, op := range action.ops[start:] {
			path := str(obj(op)["path"])
			paths = append(paths, path)
			if path == "/version" {
				revisionSelected = true
			}
		}
		items = append(items, object{"intent": proposal["intent"], "checks": proposal["checks"], "paths": paths})
		staged = action
	}
	if revisionSelected {
		staged.path = "/version"
	}
	proposal := object{"origin": staged.facts["origin"], "synthetic": synthetic, "intent": object{"method": "BATCH"}, "items": items}
	candidate, p, err := staged.finish(raw, proposal, nil)
	if err != nil {
		return nil, nil, err
	}
	// Rendering used the fully populated parent objects. The ordered
	// preview must show each addition once, at the step which supplied it.
	for _, entry := range staged.ops {
		op := obj(entry)
		if snapshot, ok := snapshots[str(op["path"])]; ok {
			op["value"] = snapshot
		}
	}
	if _, err = BatchSteps(p); err != nil || bytes.Equal(candidate, raw) {
		return nil, nil, errConflict
	}
	return candidate, p, nil
}

// BatchSteps binds each listed diagnosis to its contiguous operations in the
// exact order reviewed. Only the leading document revision can be shared.
func BatchSteps(p object) ([]object, error) {
	items, ops := arr(p["items"]), arr(p["operations"])
	_, syntheticOK := p["synthetic"].(bool)
	if !syntheticOK || p["origin"] != "USER_SUPPLIED_UNVERIFIED" || !keys(obj(p["intent"]), "method") || obj(p["intent"])["method"] != "BATCH" || !keys(p, "origin", "synthetic", "intent", "items", "operations") ||
		len(items) < 2 || len(items) > c.MaxBatch || len(ops) < len(items) {
		return nil, errConflict
	}
	steps := make([]object, 0, len(items))
	claimed := map[string]bool{}
	first := str(obj(ops[0])["path"])
	if (first == "/version" || first == "/documentNamespace") && !firstPath(obj(items[0]), first) {
		claimed[first] = true
		ops = ops[1:]
	}
	for _, v := range items {
		item := obj(v)
		paths := arr(item["paths"])
		intent := obj(item["intent"])
		if !keys(item, "intent", "checks", "paths") || len(paths) == 0 || len(paths) > len(ops) ||
			len(arr(item["checks"])) == 0 || intent["method"] == "BATCH" || str(intent["method"]) == "" {
			return nil, errConflict
		}
		for i, path := range paths {
			if str(path) == "" || claimed[str(path)] || obj(ops[i])["path"] != path {
				return nil, errConflict
			}
			claimed[str(path)] = true
		}
		steps = append(steps, object{"intent": intent, "checks": item["checks"], "operations": ops[:len(paths)]})
		ops = ops[len(paths):]
	}
	if len(ops) != 0 {
		return nil, errConflict
	}
	return steps, nil
}

func firstPath(item object, path string) bool {
	paths := arr(item["paths"])
	return len(paths) > 0 && paths[0] == path
}
