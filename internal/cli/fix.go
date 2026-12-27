package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/embedharbor/ehbom/internal/bundle"
	"github.com/embedharbor/ehbom/internal/repair"
	c "github.com/embedharbor/ehbom/pkg/contract"
	"github.com/embedharbor/ehbom/pkg/engine"
)

type workflowError struct{ key, message string }

func (e workflowError) Error() string { return e.key }

var (
	cancelled = workflowError{"CANCELLED", "Input ended. No changes were saved."}
	changed   = workflowError{"FILE_CHANGED", "The original, facts or saved revision changed or is missing. Check your files and try again."}
	conflict  = workflowError{"OUTPUT_EXISTS", "Output already exists or is unavailable. Choose a new path with --out."}
)

// A partial line at EOF must never count as approval.
func readAnswer(in *bufio.Reader, out io.Writer, prompt string) (string, error) {
	if _, e := io.WriteString(out, prompt); e != nil {
		return "", bundle.ErrIO
	}
	b, e := in.ReadSlice('\n')
	if errors.Is(e, context.Canceled) {
		return "", context.Canceled
	}
	if errors.Is(e, io.EOF) {
		return "", cancelled
	}
	if e != nil {
		return "", workflowError{"INPUT_ERROR", "Cannot read a complete answer. Use one line of less than 64 KiB."}
	}
	line := strings.TrimSuffix(string(b[:len(b)-1]), "\r")
	if !utf8.ValidString(line) || strings.IndexFunc(line, unicode.IsControl) >= 0 {
		return "", workflowError{"INVALID_ANSWER", "Use plain text without control characters."}
	}
	return strings.TrimSpace(line), nil
}

func fixedPath(source, requested string) (string, error) {
	if requested != "" {
		if _, e := os.Lstat(requested); !os.IsNotExist(e) {
			return "", conflict
		}
		return requested, nil
	}
	base := filepath.Base(source)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	if stem == "" {
		stem = "sbom"
	}
	for i := 1; i <= 10000; i++ {
		suffix := ""
		if i > 1 {
			suffix = fmt.Sprintf("-%d", i)
		}
		name := stem + ".fixed" + suffix + ".json"
		if _, e := os.Lstat(name); os.IsNotExist(e) {
			return name, nil
		} else if e != nil {
			return "", conflict
		}
	}
	return "", conflict
}

func repairLabel(intent c.Object) string {
	if intent["method"] == "DECLARE_CRA_PRODUCT" {
		return "cra:CRA-003 + cra:CRA-005"
	}
	return changeLabel(text(intent["ruleId"]))
}

// Display the *whole* reviewed operation list. If it cannot fit, direct the
// operator to the file workflow rather than approving a truncated preview.
func previewChanges(out io.Writer, p c.Plan, path string) error {
	var b strings.Builder
	intent := obj(p.Proposal["intent"])
	items := list(p.Proposal["items"])
	if len(items) > 0 {
		fmt.Fprintf(&b, "\nChange preview  %d repairs, one revision and one undo\n", len(items))
	} else {
		fmt.Fprintf(&b, "\nChange preview  %s  %s\n", changeLabel(text(intent["method"])), repairLabel(intent))
	}
	fmt.Fprintf(&b, "  Source of facts  %s\n", changeLabel(text(p.Proposal["origin"])))
	if p.Proposal["synthetic"] == true {
		b.WriteString("  Synthetic example data\n")
	}
	if p.Proposal["outcome"] == "EDIT_ONLY" {
		b.WriteString("  Explicit edit only. No finding is claimed resolved.\n")
	}
	index := 0
	for _, v := range list(p.Proposal["operations"]) {
		op := obj(v)
		if index < len(items) {
			item := obj(items[index])
			paths := list(item["paths"])
			if len(paths) > 0 && paths[0] == op["path"] {
				action := obj(item["intent"])
				index++
				fmt.Fprintf(&b, "\n  [%d/%d] %s  %s\n", index, len(items), repairLabel(action), changeLabel(text(action["method"])))
			}
		}
		field := strconv.Quote(text(op["path"]))
		if off, ok := op["byteOffset"]; ok {
			field = fmt.Sprintf("byte %v", off)
		}
		for _, part := range []struct{ key, marker string }{{"oldValue", "-"}, {"value", "+"}} {
			val, ok := op[part.key]
			if !ok {
				continue
			}
			raw, e := json.Marshal(val)
			if e != nil {
				return engine.ErrPlan
			}
			// JSON escapes LF/ESC. Quote non-printing Unicode as well.
			visible := string(raw)
			if strings.IndexFunc(visible, func(r rune) bool { return !strconv.IsPrint(r) }) >= 0 {
				visible = strconv.QuoteToASCII(visible)
			}
			fmt.Fprintf(&b, "  %s %s = %s\n", part.marker, field, visible)
		}
		if b.Len() > 64<<10 {
			return workflowError{"PREVIEW_LIMIT", "The full preview exceeds 64 KiB. Review a saved plan with plan and preview."}
		}
	}
	if index != len(items) {
		return engine.ErrPlan
	}
	fmt.Fprintf(&b, "\nSave revision   %q\nKeep the original and revision for undo. The private history stores the plan, reports and revision.\n", path)
	if _, e := io.WriteString(out, b.String()); e != nil {
		return bundle.ErrIO
	}
	return nil
}

func unchanged(path string, original []byte, max int) bool {
	data, err := bundle.File(path, max)
	return err == nil && bytes.Equal(original, data)
}

func (o options) fix(ctx context.Context, raw []byte, input io.Reader, out io.Writer) (any, int, error) {
	if len(o.profiles) == 0 && o.values["lock"] == "" {
		o.profiles = []string{"all"}
	}
	s, e := o.scope(raw)
	if e != nil {
		return nil, 2, e
	}
	if s.DetachedSignature || engine.Protected(raw) {
		return nil, 5, workflowError{"PROTECTED_INPUT", "This input is protected or has a detached signature. It is read-only."}
	}
	r, e := engine.Validate(ctx, raw, s)
	if e != nil {
		return nil, 4, e
	}
	if r.Execution == "INCOMPLETE" {
		return nil, 4, engine.ErrRun
	}
	path, e := fixedPath(o.pos[0], o.values["out"])
	if e != nil {
		return nil, 2, e
	}
	in := bufio.NewReaderSize(input, 64<<10)
	if _, e = fmt.Fprintf(out, "\nReview  %q\nChecks  %s    Decision  %s\n", o.pos[0], strings.Join(s.Profiles, ", "), r.Gate); e != nil {
		return nil, 2, bundle.ErrIO
	}
	if s.Strict {
		fmt.Fprintln(out, "CISA strict mode requires an embedded signature.")
	}
	var facts []byte
	factPath := o.values["facts"]
	if factPath != "" {
		facts, e = bundle.File(factPath, c.MaxFacts)
	} else {
		var selected [][]byte
		selected, e = pickManyFacts(ctx, in, out, raw, r)
		if e == nil && len(selected) == 1 {
			facts = selected[0]
		} else if e == nil && len(selected) > 1 {
			group := make([]json.RawMessage, len(selected))
			for i, f := range selected {
				group[i] = f
			}
			facts, e = json.Marshal(group)
		}
	}
	if reason, ok := e.(workflowError); ok && reason.key == "NO_GUIDED_REPAIR" {
		return nil, 5, e
	}
	if e != nil {
		return nil, 2, e
	}
	if facts == nil {
		return nil, 0, nil
	}
	p, e := engine.Plan(ctx, raw, facts, s)
	if e != nil {
		var issue *repair.BatchError
		if errors.As(e, &issue) {
			return nil, 5, workflowError{"BATCH_REFUSED", fmt.Sprintf("Repair %d cannot be planned (%s). Review the value and check for conflicting selections. No files changed.", issue.Item, issue.Err)}
		}
		if errors.Is(e, engine.ErrRun) || errors.Is(e, engine.ErrSource) {
			return nil, 5, e
		}
		return nil, 5, workflowError{"PLAN_REFUSED", "Cannot plan this change. Check the value, target, selected checks and any signature or source restrictions. No files changed."}
	}
	plan, e := c.Encode(p)
	if e != nil {
		return nil, 4, engine.ErrRun
	}
	p, e = engine.Preview(plan)
	if e != nil {
		return nil, 5, e
	}
	if e = previewChanges(out, p, path); e != nil {
		return nil, 5, e
	}
	decision, e := readAnswer(in, out, "Apply these changes? [y/N] ")
	if e != nil {
		return nil, 2, e
	}
	if !strings.EqualFold(decision, "y") && !strings.EqualFold(decision, "yes") {
		fmt.Fprintln(out, "Cancelled. No files changed.")
		return nil, 0, nil
	}
	if ctx.Err() != nil {
		return nil, 4, engine.ErrRun
	}
	if !unchanged(o.pos[0], raw, c.MaxSource) || (factPath != "" && !unchanged(factPath, facts, c.MaxFacts)) {
		return nil, 5, changed
	}
	if o.values["lock"] != "" {
		current, err := o.scope(raw)
		if err != nil || !reflect.DeepEqual(current, s) {
			return nil, 3, engine.ErrLock
		}
	}
	files, e := engine.Apply(ctx, raw, facts, plan, c.Digest(plan))
	if e != nil {
		var issue *repair.BatchError
		if errors.As(e, &issue) {
			return nil, 5, workflowError{"BATCH_REFUSED", fmt.Sprintf("Repair %d did not pass the final checks. No changes were saved.", issue.Item)}
		}
		if len(list(p.Proposal["items"])) > 0 && errors.Is(e, engine.ErrVerification) {
			return nil, 5, workflowError{"BATCH_REFUSED", "The combined revision failed verification. Review the selected repairs. No changes were saved."}
		}
		return nil, 5, e
	}
	items := list(p.Proposal["items"])
	rec, e := saveFix(ctx, o.pos[0], path, raw, files, len(items))
	if e != nil {
		return nil, 5, e
	}
	if e = showChange(out, files["before.json"], files); e != nil {
		return nil, 2, e
	}
	if len(items) > 1 {
		fmt.Fprintf(out, "\nBatch  %d repairs verified together\n", len(items))
		for i, v := range items {
			intent := obj(obj(v)["intent"])
			result := "RESOLVED"
			if intent["method"] == "ENTER_BOM_URL" {
				result = "LOCATOR_CORRECTED"
			}
			fmt.Fprintf(out, "  [%d] %s  %s  %q\n", i+1, result, repairLabel(intent), text(obj(intent["target"])["pointer"]))
		}
	}
	_, e = fmt.Fprintf(out, "Saved   %q\nFix ID  %s\nBundle  %q\nUse ehbom history or ehbom undo --last in this directory.\n", path, rec.ID, rec.bundlePath())
	if e != nil {
		return nil, 2, bundle.ErrIO
	}
	return nil, 0, nil
}

func showChange(out io.Writer, before []byte, files engine.Bundle) error {
	var a, b c.Report
	var rec c.Receipt
	if c.Decode(before, &a) != nil || c.Decode(files["after.json"], &b) != nil || c.Decode(files["receipt.json"], &rec) != nil {
		return engine.ErrBundle
	}
	if changeSummary(out, a, b, rec) != nil {
		return bundle.ErrCommitted
	}
	return nil
}
