package cli

import (
	"fmt"
	"strings"
	"testing"

	c "github.com/embedharbor/ehbom/pkg/contract"
	"github.com/embedharbor/ehbom/pkg/engine"
)

func TestChangeSummaryRoundTrip(t *testing.T) {
	src := read(t, "../../testdata/author.json")
	facts := read(t, "../../testdata/author-facts.json")
	scope, err := c.Selection([]string{"all"}, false, false)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := engine.Plan(t.Context(), src, facts, scope)
	if err != nil {
		t.Fatal(err)
	}
	data, err := c.Encode(plan)
	if err != nil {
		t.Fatal(err)
	}
	applied, err := engine.Apply(t.Context(), src, facts, data, c.Digest(data))
	if err != nil {
		t.Fatal(err)
	}
	restored, err := engine.Undo(t.Context(), src, applied)
	if err != nil {
		t.Fatal(err)
	}
	check := func(before []byte, files engine.Bundle, want ...string) {
		t.Helper()
		var a, z c.Report
		var receipt c.Receipt
		if c.Decode(before, &a) != nil || c.Decode(files["after.json"], &z) != nil || c.Decode(files["receipt.json"], &receipt) != nil {
			t.Fatal("invalid test data")
		}
		var b strings.Builder
		if err := changeSummary(&b, a, z, receipt); err != nil {
			t.Fatal(err)
		}
		for _, field := range append(want, "VALID -> VALID", "Not assessed 10 -> 10", "Warnings 4 -> 4", "Review required 2 -> 2", "CRA-003, CRA-005", "Overall decision  BLOCK") {
			if !strings.Contains(b.String(), field) {
				t.Errorf("missing %q in %s", field, b.String())
			}
		}
	}
	check(applied["before.json"], applied, "APPLY  RESOLVED", "Passed 7 -> 8", "Failed 6 -> 5", "1.3 SBOM author  FAILED -> PASSED", "1.5, 1.7, 1.8, 2.4, 2.7")
	check(applied["after.json"], restored, "UNDO  RESTORED", "Passed 8 -> 7", "Failed 5 -> 6", "1.3 SBOM author  PASSED -> FAILED")
}

func TestChangeSummaryAdmittedRules(t *testing.T) {
	var rules []any
	for i := 0; i < 12; i++ {
		rules = append(rules, c.Object{"code": fmt.Sprintf("rule%d", i), "status": "FAILED", "title": "\x1b[2J\n" + strings.Repeat("x", 500)})
	}
	before := checkSnapshot("bsi", c.Object{"rules": []any{c.Object{"code": "format-validity", "status": "FAILED"}}})
	after := checkSnapshot("bsi", c.Object{"rules": rules})
	var out strings.Builder
	printRuleChanges(&out, before, after)
	for _, want := range []string{"FAILED -> not listed", "not listed -> FAILED", "5 more status changes", "4 more"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("expected %q in %s", want, out.String())
		}
	}
	if strings.ContainsAny(out.String(), "\x1b") || strings.Contains(out.String(), "[2J\n") || strings.Contains(out.String(), strings.Repeat("x", 100)) {
		t.Error("unsafe or unbounded labels")
	}
}
