package engine

import (
	"bytes"
	"context"
	c "github.com/embedharbor/ehbom/pkg/contract"
	"os"
	"slices"
	"testing"
)

func sample(t *testing.T, name string) []byte {
	t.Helper()
	b, e := os.ReadFile("../../testdata/" + name + ".json")
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func clone(t *testing.T, r c.Report) c.Report {
	t.Helper()
	raw, e := c.Encode(r)
	var v c.Report
	if e != nil || c.Decode(raw, &v) != nil {
		t.Fatal("report round trip")
	}
	return v
}
func TestCompareInventory(t *testing.T) {
	scope, _ := c.Selection([]string{"all"}, false, false)
	r, e := Validate(t.Context(), sample(t, "author"), scope)
	if e != nil || !Consistent(r) {
		t.Fatal("expected real assessment")
	}
	x := clone(t, r)
	rules := array(objectOf(x.Assessment["cisa"])["requirements"])
	slices.Reverse(rules)
	if Compare(r, x).Status != "MATCH" {
		t.Fatal("rule order should not matter")
	}
	objectOf(rules[1])["additionalEvidence"] = "external"
	if Compare(r, x).Status != "DIFFERENT" {
		t.Fatal("lost evidence delta")
	}
	rules[1] = rules[0]
	if Compare(x, x).Status != "NOT_COMPARABLE" {
		t.Fatal("duplicate/absent rule")
	}
	for _, mutate := range []func(*c.Report){
		func(y *c.Report) { y.Gate = "ALLOW" },
		func(y *c.Report) { y.Run.Core = "other" },
		func(y *c.Report) { y.Run.Parent = "unknown" },
		func(y *c.Report) { objectOf(objectOf(y.Assessment["format"])["summary"])["findingsTruncated"] = true },
		func(y *c.Report) { objectOf(y.Assessment["format"])["findings"] = nil },
		func(y *c.Report) { delete(y.Assessment, "cra") },
		func(y *c.Report) { objectOf(y.Assessment["bsi"])["status"] = "PRIVATE" },
	} {
		z := clone(t, r)
		mutate(&z)
		if Compare(z, z).Exit != 3 {
			t.Fatal("incomplete match")
		}
	}
	v := clone(t, r)
	v.Run.Source = c.Identify([]byte("other"))
	if Compare(v, r).Exit != 3 {
		t.Fatal("source binding")
	}
}

func TestReplayUndo(t *testing.T) {
	src := sample(t, "author")
	facts := sample(t, "author-facts")
	scope, _ := c.Selection([]string{"all"}, false, false)
	plan, e := Plan(t.Context(), src, facts, scope)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := c.Encode(plan)
	step := Step{facts, raw, c.Digest(raw)}
	result, e := Replay(t.Context(), src, []Step{step})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = Replay(t.Context(), src, []Step{step, step}); e == nil {
		t.Fatal("stale replay")
	}
	restored, e := Undo(t.Context(), src, result)
	if e != nil || !bytes.Equal(restored["working.json"], src) {
		t.Fatal("undo")
	}
	for key, b := range result {
		result[key] = append(bytes.Clone(b), ' ')
		if _, e = Undo(t.Context(), src, result); e == nil {
			t.Fatal("tamper not caught", key)
		}
		result[key] = b
	}
	scope.DetachedSignature = true
	if _, e = Plan(t.Context(), src, facts, scope); e != ErrSource {
		t.Fatal("signed input")
	}
	if _, e = Validate(t.Context(), []byte(`{"x":"-----BEGIN PRIV\u0041TE KEY-----"}`), scope); e != ErrSource {
		t.Fatal("protected")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, e = Validate(ctx, src, scope); e != ErrRun {
		t.Fatal("cancellation")
	}
}

func TestAllProfilesOnInvalidInput(t *testing.T) {
	s, _ := c.Selection([]string{"all"}, false, false)
	for _, tc := range []struct {
		b    []byte
		want int
	}{
		{[]byte("{"), 1},
		{[]byte(`{"bomFormat":"CycloneDX","specVersion":"9.0"}`), 3},
		{sample(t, "bom"), 1},
	} {
		r, e := Validate(t.Context(), tc.b, s)
		if e != nil || r.Exit != tc.want {
			t.Errorf("wanted %d, got %d, err=%v", tc.want, r.Exit, e)
		}
	}
}

// A change in the applicability of a previously passing BSI field is only
// legitimate when the exact component becomes a linked SBOM. A new owner,
// disappearing evidence or a newly failed requirement must still block.
func TestScopeTransitions(t *testing.T) {
	bsi := func(owner, state string) c.Report {
		check := object{"owner": owner, "status": state}
		rule := object{"code": "filename", "status": state, "checks": []any{check}}
		return c.Report{Assessment: object{"bsi": object{"rules": []any{rule}}}}
	}
	proposal := object{"intent": object{"method": "ENTER_BOM_URL", "target": object{"pointer": "/components/0/externalReferences/0/url"}}}
	before := bsi("/components/0", "PASSED")
	after := bsi("/components/0", "NOT_APPLICABLE")
	if _, retired, bad := changes(before, after, proposal); bad || !slices.Equal(retired, []string{"bsi:filename"}) {
		t.Fatal("role transition")
	}
	for _, other := range []c.Report{bsi("/components/1", "NOT_APPLICABLE"), bsi("/components/0", "FAILED"), bsi("/components/0", "NOT_ASSESSED"), {}} {
		if _, _, bad := changes(before, other, proposal); !bad {
			t.Fatal("regression accepted")
		}
	}
	if _, _, bad := changes(before, after, object{}); !bad {
		t.Fatal("wrong operation")
	}
	cra := func(format, status string) c.Report {
		return c.Report{Assessment: object{"format": object{"status": format}, "cra": object{"rules": []any{object{"id": "CRA-003", "status": status}}}}}
	}
	for _, state := range []string{"PASSED", "NOT_APPLICABLE", "NOT_ASSESSED"} {
		if _, _, bad := changes(cra("VALID", state), cra("VALID", "REVIEW_REQUIRED"), nil); !bad {
			t.Fatal("new review hidden")
		}
	}
	if _, _, bad := changes(cra("INVALID", "NOT_ASSESSED"), cra("VALID", "FAILED"), nil); !bad {
		t.Fatal("failure hidden")
	}
	if fresh, _, bad := changes(cra("INVALID", "NOT_ASSESSED"), cra("VALID", "REVIEW_REQUIRED"), nil); bad || len(fresh) != 1 {
		t.Fatal("newly assessed rule missing")
	}
}
