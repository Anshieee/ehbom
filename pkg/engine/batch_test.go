package engine

import (
	"bytes"
	"errors"
	"maps"
	"strings"
	"testing"

	c "github.com/embedharbor/ehbom/pkg/contract"
)

func batchJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := c.Encode(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func batchFact(src []byte, method, path string, ref any, value string) c.Object {
	return c.Object{
		"contractVersion": 2, "kind": "facts", "sourceSha256": c.Digest(src), "synthetic": true,
		"method": method, "value": value, "origin": "USER_SUPPLIED_UNVERIFIED",
		"target": c.Object{"pointer": path, "componentRef": ref},
		"record": c.Object{"buildId": "local", "reference": "synthetic batch test"},
	}
}

func batchRoundTrip(t *testing.T, src []byte, scope c.Scope, entries ...c.Object) (c.Plan, Bundle) {
	t.Helper()
	ctx := t.Context()
	original := bytes.Clone(src)
	facts := batchJSON(t, entries)
	p, err := Plan(ctx, src, facts, scope)
	if err != nil {
		t.Fatal(err)
	}
	plan := batchJSON(t, p)
	preview, err := Preview(plan)
	if err != nil || objectOf(preview.Proposal["intent"])["method"] != "BATCH" ||
		len(array(preview.Proposal["items"])) != len(entries) || preview.FactsSHA != c.Digest(facts) {
		t.Fatal("missing or unbound batch preview", err)
	}
	files, err := Apply(ctx, src, facts, plan, c.Digest(plan))
	if err != nil || !bytes.Equal(files["plan.json"], plan) || c.Identify(files["revised.json"]) != p.Output {
		t.Fatal("batch differs from approved output", err)
	}
	report, err := VerifyBundle(ctx, src, files)
	if err != nil || !bytes.Equal(batchJSON(t, report), files["after.json"]) {
		t.Fatal("bundle verification", err)
	}
	fresh, err := Validate(ctx, files["revised.json"], scope)
	if err != nil || Compare(report, fresh).Status != "MATCH" {
		t.Fatal("reassessment differed from independent validation", err)
	}
	restored, err := Undo(ctx, src, files)
	if err != nil || !bytes.Equal(restored["working.json"], original) || !bytes.Equal(original, src) ||
		!bytes.Equal(restored["after.json"], files["before.json"]) {
		t.Fatal("one undo must restore the original bytes and report", err)
	}
	return preview, files
}

func TestBatchAuthorApproval(t *testing.T) {
	src := sample(t, "author")
	scope, _ := c.Selection([]string{"all"}, false, false)
	author := batchFact(src, "ENTER_SBOM_AUTHOR", "/metadata/authors/0/name", nil, "HP")
	tool := batchFact(src, "ENTER_GENERATOR_VERSION", "/metadata/tools/components/0/version", nil, "2.4.0")
	entries := []c.Object{author, tool,
		batchFact(src, "ENTER_CREATION_TIME", "/metadata/timestamp", nil, "2026-01-01T00:00:00Z"),
		batchFact(src, "ENTER_LIFECYCLE", "/metadata/lifecycles/0/phase", nil, "build"),
	}
	p, files := batchRoundTrip(t, src, scope, entries...)
	ops := array(p.Proposal["operations"])
	if len(ops) != 5 || objectOf(ops[0])["path"] != "/version" || !bytes.Contains(files["revised.json"], []byte(`"version":2`)) {
		t.Fatal("expected exactly one revision and four changes")
	}
	var receipt c.Receipt
	if c.Decode(files["receipt.json"], &receipt) != nil || receipt.Gate != "BLOCK" || receipt.Outcome != "RESOLVED" {
		t.Fatal("a verified batch can still leave unrelated failures")
	}
	ctx := t.Context()
	facts, plan := batchJSON(t, entries), files["plan.json"]
	reject := func(input, answers, review []byte, approval string) {
		t.Helper()
		if partial, err := Apply(ctx, input, answers, review, approval); err == nil || partial != nil {
			t.Fatal("unexpected partial or unapproved result")
		}
	}
	reject(src, facts, plan, c.Digest(facts))
	reject(append(bytes.Clone(src), ' '), facts, plan, c.Digest(plan))
	reject(src, batchJSON(t, []c.Object{tool, author, entries[2], entries[3]}), plan, c.Digest(plan))
	objectOf(ops[len(ops)-1])["value"] = "changed"
	forged := batchJSON(t, p)
	reject(src, facts, forged, c.Digest(forged))

	for _, key := range []string{"plan.json", "receipt.json", "after.json", "revised.json"} {
		previous := files[key]
		files[key] = append(bytes.Clone(previous), ' ')
		if partial, err := Undo(ctx, src, files); err == nil || partial != nil {
			t.Fatal("accepted altered bundle member", key)
		}
		files[key] = previous
	}
}

func TestBatchRejectsIncompatibleEntries(t *testing.T) {
	src := sample(t, "author")
	scope, _ := c.Selection([]string{"all"}, false, false)
	author := batchFact(src, "ENTER_SBOM_AUTHOR", "/metadata/authors/0/name", nil, "HP")
	for _, other := range []c.Object{
		batchFact(src, "ENTER_SBOM_AUTHOR", "/metadata/authors/0/name", nil, "Other"),
		batchFact(src, "ENTER_CREATION_TIME", "/metadata/timestamp", nil, "not-a-timestamp"),
		batchFact([]byte("different source"), "ENTER_CREATION_TIME", "/metadata/timestamp", nil, "2026-01-01T00:00:00Z"),
	} {
		if p, err := Plan(t.Context(), src, batchJSON(t, []c.Object{author, other}), scope); err == nil || p.Proposal != nil {
			t.Fatal("invalid second action yielded a plan")
		}
	}
}

func TestBatchTwoLocationsOneRequirement(t *testing.T) {
	// Both packages fail the same version rule. Neither intermediate edit
	// satisfies the rule by itself. The final revision must resolve both.
	var doc c.Object
	if c.Decode(sample(t, "spdx23-missing"), &doc) != nil {
		t.Fatal("fixture")
	}
	second := maps.Clone(objectOf(array(doc["packages"])[0]))
	second["SPDXID"], second["name"] = "SPDXRef-Two", "another-codec"
	doc["packages"] = append(array(doc["packages"]), second)
	src := batchJSON(t, doc)
	scope, _ := c.Selection([]string{"cisa"}, false, false)
	answers := func(input []byte) []c.Object {
		return []c.Object{
			batchFact(input, "ENTER_COMPONENT_VERSION", "/packages/1/versionInfo", "SPDXRef-Two", "2.0"),
			batchFact(input, "ENTER_COMPONENT_VERSION", "/packages/0/versionInfo", "SPDXRef-Training", "1.0"),
		}
	}
	p, files := batchRoundTrip(t, src, scope, answers(src)...)
	for _, item := range array(p.Proposal["items"]) {
		if objectOf(objectOf(item)["intent"])["ruleId"] != "cisa:2.2" {
			t.Fatal("missing same-rule occurrence")
		}
	}
	var updated c.Object
	if c.Decode(files["revised.json"], &updated) != nil || !strings.HasPrefix(str(updated["documentNamespace"]), "urn:sha256:") || len(array(p.Proposal["operations"])) != 3 {
		t.Fatal("expected one new SPDX namespace")
	}
	packages := array(updated["packages"])
	if objectOf(packages[0])["versionInfo"] != "1.0" || objectOf(packages[1])["versionInfo"] != "2.0" {
		t.Fatal("package target mismatch")
	}

	// Leaving a third occurrence unresolved fails the existing rule-level
	// postcondition. Do not return a partly corrected file or a receipt.
	third := maps.Clone(second)
	third["SPDXID"], third["name"] = "SPDXRef-Three", "third-codec"
	doc["packages"] = append(array(doc["packages"]), third)
	input := batchJSON(t, doc)
	facts := batchJSON(t, answers(input))
	incomplete, err := Plan(t.Context(), input, facts, scope)
	if err != nil {
		t.Fatal(err)
	}
	plan := batchJSON(t, incomplete)
	if partial, err := Apply(t.Context(), input, facts, plan, c.Digest(plan)); !errors.Is(err, ErrVerification) || partial != nil {
		t.Fatal("batch must fail final verification without publishing", err)
	}
}
