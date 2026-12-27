package profile

import (
	"encoding/json"
	"strconv"
	"testing"
)

func TestRelationshipProjection(test *testing.T) {
	for _, scenario := range []struct {
		format, encoding, raw, owner, kind, source, target string
	}{
		{"SPDX", "JSON", `{"packages":[{"SPDXID":"left"},{"SPDXID":"right"}],"relationships":[{"relationshipType":"DEPENDENCY_OF","spdxElementId":"right","relatedSpdxElement":"left"}]}`, "/packages/0", "DIRECT", "/relationships/0/spdxElementId", "/packages/1"},
		{"SPDX", "JSON-LD", `{"@graph":[{"type":"software_Package","spdxId":"a"},{"type":"software_Package","spdxId":"b"},{"type":"Relationship","from":"a","to":["b"],"relationshipType":"contains","completeness":"complete"}]}`, "/@graph/0", "CONTAINS", "/@graph/2/to/0", "/@graph/1"},
		{"CycloneDX", "JSON", `{"components":[{"bom-ref":"a","components":[{"bom-ref":"b"}]}],"dependencies":[{"ref":"a","dependsOn":[]}]}`, "/components/0", "CONTAINS", "/components/0/components/0", "/components/0/components/0"},
	} {
		doc := &Document{Format: scenario.format, Encoding: scenario.encoding}
		if err := json.Unmarshal([]byte(scenario.raw), &doc.Raw); err != nil {
			test.Fatal(err)
		}
		report := collectRelationships(doc)
		if report.Total != 2 || report.Owners[0].Owner != scenario.owner || report.Owners[1].Count != 0 || report.Owners[0].Count == 0 {
			test.Fatalf("wrong direction: %+v", report)
		}
		if item := report.Owners[0].Records[0]; item != (relationshipFact{scenario.kind, scenario.source, scenario.target, "RESOLVED"}) {
			test.Fatalf("incorrect relation: %+v", item)
		}
		if relationshipRule(report, standardRule{Status: ruleFailed}).Status != rulePassed {
			test.Fatal("lost typed relationship")
		}
	}
}

func TestRelationshipProjectionLimitsDoNotSuppressConflicts(test *testing.T) {
	components, edges := []any{}, []any{}
	for index := range 48 {
		ref := strconv.Itoa(index)
		components = append(components, Object{"bom-ref": ref})
		edges = append(edges, Object{"ref": ref, "dependsOn": []any{}})
	}
	edges = append(edges, Object{"ref": "47", "dependsOn": []any{"0"}})
	doc := &Document{Format: "CycloneDX", Encoding: "JSON", Raw: Object{"components": components, "dependencies": edges}}
	report := collectRelationships(doc)
	if report.Total != 48 || len(report.Owners) != 32 || relationshipRule(report, standardRule{}).Status != ruleFailed {
		test.Fatal("missed contradiction after projection cap")
	}
	doc.Raw["dependencies"] = []any{Object{"ref": "0", "dependsOn": []any{"missing"}}}
	if relationshipRule(collectRelationships(doc), standardRule{}).Status != ruleUnassessed {
		test.Fatal("unresolved reference treated as a local package")
	}
}

func TestInferredSubjectAndOptionalName(test *testing.T) {
	component := Object{"SPDXID": "SPDXRef-single"}
	doc := &Document{Format: "SPDX", Components: []Object{component}, Raw: Object{"SPDXID": "SPDXRef-DOCUMENT"}}
	graph := craGraph{nodes: map[string]craNode{"SPDXRef-single": {component, "SPDXRef-single", "/packages/0"}}}
	graph.spdx2(doc)
	if !graph.inferred || graph.subject == nil {
		test.Fatal("implicit single package is not an explicit declaration")
	}
	doc.Format = "CycloneDX"
	if !craIdentifiable(doc, Object{"purl": "pkg:generic/example@1"}) || craIdentifiable(doc, Object{"purl": "broken"}) {
		test.Fatal("optional name confused with all identifying details")
	}
}
