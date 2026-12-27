package profile

import (
	"strings"
	"testing"
)

func TestProducerRoleAndOrganizationCount(test *testing.T) {
	component := Object{"authors": []any{Object{"name": "First"}, Object{"name": "Second"}}}
	authors := cisaProducer(component, "/components/0")
	if authors.Status != ruleUnassessed || authors.JSONPointer != "/components/0/authors" || authors.Code != "AUTHOR_ROLE_UNCONFIRMED" {
		test.Fatalf("authors are not producers: %+v", authors)
	}
	component["manufacturer"] = Object{"name": "Origin"}
	if cisaProducer(component, "/components/0").Status != rulePassed {
		test.Fatal("an explicit manufacturer is independent of the authors")
	}
	for _, scenario := range []struct{ kind, name, expected string }{
		{"Organization", " North  Coast ", rulePassed}, {"Person", "Other", rulePassed}, {"Organization", "Other", ruleFailed},
	} {
		graph := bsiSPDXGraph{nodes: map[string]Object{
			"primary": {"type": "Organization", "name": "North Coast"},
			"other":   {"type": scenario.kind, "name": scenario.name},
		}}
		var last standardEvidence
		spdxProducers(Object{"originatedBy": []any{"primary", "other"}}, "/@graph/2", graph, func(item standardEvidence) { last = item })
		if last.Status != scenario.expected || last.Status == ruleFailed && last.JSONPointer != "/@graph/2/originatedBy" {
			test.Fatalf("wrong organizational cardinality: %+v", last)
		}
	}
}

func TestConflictingLicenseClaimsDoNotPassIndividually(test *testing.T) {
	for _, values := range [][]string{{"UNKNOWN", "WITHHELD"}, {"WITHHELD", "UNKNOWN"}} {
		component := Object{"properties": []any{
			Object{"name": "sbom:disclosure:license", "value": values[0]},
			Object{"name": "sbom:disclosure:license", "value": values[1]},
		}}
		doc := &Document{Format: "CycloneDX", Raw: Object{"components": []any{component}}}
		rule := assessCycloneDXLicenses(doc)
		if rule.Status != ruleFailed || len(rule.Evidence) != 1 || rule.Evidence[0].Code != disclosureConflict || rule.Evidence[0].Disclosure != "" {
			test.Fatalf("the practice must not receive a second, positive claim: %+v", rule)
		}
	}
}

func TestGenerationContextIsNotABooleanFlag(test *testing.T) {
	if !booleanAttributes.MatchString("approved: true; archived: false") || booleanAttributes.MatchString("Lifecycle: build") || booleanAttributes.MatchString("after the build") {
		test.Fatal("flags cannot substitute for a generation phase")
	}
}

func TestDisclosureBelongsToOneOwnerAndOneField(t *testing.T) {
	property := func(name, value string) Object {
		return Object{"name": "sbom:disclosure:" + name, "value": value}
	}
	for _, variant := range []struct{ value, expected string }{
		{"UNKNOWN", disclosureUnknown}, {"WITHHELD", disclosureWithheld}, {"N/A", disclosureAmbiguous},
		{"NOASSERTION", "NOASSERTION"}, {"unknown to some users", disclosureAmbiguous},
	} {
		nested := Object{"name": "library", "properties": []any{property("version", variant.value)}}
		child := Object{"name": "library", "components": []any{nested}}
		root := Object{"name": "library", "version": "4", "properties": []any{property("version", "WITHHELD")}}
		doc := &Document{Format: "CycloneDX", Root: root, Raw: Object{"components": []any{child}, "metadata": Object{"component": root}}}
		var report standardValidation
		report.collectDeclarations(doc)
		if report.Declarations.Total != 4 || len(report.Disclosures) != 2 || report.Disclosures[0].Status != ruleFailed {
			t.Fatalf("incorrect ownership or lost conflict: %+v", report.Disclosures)
		}
		for _, owner := range report.Declarations.Owners {
			field := owner.Fields["2.2"]
			switch owner.Owner {
			case "/components/0/components/0":
				if field.Marker != variant.expected || field.Present || field.MarkerPointer != owner.Owner+"/properties/0/value" {
					t.Fatalf("incorrect scoped disclosure: %+v", field)
				}
			case "/metadata/component":
				if field.Marker != disclosureConflict || !field.Present || field.ValuePointer != "/metadata/component/version" {
					t.Fatalf("a marker suppressed the concrete value: %+v", field)
				}
			default:
				if field.Marker != "" || field.Present {
					t.Fatal("another owner's marker was borrowed")
				}
			}
		}
	}
}

func TestDisclosureConflictAndBoundedPositiveEvidence(t *testing.T) {
	var packages []any
	for index := range 120 {
		comment := "Disclosure version: UNKNOWN;"
		if index == 119 {
			comment += "Disclosure version: WITHHELD;"
		}
		packages = append(packages, Object{"comment": comment})
	}
	var report standardValidation
	report.collectDeclarations(&Document{Format: "SPDX", Raw: Object{"packages": packages}})
	if report.Declarations.Total != 121 || len(report.Declarations.Owners) != 32 || len(report.Disclosures) != 100 {
		t.Fatal("machine evidence or display cap does not reflect actual coverage")
	}
	first := report.Disclosures[0]
	if first.Code != disclosureConflict || first.Status != ruleFailed || first.JSONPointer != "/packages/119/comment" {
		t.Fatal("a late conflict was displaced by positive evidence")
	}
}

func TestDeclaredGeneratorVersionsRemainBound(t *testing.T) {
	for _, variant := range []struct {
		other, unknown bool
		status         string
	}{{false, false, ruleFailed}, {false, true, rulePassed}, {true, false, ruleFailed}, {true, true, ruleFailed}} {
		tools := []any{Object{"name": "producer"}}
		if variant.other {
			tools = append(tools, Object{"name": "compiler", "version": "2"})
		}
		metadata := Object{"tools": Object{"components": tools}}
		if variant.unknown {
			metadata["properties"] = []any{Object{"name": "sbom:disclosure:toolVersion", "value": "UNKNOWN"}}
		}
		var report standardValidation
		report.collectDeclarations(&Document{Format: "CycloneDX", Raw: Object{"metadata": metadata}})
		rule := report.metadataRule(standardRule{ID: "1.5", Status: rulePassed})
		if rule.Status != variant.status || rule.AffectedCount != len(tools) || len(rule.Evidence) != len(tools) {
			t.Fatalf("tool version association failed: %+v", rule)
		}
		if rule.Status == ruleFailed && rule.Evidence[0].JSONPointer != "/metadata/tools/components/0/name" {
			t.Fatal("version borrowed from second tool")
		}
	}
}

func TestSpdxCreatorIsNotAToolOrAComponentProducer(t *testing.T) {
	items := []any{
		Object{"type": "SpdxDocument", "creationInfo": "_:creation", "spdxId": "urn:doc", "comment": "Disclosure author: UNKNOWN;"},
		Object{"type": "CreationInfo", "@id": "_:creation", "createdBy": []any{"urn:tool"}, "createdUsing": []any{"urn:tool"}},
		Object{"type": "Tool", "spdxId": "urn:tool", "name": "compiler-4.1"},
		Object{"type": "Organization", "spdxId": "urn:vendor", "name": "maker"},
		Object{"type": "software_Package", "spdxId": "urn:pkg", "originatedBy": []any{"urn:vendor"}},
	}
	var result standardValidation
	result.collectDeclarations(&Document{Format: "SPDX", Encoding: "JSON-LD", Raw: Object{"@graph": items}})
	fields := result.Declarations.Owners[0].Fields
	if fields["1.3"].Present || fields["1.3"].Marker != disclosureUnknown || fields["1.5"].ValuePointer != "/@graph/2/name" ||
		result.Declarations.Owners[1].Fields["2.4"].ValuePointer != "/@graph/3/name" {
		t.Fatal("wrong creator, generator or producer")
	}
}

func TestIdentifierOwnershipAndHashPairing(t *testing.T) {
	component := Object{"name": "Suite", "purl": "pkg:generic/library@3.0"}
	item := cisaComponentIdentifier(component, "/components/2")
	if item.Status != ruleUnassessed || item.Code != "IDENTIFIER_OWNER_UNCONFIRMED" || item.JSONPointer != "/components/2/purl" {
		t.Fatal("an unverified alias must neither pass nor be a proven contradiction")
	}
	if componentVersionEvidence(&Document{Format: "CycloneDX"}, component, "/components/2").Status == rulePassed {
		t.Fatal("version fallback used a different coordinate")
	}
	component["purl"] = "pkg:generic/suite@3.0"
	if cisaComponentIdentifier(component, "/components/2").Status != rulePassed {
		t.Fatal("same coordinate rejected")
	}
	for _, field := range []string{"2.5", "2.6"} {
		for _, size := range []int{64, 128} {
			hash := Object{"alg": "SHA-512", "content": strings.Repeat("a", size)}
			check := cisaHashDeclaration(field, hash, "/components/0/hashes/1")
			if (check.Status == ruleFailed) != (size == 64) || !strings.HasPrefix(check.JSONPointer, "/components/0/hashes/1") {
				t.Fatal("hash length not matched to its own algorithm")
			}
		}
	}
}
