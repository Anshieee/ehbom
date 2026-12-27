package profile

import "testing"

func TestDependencyEvidenceRequiresExplicitArray(test *testing.T) {
	for _, scenario := range []struct {
		edge  Object
		state string
	}{
		{Object{"ref": "source"}, ""},
		{Object{"ref": "source", "provides": []any{"target"}}, ""},
		{Object{"ref": "source", "dependsOn": nil}, ""},
		{Object{"ref": "source", "dependsOn": []any{}}, "EMPTY"},
		{Object{"ref": "source", "dependsOn": []any{"target"}}, "RESOLVED"},
	} {
		doc := &Document{Format: "CycloneDX", Raw: Object{
			"components":   []any{Object{"bom-ref": "source"}, Object{"bom-ref": "target"}},
			"dependencies": []any{scenario.edge},
		}}
		projection := collectRelationships(doc)
		owner := projection.Owners[0]
		if scenario.state == "" {
			if owner.Count != 0 || relationshipRule(projection, standardRule{}).Status != ruleUnassessed {
				test.Fatal("an omitted dependency list was asserted empty")
			}
		} else if owner.Count != 1 || owner.Records[0].State != scenario.state {
			test.Fatal("an explicit dependency declaration was lost")
		}
	}
}

func TestInlineVersionDispositionAndNotes(test *testing.T) {
	for _, scenario := range []struct{ format, encoding, key string }{
		{"CycloneDX", "JSON", "version"}, {"SPDX", "JSON", "versionInfo"}, {"SPDX", "JSON-LD", "software_packageVersion"},
	} {
		for literal, marker := range map[string]string{"unknown": disclosureUnknown, " WITHHELD ": disclosureWithheld, "NOASSERTION": "NOASSERTION", "N/A": disclosureAmbiguous} {
			owner := newDeclarationOwner("/first", false)
			owner.version(&Document{Format: scenario.format, Encoding: scenario.encoding}, Object{scenario.key: literal})
			field := owner.Fields["2.2"]
			if field.Present || field.Marker != marker || field.MarkerPointer != "/first/"+scenario.key {
				test.Fatal("the literal disposition was lost or treated as a release")
			}
			owner.disclose("2.2", "/first/comment", "unknown")
			if marker != disclosureUnknown {
				marker = disclosureConflict
			}
			if owner.Fields["2.2"].Marker != marker || owner.Fields["2.2"].MarkerPointer != "/first/comment" {
				test.Fatal("a competing statement suppressed the inline marker")
			}
		}
	}
}

func TestSpdxContactIsNotPackageIdentity(test *testing.T) {
	for _, kind := range []string{"email", "urlScheme", "packageUrl"} {
		packageNode := Object{"type": "software_Package", "spdxId": "urn:pkg", "name": "unit",
			"externalIdentifier": []any{Object{"externalIdentifierType": kind, "identifier": "pkg:generic/unit"}},
			"comment":            "Disclosure identifier: UNKNOWN;"}
		var report standardValidation
		report.collectDeclarations(&Document{Format: "SPDX", Encoding: "JSON-LD", Raw: Object{"@graph": []any{packageNode}}})
		field := report.Declarations.Owners[0].Fields["2.3"]
		observed := spdxIdentifiers(packageNode, "/@graph/0", func(standardEvidence) {})
		if field.Present != observed || observed != (kind == "packageUrl") || (field.Marker == disclosureConflict) != observed {
			test.Fatal("package identity and field disclosure disagree")
		}
	}
}

func TestLateCisaFailureRetainsFirstLocation(test *testing.T) {
	rule := standardRule{}
	for range 100 {
		rule.add(standardEvidence{Status: ruleUnassessed, JSONPointer: "/early"})
	}
	rule.add(standardEvidence{Status: ruleFailed, JSONPointer: "/late"})
	rule.add(standardEvidence{Status: ruleFailed, JSONPointer: "/later"})
	if len(rule.Evidence) != 100 || rule.AffectedCount != 102 || rule.Evidence[99].JSONPointer != "/late" {
		test.Fatal("the failure is no longer attributable within the evidence limit")
	}
}

func TestSyntaxDiagnosticsDeduplicateOnlyExactLocations(test *testing.T) {
	rule := standardRule{Status: ruleFailed}
	rule.add(standardEvidence{Code: "INVALID_PURL", Status: ruleFailed, JSONPointer: "/components/0/purl"})
	mergeIdentity(&rule, ObservationResult{Complete: true, Observations: []TechnicalObservation{
		{Code: "INVALID_PURL", Path: "/components/0/purl"},
		{Code: "INVALID_PURL", Path: "/components/1/purl"},
		{Code: "INVALID_CPE", Path: "/components/1/cpe"},
	}})
	if rule.AffectedCount != 3 || len(rule.Evidence) != 3 || rule.Evidence[1].JSONPointer != "/components/1/purl" || rule.Evidence[2].Code != "INVALID_CPE" {
		test.Fatal("the same syntax error was counted twice or a different one was suppressed")
	}
}
