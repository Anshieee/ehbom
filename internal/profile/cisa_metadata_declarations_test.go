package profile

import "testing"

func TestCISASPDXCreatorRequiresName(t *testing.T) {
	for _, tc := range []struct {
		creator string
		valid   bool
	}{
		{"Person: (author@example.invalid)", false},
		{"Organization: team@example.invalid", false},
		{"Person: <author@example.invalid>", false},
		{"Person: UNKNOWN (author@example.invalid)", false},
		{"Organization: WITHHELD (team@example.invalid)", false},
		{"Tool: Builder-1.0", false},
		{"Organization: Studio (Europe)", true},
		{"Person: Renée Dale (author@example.invalid)", true},
		{"Organization: Tools Lab (team@example.invalid)", true},
	} {
		t.Run(tc.creator, func(t *testing.T) {
			creation := Object{
				"creators": []any{"Tool: Forge-1.0", "Person: (other@example.invalid)", tc.creator},
				"comment":  "Disclosure author: UNKNOWN",
			}
			var result standardValidation
			result.collectDeclarations(&Document{Format: "SPDX", Raw: Object{"creationInfo": creation}})
			fields := result.Declarations.Owners[0].Fields
			author := fields["1.3"]
			if !fields["1.4"].Present || !fields["1.5"].Present {
				t.Fatal("tool declaration lost")
			}
			want, marker, pointer := ruleFailed, disclosureUnknown, ""
			if tc.valid {
				want, marker, pointer = rulePassed, disclosureConflict, "/creationInfo/creators/2"
			}
			checked := result.metadataRule(standardRule{ID: "1.3", Status: rulePassed})
			if checked.Status != want || author.Marker != marker || author.ValuePointer != pointer {
				t.Fatalf("unexpected creator status %s, declaration %+v", checked.Status, author)
			}
		})
	}
}

func TestCISASPDXGraphCreatorContactOnly(t *testing.T) {
	info := Object{"type": "CreationInfo", "@id": "_:creation", "createdBy": []any{"urn:mail"}}
	items := []any{
		Object{"type": "SpdxDocument", "creationInfo": "_:creation", "spdxId": "urn:doc"},
		info,
		Object{"type": "Person", "spdxId": "urn:mail", "name": "user@example.invalid"},
		Object{"type": "Organization", "spdxId": "urn:org", "name": "Tools Lab"},
	}
	for _, valid := range []bool{false, true} {
		if valid {
			info["createdBy"] = []any{"urn:mail", "urn:org"}
		}
		var result standardValidation
		result.collectDeclarations(&Document{Format: "SPDX", Encoding: "JSON-LD", Raw: Object{"@graph": items}})
		author := result.Declarations.Owners[0].Fields["1.3"]
		if author.Present != valid || valid && author.ValuePointer != "/@graph/3/name" {
			t.Fatalf("unexpected creator declaration %+v", author)
		}
	}
}

func TestCISACycloneGenerationPhaseRequiresContent(t *testing.T) {
	for _, tc := range []struct {
		label      string
		lifecycles []any
		property   string
		pointer    string
	}{
		{"whitespace", []any{Object{"name": " \t "}}, "", ""},
		{"placeholder", []any{Object{"name": " unknown "}}, "", ""},
		{"only description", []any{Object{"description": "pending"}}, "", ""},
		{"custom", []any{Object{"name": "packaging-check"}}, "", "/metadata/lifecycles"},
		{"later phase", []any{Object{"name": "UNKNOWN"}, Object{"phase": "build"}}, "", "/metadata/lifecycles"},
		{"later custom", []any{Object{"name": ""}, Object{"name": "integration"}}, "", "/metadata/lifecycles"},
		{"property", []any{Object{"name": "UNKNOWN"}}, "post-build", "/metadata/properties/1/value"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			properties := []any{Object{"name": "sbom:disclosure:phase", "value": "WITHHELD"}}
			if tc.property != "" {
				properties = append(properties, Object{"name": "generation-context", "value": tc.property})
			}
			metadata := Object{"lifecycles": tc.lifecycles, "properties": properties}
			result := standardValidation{Format: "CycloneDX"}
			result.collectDeclarations(&Document{Format: result.Format, Raw: Object{"metadata": metadata}})
			phase := result.Declarations.Owners[0].Fields["1.8"]
			want, marker := ruleFailed, disclosureWithheld
			if tc.pointer != "" {
				want, marker = rulePassed, disclosureConflict
			}
			for _, native := range []string{rulePassed, ruleFailed} {
				rule := result.metadataRule(assessMetadataProperty(standardRule{ID: "1.8", Status: native}, metadata))
				if rule.Status != want || phase.ValuePointer != tc.pointer || phase.Marker != marker {
					t.Fatalf("native %s gave status %s, declaration %+v", native, rule.Status, phase)
				}
			}
		})
	}
}
