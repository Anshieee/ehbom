package profile

import (
	"encoding/json"
	"strings"
	"testing"
)

func bsiFixture(t *testing.T, raw string, spdx bool) map[string]bsiRule {
	t.Helper()
	doc := &Document{Format: "CycloneDX", Version: "1.6", Encoding: "JSON"}
	if spdx {
		doc.Format, doc.Version, doc.Encoding = "SPDX", "3.0.1", "JSON-LD"
	}
	if err := json.Unmarshal([]byte(raw), &doc.Raw); err != nil {
		t.Fatal(err)
	}
	doc.Root = obj(obj(doc.Raw["metadata"])["component"])
	input := &evidenceSet{doc: doc}
	rules := assessBSIDeclarations(input)
	if len(rules) != 29 {
		t.Fatalf("rule count = %d, want 29", len(rules))
	}
	results := make(map[string]bsiRule, len(rules))
	for _, rule := range rules {
		if rule.RequirementLevel == "" || rule.Reason == "" || rule.Reference == "" {
			t.Errorf("%s: missing level, reason or reference", rule.Code)
		}
		results[rule.Code] = rule
	}
	return results
}

func TestBSICopiedFieldsDoNotVerifyExternalBOM(test *testing.T) {
	for extra, expected := range map[string]string{"": "COPIED_IDENTITY_ONLY", `,"purl":"pkg:generic/test@1"`: "ADDITIONAL_FIELDS"} {
		content := `{"components":[{"name":"test","version":"1","externalReferences":[{"type":"bom","url":"https://example.org/bom"}]` + extra + `}]}`
		rules := bsiFixture(test, content, false)
		rule := rules["linked-sboms"]
		want := rulePassed
		if extra != "" {
			want = bsiWarning
		}
		bsiExpect(test, rules, map[string]string{"linked-sboms": ruleUnassessed, "linked-sbom-fields": want})
		local := rules["linked-sbom-fields"]
		if local.RequirementLevel != bsiShouldNot || len(local.Checks) != 1 || local.Checks[0].Basis != expected || local.Checks[0].Owner != "/components/0" {
			test.Fatalf("incorrect local field assessment: %+v", local)
		}
		if len(rule.Checks) == 0 || rule.Checks[0].Basis != expected || rule.Checks[0].Status != ruleUnassessed || rule.Checks[0].Owner != "/components/0" {
			test.Fatalf("missing external verification boundary: %+v", rule.Checks)
		}
	}
}

func TestBSILinkedLocalFieldsByComponent(t *testing.T) {
	const ref = `"externalReferences":[{"type":"bom","url":"https://example.org/bom"}]`
	mixed := bsiFixture(t, `{"components":[{"name":"clean",`+ref+`},{"name":"other",`+ref+`,"licenses":[{"expression":"MIT"}]}]}`, false)
	bsiExpect(t, mixed, map[string]string{"linked-sbom-fields": bsiWarning, "linked-sboms": ruleUnassessed})
	local := mixed["linked-sbom-fields"]
	if local.CheckCount != 2 || len(local.Findings) != 1 || local.Findings[0].JSONPointer != "/components/1" {
		t.Fatalf("expected only the second component to need a fix: %+v", local)
	}
	bsiExpect(t, bsiFixture(t, `{"components":[{"name":"local","purl":"pkg:generic/demo"}]}`, false),
		map[string]string{"linked-sbom-fields": bsiNotApplicable, "linked-sboms": bsiNotApplicable})
}

func TestBSIPropertyOwnershipAndConflicts(test *testing.T) {
	const component = `{"type":"file","name":"a","properties":[{"name":"bsi:component:filename","value":"a"},{"name":"bsi:component:filename","value":"a"},{"name":"bsi:component:executable","value":"executable"},{"name":"bsi:component:archive","value":"archive"},{"name":"bsi:component:structured","value":"structured"}]}`
	conflicting := strings.Replace(component, `"value":"archive"`, `"value":"archive"},{"name":"bsi:component:archive","value":"no archive"`, 1)
	root := `{"metadata":{"component":` + component + `},"components":[` + conflicting + `]}`
	report := bsiFixture(test, root, false)
	bsiExpect(test, report, map[string]string{"filename": rulePassed, "property-consistency": ruleFailed, "archive": ruleFailed, "signature": ruleUnassessed})
	observations := report["property-consistency"].Checks
	if len(observations) != 2 || observations[1].Owner != "/metadata/component" || observations[1].Basis != "executable;archive;structured" || observations[0].Owner != "/components/0" || observations[0].Basis != "CONTRADICTION" {
		test.Fatalf("incorrect property binding: %+v", observations)
	}
	report = bsiFixture(test, `{"components":[`+strings.Repeat(component+",", 20)+component+`],"signature":{"algorithm":"ES256","value":"invalid"}}`, false)
	if report["signature-encoding"].Status != ruleFailed || len(report["archive"].Checks) != 16 || report["archive"].CheckCount != 21 || len(report["creator"].Findings) != 21 {
		test.Fatal("limit supplemental evidence, not findings or executed checks")
	}
}

func TestBSIFindingLimitKeepsLateEscalation(test *testing.T) {
	rule := &bsiRule{Status: bsiNotApplicable}
	checks := bsiChecks{rules: map[string]*bsiRule{"creator": rule}}
	for range bsiFindingLimit {
		checks.record("creator", bsiWarning, "warning", "/early", nil)
	}
	if rule.Truncated || rule.Count != bsiFindingLimit || len(rule.Findings) != bsiFindingLimit {
		test.Fatal("the last retained observation is not a truncation")
	}
	checks.owner = "/components/64"
	checks.record("creator", ruleFailed, "failure", "/late", nil)
	checks.owner = "/components/65"
	for range 4096 {
		checks.record("creator", bsiWarning, "warning", "/later", nil)
	}
	if len(rule.Checks) != 16 || rule.Checks[15].JSONPointer != "/late" || rule.Checks[15].Owner != "/components/64" ||
		!rule.Truncated || rule.Count != bsiFindingLimit+4097 || rule.CheckCount != rule.Count ||
		len(rule.Findings) != bsiFindingLimit || rule.Status != ruleFailed || rule.Reason != "failure" || rule.Findings[bsiFindingLimit-1].JSONPointer != "/late" {
		test.Fatal("bounded diagnostics must retain a witness for the highest severity and count all checks")
	}
}

func TestBSIScopeDoesNotBorrowAssemblyEvidence(test *testing.T) {
	const raw = `{"dependencies":[{"ref":"package","dependsOn":["child"]}],"compositions":[{"aggregate":"complete","assemblies":["package"]}]}`
	for _, scenario := range []struct {
		children, dependency bool
		expected             bsiDeclaration
	}{{false, true, bsiMissing}, {true, true, bsiMissing}, {false, false, bsiMissing}, {true, false, bsiValid}} {
		content := raw
		if !scenario.dependency {
			content = strings.Replace(content, `["child"]`, `[]`, 1)
		}
		var document Object
		if err := json.Unmarshal([]byte(content), &document); err != nil {
			test.Fatal(err)
		}
		if actual, _ := cdxBSIGraph(document).declaration("package", scenario.children); actual != scenario.expected {
			test.Fatalf("scope %+v: %v", scenario, actual)
		}
	}
}

func TestBSIDistributionDigestsAndLicenceAlias(test *testing.T) {
	const root = `{"metadata":{"component":{"type":"file","name":"a","properties":[{"name":"bsi:component:effectiveLicense","value":"MIT"},{"name":"bsi:component:effectiveLicence","value":"BSD-3-Clause"}],"externalReferences":[{"type":"distribution","hashes":[{"alg":"SHA-512","content":"FIRST"}]},{"type":"distribution","hashes":[{"alg":"SHA-512","content":"SECOND"}]}]}}}`
	raw := strings.NewReplacer("FIRST", strings.Repeat("a", 128), "SECOND", strings.Repeat("b", 128)).Replace(root)
	report := bsiFixture(test, raw, false)
	bsiExpect(test, report, map[string]string{"effective-license": ruleUnassessed, "deployable-hash": rulePassed})
	if report["effective-license"].Checks[1].Basis != "ALIAS_DIFFERS" || report["deployable-hash"].CheckCount != 2 {
		test.Fatal("alias mismatch or independent distribution checks missing")
	}
	merged := strings.Replace(raw, `]},{"type":"distribution","hashes":[`, `,`, 1)
	bsiExpect(test, bsiFixture(test, merged, false), map[string]string{"deployable-hash": ruleFailed})
}

func bsiExpect(t *testing.T, actual map[string]bsiRule, expected map[string]string) {
	t.Helper()
	for code, status := range expected {
		if rule := actual[code]; rule.Status != status {
			t.Errorf("%s = %s, want %s: %s", code, rule.Status, status, rule.Reason)
		}
	}
}

func TestBSIV210FieldLevelsAndConditionalStates(t *testing.T) {
	const fixture = `{
		"serialNumber":"urn:uuid:50ba3e75-98f0-4574-8c29-996b45022c81",
		"metadata":{
			"timestamp":"2026-06-30T00:00:00+02:00",
			"manufacturer":{"contact":[{"email":"inventory@example.org"}]},
			"component":{
				"type":"file","bom-ref":"root","name":"meter.bin","version":"release-blue",
				"manufacturer":{"url":["https://example.org/maintainer"]},
				"properties":[{"name":"bsi:component:filename","value":"meter.bin"},{"name":"bsi:component:executable","value":"executable"},
				  {"name":"bsi:component:archive","value":"no archive"},{"name":"bsi:component:structured","value":"unstructured"}],
				"licenses":[{"expression":"MIT OR Apache-2.0","acknowledgement":"concluded"}],
				"externalReferences":[{"type":"distribution","url":"https://example.org/meter.bin","hashes":[{"alg":"SHA-512","content":"DIGEST"}]}]
			}
		},
		"dependencies":[{"ref":"root","dependsOn":[]}],
		"compositions":[{"aggregate":"complete","dependencies":["root"]}]
	}`
	raw := strings.Replace(fixture, "DIGEST", strings.Repeat("a", 128), 1)
	report := bsiFixture(t, raw, false)
	// Derived from sections 3–6 and the submitted declarations, independent of legacy scores.
	bsiExpect(t, report, map[string]string{
		"format": "PASSED", "vulnerabilities": "PASSED", "author": "PASSED", "timestamp": "PASSED", "uri": "PASSED",
		"creator": "PASSED", "name": "PASSED", "version": "PASSED", "filename": "PASSED", "dependencies": "PASSED",
		"distribution-license": "PASSED", "deployable-hash": "PASSED", "executable": "PASSED", "archive": "PASSED", "structured": "PASSED",
		"source-uri": "WARNING", "deployable-uri": "PASSED", "identifiers": "WARNING", "original-license": "WARNING",
		"effective-license": "NOT_APPLICABLE", "source-hash": "NOT_APPLICABLE", "security-txt": "NOT_APPLICABLE",
		"build-scope": "NOT_ASSESSED", "artifact-integrity": "NOT_ASSESSED", "linked-sboms": "NOT_APPLICABLE",
	})
	for _, code := range []string{"uri", "source-uri", "deployable-uri", "identifiers", "original-license"} {
		if report[code].RequirementLevel != bsiConditional {
			t.Errorf("%s must retain its conditional level despite the verdict", code)
		}
	}

	for _, tc := range []struct {
		name, from, to, code, status string
	}{
		{"author contact cannot be inferred from a name", `{"contact":[{"email":"inventory@example.org"}]}`, `{"name":"Supplier"}`, "author", "FAILED"},
		{"missing creator is independent of supplier", `"manufacturer":{"url":["https://example.org/maintainer"]}`, `"supplier":{"url":["https://example.org/vendor"]}`, "creator", "FAILED"},
		{"timestamp fallback uses normal date-time", `"release-blue"`, `"2026-06-30T00:00:00Z"`, "version", "PASSED"},
		{"missing version", `"release-blue"`, `"NOASSERTION"`, "version", "FAILED"},
		{"a range needs context", `"release-blue"`, `">=1.2"`, "version", "NOT_ASSESSED"},
		{"declared unknown completeness is not evidence of completeness", `"aggregate":"complete"`, `"aggregate":"unknown"`, "dependencies", "NOT_ASSESSED"},
		{"absence of a completeness declaration violates required graph", `"dependencies":["root"]`, `"dependencies":[]`, "dependencies", "FAILED"},
		{"declared incomplete is a declaration and the separate build audit stays open", `"aggregate":"complete"`, `"aggregate":"incomplete"`, "dependencies", "PASSED"},
		{"original does not replace distribution", `"concluded"`, `"declared"`, "distribution-license", "FAILED"},
		{"original licence placeholder", `"acknowledgement":"concluded"}`, `"acknowledgement":"concluded"},{"expression":"NOASSERTION","acknowledgement":"declared"}`, "original-license", "FAILED"},
		{"original licence supplied", `"acknowledgement":"concluded"}`, `"acknowledgement":"concluded"},{"expression":"MIT","acknowledgement":"declared"}`, "original-license", "PASSED"},
		{"malformed known identifier", `"type":"file","bom-ref"`, `"type":"file","purl":"not-a-purl","bom-ref"`, "identifiers", "FAILED"},
		{"valid known identifier", `"type":"file","bom-ref"`, `"type":"file","purl":"pkg:generic/meter@1","bom-ref"`, "identifiers", "PASSED"},
		{"known repository missing from its mapped field", `"externalReferences":[`, `"externalReferences":[{"type":"vcs","url":"https://example.org/src"},`, "source-uri", "FAILED"},
		{"mapped source URI", `"externalReferences":[`, `"externalReferences":[{"type":"source-distribution","url":"https://example.org/src"},`, "source-uri", "PASSED"},
		{"security URL malformed", `"externalReferences":[`, `"externalReferences":[{"type":"rfc-9116","url":"relative"},`, "security-txt", "FAILED"},
		{"licence text is not an identifier", `MIT OR Apache-2.0`, `Some licence text`, "distribution-license", "FAILED"},
		{"custom licence must have an inventorising namespace", `MIT OR Apache-2.0`, `LicenseRef-custom`, "distribution-license", "FAILED"},
		{"namespaced custom licence", `MIT OR Apache-2.0`, `MIT OR LicenseRef-example-terms`, "distribution-license", "PASSED"},
		{"embedded vulnerability", `"serialNumber"`, `"vulnerabilities":[{"id":"example-2026"}],"serialNumber"`, "vulnerabilities", "FAILED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			variant := strings.Replace(raw, tc.from, tc.to, 1)
			if variant == raw {
				t.Fatal("fixture mutation did not apply")
			}
			bsiExpect(t, bsiFixture(t, variant, false), map[string]string{tc.code: tc.status})
		})
	}
}

func TestBSIV210RoleScope(t *testing.T) {
	t.Run("referenced CDX component with ordinary external BOM URI", func(t *testing.T) {
		report := bsiFixture(t, `{"metadata":{"component":{"name":"linked","version":"1","manufacturer":{"url":["https://example.org/"]},
			"externalReferences":[{"type":"bom","url":"https://example.org/other.cdx.json"}]}}}`, false)
		bsiExpect(t, report, map[string]string{"creator": "PASSED", "name": "PASSED", "version": "PASSED", "identifiers": "NOT_APPLICABLE",
			"original-license": "NOT_APPLICABLE", "dependencies": "NOT_APPLICABLE", "filename": "NOT_APPLICABLE", "linked-sboms": "NOT_ASSESSED"})
	})
	t.Run("identified component with confirmed delivery boundary", func(t *testing.T) {
		rules := bsiRules()
		checks := bsiChecks{rules: map[string]*bsiRule{}}
		for i := range rules {
			checks.rules[rules[i].Code] = &rules[i]
		}
		checks.identity(Object{"name": "runtime"}, "/components/0", "/version", "1", true, "/manufacturer")
		checks.componentField(bsiIdentified, "distribution-license", bsiMissing, true, false, "", "", nil)
		checks.componentField(bsiIdentified, "dependencies", bsiMissing, true, false, "", "", nil)
		checks.componentField(bsiIdentified, "identifiers", bsiMissing, false, true, "A real identifier is available.", "", nil)
		for code, status := range map[string]string{"creator": "PASSED", "version": "PASSED", "dependencies": "NOT_APPLICABLE",
			"distribution-license": "NOT_APPLICABLE", "identifiers": "FAILED"} {
			if result := checks.rules[code].Status; result != status {
				t.Errorf("%s = %s, want %s", code, result, status)
			}
		}
	})
	t.Run("unknown delivery boundary is not identification", func(t *testing.T) {
		report := bsiFixture(t, `{"components":[{"type":"file","scope":"excluded","name":"runtime","version":"1","manufacturer":{"url":["https://example.org/"]}}]}`, false)
		bsiExpect(t, report, map[string]string{"version": "PASSED", "filename": "NOT_ASSESSED", "dependencies": "NOT_ASSESSED",
			"distribution-license": "NOT_ASSESSED", "identifiers": "WARNING"})
	})
}

func TestBSIV210SPDXMappedDeclarations(t *testing.T) {
	const raw = `{"@graph":[
		{"@id":"_:creation", "type":"CreationInfo","createdBy":["agent"],"created":"2025-04-02T00:00:00Z"},
		{"spdxId":"agent","type":"Organization","externalIdentifier":[{"externalIdentifierType":"email","identifier":"team@example.org"}]},
		{"spdxId":"doc","type":"SpdxDocument","creationInfo":"_:creation","rootElement":["https://example.org/sbom"]},
		{"spdxId":"https://example.org/sbom","type":"software_Sbom","rootElement":["package"]},
		{"spdxId":"package","type":"software_Package","name":"package","software_packageVersion":"v1","originatedBy":["agent"]},
		{"spdxId":"file","type":"software_File","name":"package.bin","software_additionalPurpose":["firmware"],
		  "comment":"software_additionalPurpose field is used to indicate the properties of BSI TR-03183-2",
		  "binaryArtifact":"https://example.org/package.bin","verifiedUsing":[{"algorithm":"sha512","hashValue":"DIGEST"}]},
		{"spdxId":"licence","type":"simplelicensing_LicenseExpression","simplelicensing_licenseExpression":"MIT"},
		{"type":"Relationship","from":"package","to":["file"],"completeness":"complete","relationshipType":"hasDistributionArtifact"},
		{"type":"Relationship","from":"package","to":["NoneElement"],"completeness":"complete","relationshipType":"dependsOn"},
		{"type":"Relationship","from":"package","to":["licence"],"completeness":"complete","relationshipType":"hasConcludedLicense"}
	]}`
	fixture := strings.Replace(raw, "DIGEST", strings.Repeat("a", 128), 1)
	bsiExpect(t, bsiFixture(t, fixture, true), map[string]string{
		"uri": "PASSED", "author": "PASSED", "timestamp": "PASSED", "creator": "PASSED", "version": "PASSED",
		"dependencies": "PASSED", "distribution-license": "PASSED", "filename": "PASSED", "deployable-hash": "PASSED", "executable": "PASSED",
		"archive": "PASSED", "structured": "PASSED", "deployable-uri": "PASSED", "original-license": "WARNING", "identifiers": "WARNING",
	})
	for _, tc := range []struct{ from, to, code, status string }{
		{`"originatedBy":["agent"]`, `"originatedBy":["https://example.org/remote-agent"]`, "creator", "NOT_ASSESSED"},
		{`"to":["NoneElement"]`, `"to":["https://example.org/unknown-package"]`, "dependencies", "NOT_ASSESSED"},
		{`"completeness":"complete","relationshipType":"hasConcludedLicense"}`, `"completeness":"complete","relationshipType":"hasConcludedLicense"},{"type":"Relationship","from":"package","to":["NoneElement"],"completeness":"complete","relationshipType":"hasDeclaredLicense"}`, "original-license", "NOT_APPLICABLE"},
		{`"completeness":"complete","relationshipType":"hasConcludedLicense"}`, `"completeness":"complete","relationshipType":"hasConcludedLicense"},{"type":"Relationship","from":"package","to":["NoAssertionElement"],"completeness":"complete","relationshipType":"hasDeclaredLicense"}`, "original-license", "WARNING"},
		{`"binaryArtifact":"https://example.org/package.bin"`, `"binaryArtifact":"relative"`, "deployable-uri", "FAILED"},
		{`"simplelicensing_licenseExpression":"MIT"`, `"simplelicensing_licenseExpression":"NOASSERTION"`, "distribution-license", "FAILED"},
		{`"comment":"software_additionalPurpose field is used to indicate the properties of BSI TR-03183-2"`, `"comment":"General artifact metadata"`, "archive", "FAILED"},
		{`"comment":"software_additionalPurpose field is used to indicate the properties of BSI TR-03183-2"`, `"comment":"software_additionalPurpose per BSI TR-03183-2 v2.1.0."`, "archive", "PASSED"},
		{`"comment":"software_additionalPurpose field is used to indicate the properties of BSI TR-03183-2"`, `"comment":"Not software_additionalPurpose per BSI TR-03183-2"`, "archive", "FAILED"},
	} {
		t.Run(tc.code, func(t *testing.T) {
			bsiExpect(t, bsiFixture(t, strings.Replace(fixture, tc.from, tc.to, 1), true), map[string]string{tc.code: tc.status})
		})
	}
}

func TestBSILocalEncodingDoesNotEstablishTrust(t *testing.T) {
	for raw, expected := range map[string]string{
		`{}`: bsiNotApplicable,
		`{"signature":{"algorithm":"ES256","value":"broken"}}`:                          ruleFailed,
		`{"signature":{"algorithm":"ES256","value":"` + strings.Repeat("A", 86) + `"}}`: rulePassed,
		`{"signature":{"algorithm":"ES384","value":"other"}}`:                           bsiNotApplicable,
		`{"signature":{"algorithm":"ES256","signers":[]}}`:                              bsiNotApplicable,
		`{"signature":{"algorithm":"ES256","chain":[]}}`:                                bsiNotApplicable,
	} {
		bsiExpect(t, bsiFixture(t, raw, false), map[string]string{"signature": ruleUnassessed, "signature-encoding": expected})
	}
}
