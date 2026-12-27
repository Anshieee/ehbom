package profile

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/embedharbor/ehbom/internal/format"
)

var allProfiles = []string{"format", "cisa", "bsi", "cra"}

func assessed(t *testing.T, raw []byte, result Object, strict bool) Object {
	t.Helper()
	reports, err := Assess(raw, result, allProfiles, strict)
	if err != nil {
		t.Fatal(err)
	}
	if len(reports) != 3 || len(arr(obj(reports["cisa"])["requirements"])) != 23 || len(arr(obj(reports["cra"])["rules"])) != 5 {
		t.Fatal("missing profile or unexpected rule count")
	}
	return reports
}

func assessedValid(t *testing.T, raw []byte, strict bool) Object {
	t.Helper()
	validated := format.Validate(raw)
	if validated["status"] != "VALID" {
		t.Fatalf("expected valid fixture: %s / %v", validated["status"], validated["checks"])
	}
	return assessed(t, raw, validated, strict)
}

func reportRow(t *testing.T, reports Object, profile, id string) Object {
	t.Helper()
	key, field := "rules", "id"
	if profile == "cisa" {
		key = "requirements"
	} else if profile == "bsi" {
		field = "code"
	}
	for _, item := range arr(obj(reports[profile])[key]) {
		if obj(item)[field] == id {
			return obj(item)
		}
	}
	t.Fatalf("missing %s row %s", profile, id)
	return nil
}

func profileFixture(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestAuthorRepairReassessment(t *testing.T) {
	raw := profileFixture(t, "author")
	original := bytes.Clone(raw)
	before := assessedValid(t, raw, false)
	if !bytes.Equal(raw, original) || !reflect.DeepEqual(before, assessedValid(t, raw, false)) {
		t.Fatal("assessment mutated the input or produced unstable results")
	}
	fixed := bytes.Replace(raw, []byte(`"metadata":{`), []byte(`"metadata":{"authors":[{"name":"HP"}],`), 1)
	after := assessedValid(t, fixed, false)
	for _, tc := range []struct {
		reports      Object
		status, path string
	}{
		{before, ruleFailed, "/metadata"},
		{after, rulePassed, "/metadata/authors"},
	} {
		r := reportRow(t, tc.reports, "cisa", "1.3")
		items := arr(r["evidence"])
		if r["status"] != tc.status || len(items) != 1 || obj(items[0])["jsonPointer"] != tc.path {
			t.Fatalf("wrong author evidence: %v", r)
		}
		if reportRow(t, tc.reports, "bsi", "author")["status"] != ruleFailed {
			t.Fatal("CycloneDX author name cannot establish BSI creator contact")
		}
		if reportRow(t, tc.reports, "cisa", "P4")["status"] != ruleUnassessed {
			t.Fatal("creator metadata does not establish disclosure practices")
		}
	}
	if reflect.DeepEqual(before["cisa"], after["cisa"]) || !reflect.DeepEqual(before["cra"], after["cra"]) || !reflect.DeepEqual(before["bsi"], after["bsi"]) {
		t.Fatal("author changed an unrelated assessment")
	}
}

func TestSupportedFormats(t *testing.T) {
	for _, version := range []string{"1.4", "1.5", "1.6", "1.7"} {
		t.Run("CycloneDX "+version, func(t *testing.T) {
			raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"` + version + `","version":1,"metadata":{"component":{"type":"application","name":"app","bom-ref":"app"}},"components":[{"type":"library","bom-ref":"lib","name":"lib","version":"1.0.0","purl":"pkg:npm/lib@2.0.0"}],"dependencies":[{"ref":"app","dependsOn":["lib"]},{"ref":"lib","dependsOn":[]}]}`)
			got := assessedValid(t, raw, false)
			if text(obj(got["cra"]), "status") != rulePassed || obj(obj(got["cra"])["structure"])["dependencyCount"] != float64(1) {
				t.Fatal("missing local direct dependency")
			}
			if reportRow(t, got, "cisa", "P4")["status"] != ruleFailed {
				t.Fatal("undisclosed omissions must remain visible in a plain inventory")
			}
			consistency := arr(obj(got["cisa"])["versionConsistency"])
			if len(consistency) != 1 || obj(consistency[0])["code"] != versionConflict || obj(consistency[0])["purlPointer"] != "/components/0/purl" {
				t.Fatalf("unexpected version finding: %v", consistency)
			}
			bsi := obj(got["bsi"])
			if version < "1.6" {
				if bsi["status"] != "FORMAT_REJECTED" || reportRow(t, got, "bsi", "format-version")["status"] != ruleFailed {
					t.Fatal("old declaration was assessed by BSI")
				}
			} else if bsi["status"] != "PARTIAL" || len(arr(bsi["rules"])) != 29 {
				t.Fatal("missing BSI declaration check")
			}
		})
	}
	t.Run("SPDX 2.3", func(t *testing.T) {
		got := assessedValid(t, profileFixture(t, "spdx-valid"), true)
		if reportRow(t, got, "cisa", "1.3")["status"] != rulePassed || reportRow(t, got, "cisa", "1.10")["status"] != ruleUnassessed || obj(got["bsi"])["status"] != "FORMAT_REJECTED" || obj(got["cra"])["admission"] != "ASSESSED" {
			t.Fatal("wrong SPDX admission or author/signature mapping")
		}
	})
	t.Run("SPDX 3.0.1", func(t *testing.T) {
		raw := []byte(`{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[
			{"type":"CreationInfo","@id":"_:c","specVersion":"3.0.1","createdBy":["https://example.invalid/agent"],"created":"2026-01-01T00:00:00Z"},
			{"type":"Organization","spdxId":"https://example.invalid/agent","name":"Lab","creationInfo":"_:c"},
			{"type":"SpdxDocument","spdxId":"https://example.invalid/doc","creationInfo":"_:c","rootElement":["https://example.invalid/app"],"profileConformance":["core","software"]},
			{"type":"software_Package","spdxId":"https://example.invalid/app","creationInfo":"_:c","name":"app","software_packageVersion":"1.0"}]}`)
		got := assessedValid(t, raw, false)
		if reportRow(t, got, "cisa", "1.3")["status"] != rulePassed || obj(got["cisa"])["coverage"] != "PARTIAL" || obj(got["bsi"])["status"] != "PARTIAL" || obj(got["cra"])["admission"] != "ASSESSED" {
			t.Fatal("JSON-LD declaration or subject not recognized")
		}
	})
}

func TestStrictSignatureEncodingIsNotTrust(t *testing.T) {
	for _, tc := range []struct {
		alg, value   string
		strict       bool
		status, code string
	}{
		{"", "", false, ruleUnassessed, ""},
		{"", "", true, ruleFailed, "EMBEDDED_SIGNATURE_MISSING"},
		{"ES256", "AAAA", true, ruleFailed, "INVALID_ES256_ENCODING"},
		{"ES384", "AAAA", true, ruleFailed, "INVALID_SIGNATURE_ENCODING"},
		{"ES256", base64.RawURLEncoding.EncodeToString(make([]byte, 64)), true, rulePassed, "SIGNATURE_ENCODING_VALID"},
	} {
		raw := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1`
		if tc.alg != "" {
			raw += `,"signature":{"algorithm":"` + tc.alg + `","value":"` + tc.value + `"}`
		}
		got := assessedValid(t, []byte(raw+"}"), tc.strict)
		r := reportRow(t, got, "cisa", "1.10")
		if r["status"] != tc.status || (tc.code != "" && (len(arr(r["evidence"])) != 1 || obj(arr(r["evidence"])[0])["code"] != tc.code)) {
			t.Errorf("unexpected signature result: %v", r)
		}
		if reportRow(t, got, "bsi", "signature")["status"] != ruleUnassessed {
			t.Fatal("file alone cannot prove trust")
		}
	}
}

func TestBlockedAndInvalidInputs(t *testing.T) {
	for _, tc := range []struct {
		raw            []byte
		cisa, bsi, cra string
	}{
		{[]byte("{"), ruleUnassessed, ruleUnassessed, "BLOCKED_BY_PREREQUISITE"},
		{[]byte(`<bom xmlns="http://cyclonedx.org/schema/bom/1.4"/>`), "UNSUPPORTED", "FORMAT_REJECTED", "UNSUPPORTED"},
		{[]byte(`<bom xmlns="http://cyclonedx.org/schema/bom/1.6"/>`), "UNSUPPORTED", "UNSUPPORTED", "UNSUPPORTED"},
		{[]byte(`{"bomFormat":"CycloneDX","specVersion":"1.9"}`), "UNSUPPORTED", "UNSUPPORTED", "UNSUPPORTED"},
		{profileFixture(t, "bom"), ruleUnassessed, "FORMAT_REJECTED", "BLOCKED_BY_PREREQUISITE"},
		{profileFixture(t, "spdx-invalid"), ruleUnassessed, "FORMAT_REJECTED", "BLOCKED_BY_PREREQUISITE"},
	} {
		got := assessed(t, tc.raw, format.Validate(tc.raw), true)
		if obj(got["cisa"])["status"] != tc.cisa || obj(got["bsi"])["status"] != tc.bsi || obj(got["cra"])["admission"] != tc.cra {
			t.Errorf("got %v/%v/%v, want %s/%s/%s", obj(got["cisa"])["status"], obj(got["bsi"])["status"], obj(got["cra"])["admission"], tc.cisa, tc.bsi, tc.cra)
		}
		if obj(got["cra"])["structure"] != nil || obj(got["cisa"])["declarations"] != nil {
			t.Fatal("blocked report leaked structure")
		}
	}
	raw := profileFixture(t, "author")
	for _, missing := range []string{"schemaValidation", "modelParsing"} {
		result := format.Validate(raw)
		delete(obj(result["checks"]), missing)
		if _, err := Assess(raw, result, allProfiles, false); err == nil {
			t.Errorf("accepted VALID without %s", missing)
		}
		result["status"] = "INVALID"
		got := assessed(t, raw, result, true)
		if obj(got["cra"])["structure"] != nil || obj(got["cisa"])["declarations"] != nil {
			t.Fatal("missing prerequisite accepted")
		}
	}
	errReport := assessed(t, nil, Object{"status": "ENGINE_ERROR"}, false)
	if obj(errReport["cisa"])["status"] != "ERROR" || obj(errReport["bsi"])["status"] != "ERROR" || obj(errReport["cra"])["admission"] != "FORMAT_ENGINE_ERROR" {
		t.Fatal("provider error dropped")
	}
}

func TestScopedAssessmentAndStrictInput(t *testing.T) {
	raw := profileFixture(t, "author")
	result := format.Validate(raw)
	cisaOnly, err := Assess(raw, result, []string{"format", CISA2026Profile, "cisa"}, false)
	if err != nil || len(cisaOnly) != 1 || cisaOnly["cisa"] == nil {
		t.Fatal("scope selection failed")
	}
	if _, err := Assess(raw, result, []string{"another"}, false); err == nil {
		t.Fatal("unrecognized scope accepted")
	}
	for _, invalid := range []string{string(raw) + `{}`, strings.Replace(string(raw), `"version":1`, `"version":1,"version":1`, 1), strings.Replace(string(raw), "1.6", "1.7", 1)} {
		if _, err := Assess([]byte(invalid), result, allProfiles, false); err == nil {
			t.Fatal("accepted conflicting JSON or version")
		}
	}
	encoded, err := json.Marshal(cisaOnly)
	if err != nil || !json.Valid(encoded) {
		t.Fatal("invalid report")
	}
}

func TestCRASpdxReferencesShareOneNamespace(t *testing.T) {
	for _, field := range []string{"files", "snippets"} {
		for _, ref := range []string{"SPDXRef-App", "SPDXRef-Lib", "SPDXRef-Other"} {
			raw := []byte(`{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","documentDescribes":["SPDXRef-App"],
				"packages":[{"name":"app","SPDXID":"SPDXRef-App"},{"name":"lib","SPDXID":"SPDXRef-Lib"}],
				"relationships":[{"spdxElementId":"SPDXRef-App","relationshipType":"DEPENDS_ON","relatedSpdxElement":"SPDXRef-Lib"}],
				"` + field + `":[{"SPDXID":"` + ref + `","fileName":"./file","name":"file"}]}`)
			// Isolate structure-only assessment from schema and graph validation.
			result := Object{"status": "INVALID", "format": "SPDX", "specificationVersion": "2.3", "checks": Object{"schemaValidation": rulePassed, "modelParsing": rulePassed, "modelVerification": ruleFailed}}
			reports := assessed(t, raw, result, false)
			cra := obj(reports["cra"])
			if cra["admission"] != "STRUCTURE_ONLY" || obj(reports["cisa"])["status"] != "PARTIAL" || obj(reports["bsi"])["status"] != "FORMAT_REJECTED" {
				t.Fatal("incorrect admission of invalid graph")
			}
			want := map[string]string{"SPDXRef-App": "SUBJECT_UNDETERMINED", "SPDXRef-Lib": "INVALID_DIRECT_REFERENCE", "SPDXRef-Other": "DIRECT_DEPENDENCIES_DECLARED"}
			if got := obj(cra["structure"])["dependencies"]; got != want[ref] {
				t.Errorf("%s %s got %s, want %s", field, ref, got, want[ref])
			}
		}
	}
}

func TestCRARecommendationsRetainNextAffectedComponent(t *testing.T) {
	for _, tc := range []struct{ first, pointer string }{
		{"", "/components/0"},
		{`,"version":"1.2.0","purl":"pkg:npm/first@1.2.0","supplier":{"name":"Lab"}`, "/components/1"},
	} {
		raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
			{"type":"library","name":"first"` + tc.first + `},{"type":"library","name":"second"}]}`)
		cra := obj(assessedValid(t, raw, false)["cra"])
		wanted := map[string]bool{"IDENTIFIER_NOT_DECLARED": true, "SUPPLIER_NOT_DECLARED": true, "VERSION_NOT_DECLARED": true}
		for _, finding := range arr(cra["recommendations"]) {
			id := text(obj(finding), "ruleId")
			if !wanted[id] || obj(finding)["jsonPointer"] != tc.pointer {
				t.Fatalf("wrong representative of %s, want only %s", id, tc.pointer)
			}
			delete(wanted, id)
		}
		if len(wanted) > 0 {
			t.Errorf("lost unresolved recommendations %v", wanted)
		}
	}
}

func TestEvidenceCapsPreserveCountsAndIncompleteFlags(t *testing.T) {
	components := make([]Object, 121)
	for i := range components {
		name := id("component", i)
		components[i] = Object{"type": "library", "name": name, "version": "1.0.0", "purl": "pkg:npm/" + name + "@2.0.0", "bom-ref": name}
	}
	raw, err := json.Marshal(Object{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": components})
	if err != nil {
		t.Fatal(err)
	}
	reports := assessedValid(t, raw, false)
	cisa := obj(reports["cisa"])
	if len(arr(cisa["versionConsistency"])) != 100 || cisa["versionConsistencyComplete"] != false {
		t.Fatal("limited consistency observations must report incomplete coverage")
	}
	declared := obj(cisa["declarations"])
	if declared["total"] != float64(len(components)+1) || len(arr(declared["owners"])) != 32 {
		t.Fatal("declaration cap changed total owner count")
	}
	creator := reportRow(t, reports, "bsi", "creator")
	if creator["checkCount"] != float64(len(components)) || len(arr(creator["checks"])) != 16 || creator["findingsTruncated"] != true {
		t.Fatal("BSI findings must report truncation independently of check count")
	}
	seen := map[string]int{}
	for _, r := range arr(obj(reports["cra"])["recommendations"]) {
		seen[text(obj(r), "ruleId")]++
	}
	if seen[versionConflict] != 100 || seen["RECOMMENDATIONS_PARTIAL"] != 1 {
		t.Fatal("CRA must distinguish truncated and absent recommendations")
	}
}

func TestBSIFormatDiagnosticsRecommendDifferentActions(t *testing.T) {
	for _, tc := range []struct{ input, code, recommendation string }{
		{"bom", "format-validity", "Correct the errors in Format Specification before running content checks."},
		{"spdx-valid", "format-version", "Regenerate the SBOM using SPDX 3.0.1 or later, or CycloneDX 1.6 or later."},
	} {
		raw := profileFixture(t, tc.input)
		reports := assessed(t, raw, format.Validate(raw), false)
		rule := reportRow(t, reports, "bsi", tc.code)
		if rule["recommendation"] != tc.recommendation || rule["status"] != ruleFailed || len(arr(rule["findings"])) == 0 {
			t.Fatalf("missing BSI admission evidence or wrong remediation for %s", tc.code)
		}
	}
}
