package format

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestReleaseDigests(t *testing.T) {
	sums, err := os.ReadFile("SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	files, _ := resources.ReadDir("schemas")
	if len(files) != len(strings.Split(strings.TrimSpace(string(sums)), "\n")) {
		t.Fatal("manifest does not cover every asset")
	}
	for _, item := range files {
		name := "schemas/" + item.Name()
		data, err := resources.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		sha := sha256.Sum256(data)
		if !strings.Contains(string(sums), hex.EncodeToString(sha[:])+"  "+name+"\n") {
			t.Fatal("unexpected schema revision", name)
		}
	}
}

func assessMutation(t *testing.T, document string, mutate func(object), wantCode string) object {
	t.Helper()
	d, err := Parse([]byte(document))
	if err != nil {
		t.Fatal(err)
	}
	mutate(d)
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	r := Validate(raw)
	if wantCode == "" && r["status"] == "VALID" {
		return r
	}
	if wantCode != "" && r["status"] == "INVALID" {
		for _, v := range list(r["findings"]) {
			if asObject(v)["code"] == wantCode {
				return r
			}
		}
	}
	t.Fatalf("expected %q got %v", wantCode, r)
	return nil
}

func TestReleaseLicenseBoundary(t *testing.T) {
	// The same identifier is absent from 1.6.2 and included in 1.7.2.
	for _, v := range []string{"1.4", "1.5", "1.6", "1.7"} {
		doc := fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":%q,"version":1,"components":[{"type":"library","name":"A","licenses":[{"license":{"id":"MIT"}}]}]}`, v)
		assessMutation(t, doc, func(object) {}, "")
		code := "FORMAT_SCHEMA_VIOLATION"
		if v == "1.7" {
			code = ""
		}
		assessMutation(t, strings.Replace(doc, "MIT", "FSL-1.1-MIT", 1), func(object) {}, code)
	}
}

func TestLocalCycloneDXConstraints(t *testing.T) {
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[{"type":"library","name":"a"}]}`
	for _, n := range []int{40, 64} {
		code := "CDX_HASH_LENGTH_INVALID"
		if n == 64 {
			code = ""
		}
		assessMutation(t, doc, func(d object) {
			asObject(list(d["components"])[0])["hashes"] = []any{object{"alg": "SHA-256", "content": strings.Repeat("0", n)}}
		}, code)
	}
	assessMutation(t, doc, func(d object) {
		d["metadata"] = object{"component": object{"type": "application", "name": "app", "isExternal": true}}
	}, "CDX_SUBJECT_EXTERNAL")
	for s, want := range map[string]bool{"": true, "/": true, "/a~0~1b": true, "no-slash": false, "/~2": false, "/a~": false} {
		if pointerSyntax(s) != want {
			t.Fatal(s)
		}
	}
}

func TestSPDXMaintenanceAndCalendar(t *testing.T) {
	for _, tc := range []struct{ field, value, code string }{
		{"primaryPackagePurpose", "OPERATING-SYSTEM", ""},
		{"primaryPackagePurpose", "OPERATING_SYSTEM", "FORMAT_SCHEMA_VIOLATION"},
		{"releaseDate", "2024-02-29T12:00:00Z", ""},
		{"releaseDate", "2023-02-29T12:00:00Z", "SPDX_PACKAGE_DATE_INVALID"},
		{"builtDate", "2023-02-30T12:00:00Z", "SPDX_PACKAGE_DATE_INVALID"},
		{"validUntilDate", "2023-04-31T12:00:00Z", "SPDX_PACKAGE_DATE_INVALID"},
	} {
		assessMutation(t, spdx2, func(d object) { asObject(list(d["packages"])[0])[tc.field] = tc.value }, tc.code)
	}
	assessMutation(t, spdx2, func(d object) { d["documentNamespace"] = "https://example.invalid/a%23b" }, "")
	assessMutation(t, spdx2, func(d object) { d["documentNamespace"] = "https://example.invalid/a#b" }, "SPDX_MODEL_FINDING")
}

func TestSPDXFileEvidence(t *testing.T) {
	for _, tc := range []struct {
		count              int
		relationship, code string
	}{
		{0, "", "SPDX_FILE_SHA1_CARDINALITY"}, {2, "", "SPDX_FILE_SHA1_CARDINALITY"}, {1, "", ""},
		{1, "CONTAINS", "SPDX_FILES_NOT_ANALYZED"}, {1, "CONTAINED_BY", "SPDX_FILES_NOT_ANALYZED"}, {1, "DEPENDS_ON", ""},
	} {
		assessMutation(t, spdx2, func(d object) {
			sums := []any{object{"algorithm": "SHA256", "checksumValue": strings.Repeat("a", 64)}}
			for i := 0; i < tc.count; i++ {
				sums = append(sums, object{"algorithm": "SHA1", "checksumValue": strings.Repeat(fmt.Sprint(i), 40)})
			}
			d["files"] = []any{object{"SPDXID": "SPDXRef-source", "fileName": "./app", "checksums": sums}}
			if tc.relationship != "" {
				a, b := "SPDXRef-pkg", "SPDXRef-source"
				if tc.relationship == "CONTAINED_BY" {
					a, b = b, a
				}
				d["relationships"] = []any{object{"spdxElementId": a, "relationshipType": tc.relationship, "relatedSpdxElement": b}}
			}
		}, tc.code)
	}
	for _, test := range []struct {
		analyzed     bool
		digest, code string
	}{{false, "a", "SPDX_FILES_NOT_ANALYZED"}, {true, "a", ""}, {true, "A", "SPDX_MODEL_FINDING"}} {
		assessMutation(t, spdx2, func(d object) {
			pkg := asObject(list(d["packages"])[0])
			pkg["filesAnalyzed"] = test.analyzed
			pkg["packageVerificationCode"] = object{"packageVerificationCodeValue": strings.Repeat(test.digest, 40)}
		}, test.code)
	}
}

func TestSPDXGraphBeyondShapes(t *testing.T) {
	assessMutation(t, spdx3, func(d object) {
		graph := list(d["@graph"])
		d["@graph"] = append(graph, object{"type": "SpdxDocument", "spdxId": "urn:test:doc2", "creationInfo": "_:ci"})
	}, "SPDX_MULTIPLE_DOCUMENTS")
	assessMutation(t, spdx3, func(d object) {
		doc := asObject(list(d["@graph"])[2])
		doc["element"] = []any{"urn:test:pkg"}
		delete(doc, "rootElement")
	}, "SPDX_COLLECTION_MISSING_ROOT")
	assessMutation(t, spdx3, func(d object) {
		asObject(list(d["@graph"])[2])["rootElement"] = []any{"urn:test:doc"}
	}, "SPDX_COLLECTION_DOCUMENT")
	assessMutation(t, spdx3, func(d object) {
		d["@graph"] = append(list(d["@graph"]), object{"type": "Relationship", "spdxId": "urn:test:rel", "creationInfo": "_:ci", "from": "urn:test:doc", "relationshipType": "contains", "to": []any{"https://spdx.org/rdf/3.0.1/terms/Core/NoneElement", "urn:test:pkg"}})
	}, "SPDX_RELATIONSHIP_SPECIAL_TARGET")
}

func TestSPDXSnippetCoordinates(t *testing.T) {
	interval := func(key string, a, b int) object {
		return object{
			"startPointer": object{"reference": "SPDXRef-source", key: a},
			"endPointer":   object{"reference": "SPDXRef-source", key: b},
		}
	}
	single := interval("offset", 1, 1)
	line := interval("lineNumber", 3, 5)
	for _, tc := range []struct {
		ranges []any
		code   string
	}{
		{[]any{single}, ""},
		{[]any{single, interval("lineNumber", 1, 1)}, ""},
		{[]any{line}, "SPDX_SNIPPET_RANGE_COUNT"},
		{[]any{single, line, line}, "SPDX_SNIPPET_RANGE_COUNT"},
		{[]any{single, interval("lineNumber", 0, 1)}, "SPDX_SNIPPET_RANGE_ORDER"},
		{[]any{single, interval("lineNumber", 5, 3)}, "SPDX_SNIPPET_RANGE_ORDER"},
		{[]any{interval("offset", 2, 1)}, "SPDX_SNIPPET_RANGE_ORDER"},
		{[]any{interval("offset", 0, 1)}, "SPDX_SNIPPET_RANGE_ORDER"},
	} {
		assessMutation(t, spdx2, func(d object) {
			d["files"] = []any{object{"SPDXID": "SPDXRef-source", "fileName": "./app", "checksums": []any{object{"algorithm": "SHA1", "checksumValue": strings.Repeat("a", 40)}}}}
			// Name is optional in the maintenance schema and must not mask a range failure.
			d["snippets"] = []any{object{"SPDXID": "SPDXRef-part", "snippetFromFile": "SPDXRef-source", "ranges": tc.ranges}}
		}, tc.code)
	}
}

func TestReferencedDistributionHash(t *testing.T) {
	r := assessMutation(t, `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1}`, func(d object) {
		d["metadata"] = object{"component": object{"type": "library", "name": "package", "externalReferences": []any{object{
			"type": "distribution", "url": "https://example.invalid/demo",
			"hashes": []any{object{"alg": "SHA-512", "content": strings.Repeat("a", 64)}},
		}}}}
	}, "")
	f := first(t, r)
	if f["severity"] != "WARNING" || f["code"] != "CDX_EXTERNAL_REFERENCE_HASH_LENGTH" || asObject(f["location"])["jsonPointer"] != "/metadata/component/externalReferences/0/hashes/0/content" {
		t.Fatal(f)
	}
}

func TestSPDX3NamedIndividualInsteadOfSentinel(t *testing.T) {
	for _, tc := range []struct{ value, code string }{
		{"GPL-3.0-or-later", ""},
		{"NOASSERTION", "SPDX_LICENSE_EXPRESSION_SENTINEL"},
		{"NONE", "SPDX_LICENSE_EXPRESSION_SENTINEL"},
	} {
		assessMutation(t, spdx3, func(d object) {
			d["@graph"] = append(list(d["@graph"]), object{"type": "simplelicensing_LicenseExpression", "spdxId": "urn:test:license", "creationInfo": "_:ci", "simplelicensing_licenseExpression": tc.value})
		}, tc.code)
	}
}
