package format

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestSchemaBundle(t *testing.T) {
	for version, get := range schemas {
		if _, e := get(); e != nil {
			t.Errorf("schema %s: %v", version, e)
		}
	}
}
func TestCycloneDX(t *testing.T) {
	for _, version := range []string{"1.4", "1.5", "1.6", "1.7"} {
		makeBOM := func(name string) object {
			return Validate([]byte(fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"%s","version":1,"components":[{"type":"library","bom-ref":"usb"%s}]}`, version, name)))
		}
		ok := makeBOM(`,"name":"demo"`)
		if ok["status"] != "VALID" {
			t.Fatal(ok)
		}
		bad := makeBOM("")
		f := asObject(list(bad["findings"])[0])
		loc := asObject(f["location"])
		if bad["status"] != "INVALID" || loc["jsonPointer"] != "/components/0" || loc["property"] != "name" || loc["bomRef"] != "usb" {
			t.Fatal(bad)
		}
	}
}
func TestOntology(t *testing.T) {
	o, err := spdxShapes()
	if err != nil {
		t.Fatal(err)
	}
	if len(o.shapes) != 67 || len(o.instances) != 424 {
		t.Fatal("incomplete model")
	}
}

const spdx3 = `{
  "@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
  "@graph":[
    {"type":"CreationInfo","@id":"_:ci","createdBy":["urn:test:author"],"specVersion":"3.0.1","created":"2025-01-01T00:00:00Z"},
    {"type":"Person","spdxId":"urn:test:author","creationInfo":"_:ci","name":"Example Author"},
    {"type":"SpdxDocument","spdxId":"urn:test:doc","creationInfo":"_:ci","rootElement":["urn:test:pkg"],"profileConformance":["core","software"]},
    {"type":"software_Package","spdxId":"urn:test:pkg","creationInfo":"_:ci","name":"demo","software_packageVersion":"1.0"}
  ]
}`

func TestSpdx3(t *testing.T) {
	result := Validate([]byte(spdx3))
	if result["status"] != "VALID" {
		t.Fatal(result)
	}
}

func first(t *testing.T, r object) object {
	t.Helper()
	findings := list(r["findings"])
	if len(findings) == 0 {
		t.Fatalf("no diagnostic in %v", r)
	}
	return asObject(findings[0])
}

func TestStrictAdmission(t *testing.T) {
	for _, tc := range []struct{ raw, code string }{
		{"", "EMPTY_INPUT"},
		{"\t\n ", "EMPTY_INPUT"},
		{"\xff", "INVALID_ENCODING"},
		{"{\x00}\x00", "INVALID_ENCODING"},
		{"\ufeff  <bom xmlns='urn:test'/>", "UNSUPPORTED_SERIALIZATION"},
		{`<?xml version="1.0"?><!DOCTYPE bom SYSTEM "file:///forbidden"><bom/>`, "UNSUPPORTED_SERIALIZATION"},
		{`{} {}`, "INVALID_JSON"},
		{`{"a":{"b":1,"\u0062":2}}`, "INVALID_JSON"},
		{`{"s":"\ud800"}`, "INVALID_JSON"},
		{`{"s":"\udc00"}`, "INVALID_JSON"},
		{`{"n":1e99999999999}`, "INPUT_RESOURCE_LIMIT"},
		{`{"n":` + strings.Repeat("8", 257) + `}`, "INPUT_RESOURCE_LIMIT"},
		{`{"` + strings.Repeat("a", 1025) + `":0}`, "INPUT_RESOURCE_LIMIT"},
		{strings.Repeat("[", 101) + "0" + strings.Repeat("]", 101), "INPUT_RESOURCE_LIMIT"},
		{`{"components":[` + strings.Repeat("0,", 20000) + `0]}`, "COMPONENT_LIMIT"},
		{`{"dependsOn":[` + strings.Repeat("0,", 20000) + `0]}`, "ARRAY_LIMIT"},
		{`[]`, "INVALID_ROOT"},
		{`{}`, "UNKNOWN_FORMAT"},
		{`{"bomFormat":"CycloneDX","spdxVersion":"SPDX-2.3"}`, "AMBIGUOUS_FORMAT"},
		{`{"bomFormat":"CycloneDX"}`, "MISSING_SPEC_VERSION"},
		{`{"SPDXID":"SPDXRef-DOCUMENT"}`, "MISSING_SPEC_VERSION"},
		{`{"bomFormat":"CycloneDX","specVersion":1.6}`, "INVALID_SPEC_VERSION"},
		{`{"spdxVersion":"2.3"}`, "INVALID_SPEC_VERSION"},
		{`{"spdxVersion":"SPDX-2.2"}`, "UNSUPPORTED_VERSION"},
		{`{"spdxVersion":"SPDX-3.0.1"}`, "UNSUPPORTED_VERSION"},
		{`{"bomFormat":"CycloneDX","specVersion":"1.8"}`, "UNSUPPORTED_VERSION"},
		{`{"specVersion":"1.6","components":[]}`, "MISSING_FORMAT_DECLARATION"},
		{`{"@context":"https://example.invalid/other.jsonld","@graph":[{"type":"SpdxDocument","spdxId":"urn:test"}]}`, "INVALID_FORMAT_DECLARATION"},
	} {
		got := Validate([]byte(tc.raw))
		if got["engine"] != nil || first(t, got)["code"] != tc.code {
			t.Errorf("expected %s, got %v", tc.code, got)
		}
	}
	if r := Validate(make([]byte, MaxBytes+1)); first(t, r)["code"] != "INPUT_TOO_LARGE" {
		t.Fatal(r)
	}
	doc, e := Parse([]byte("\ufeff" + `{"v":9007199254740993,"s":"\ud83d\ude80","t":"\ufffd"}`))
	if e != nil || doc["v"] != json.Number("9007199254740993") || doc["s"] != "🚀" {
		t.Fatalf("incorrect numeric or Unicode preservation %v %v", doc, e)
	}
	r := Validate([]byte("{\n \"x\": \n}"))
	if loc := asObject(first(t, r)["location"]); loc["line"] != float64(3) || loc["jsonPointer"] != nil {
		t.Fatal(r)
	}
}

func TestSchemaLocationAndDiagnostics(t *testing.T) {
	r := Validate([]byte(`{
  "bomFormat":"CycloneDX","specVersion":"1.6","components":[
    {"type":"library","name":"demo","bom-ref":"a","components":[
      {"type":"library","bom-ref":"b"},
      {"type":"library","name":"valid","a~/b":2},
      {"type":"library","name":false}
    ]}
  ]
}`))
	seen := map[string]bool{}
	for _, v := range list(r["findings"]) {
		f := asObject(v)
		loc := asObject(f["location"])
		switch f["schemaKeyword"] {
		case "required":
			seen["required"] = loc["jsonPointer"] == "/components/0/components/0" && loc["line"] == float64(4) && loc["column"] == float64(7) && loc["property"] == "name" && loc["bomRef"] == "b"
		case "additionalProperties":
			seen["additional"] = loc["jsonPointer"] == "/components/0/components/1/a~0~1b" && loc["line"] == float64(5) && loc["property"] == "a~/b"
		case "type":
			seen["type"] = f["actual"] == "boolean" && f["expected"] == "string"
		}
	}
	if !seen["required"] || !seen["additional"] || !seen["type"] {
		t.Fatal(r)
	}
}

func TestMailbox(t *testing.T) {
	for _, version := range []string{"1.4", "1.5", "1.6", "1.7"} {
		for email, want := range map[string]bool{
			"team@support.example.invalid": true, "team@bücher.private": true,
			"team@[IPv6:2001:db8::1]": true, "team@[192.0.2.1]": true,
			"team@example..invalid": false, "team@-bad.invalid": false, "two@@example.invalid": false,
			"team@[2001:db8::1]": false, "team@[IPv6:192.0.2.1]": false,
		} {
			r := Validate([]byte(fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":%q,"version":1,"metadata":{"authors":[{"email":%q}]}}`, version, email)))
			if (r["status"] == "VALID") != want {
				t.Fatal(r)
			}
			if !want {
				msg := text(first(t, r)["nativeMessage"])
				if !strings.Contains(msg, "email") || strings.Contains(msg, email) {
					t.Fatal(r)
				}
			}
		}
	}
}

const spdx2 = `{
  "spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"synthetic","dataLicense":"CC0-1.0",
  "documentNamespace":"https://example.invalid/test",
  "creationInfo":{"created":"2025-01-01T00:00:00Z","creators":["Tool: Test"]},
  "packages":[{"SPDXID":"SPDXRef-pkg","name":"demo","downloadLocation":"NOASSERTION","filesAnalyzed":false,
     "licenseDeclared":"MIT","licenseConcluded":"MIT","copyrightText":"NOASSERTION"}],
  "documentDescribes":["SPDXRef-pkg"]
}`

func TestSPDXTwo(t *testing.T) {
	fixture := func(mutate func(object, object)) object {
		doc, err := Parse([]byte(spdx2))
		if err != nil {
			t.Fatal(err)
		}
		mutate(doc, asObject(list(doc["packages"])[0]))
		b, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return Validate(b)
	}
	if r := fixture(func(d, p object) {
		p["licenseDeclared"] = "NONE"
		p["licenseConcluded"] = "LicenseRef-Demo"
		d["hasExtractedLicensingInfos"] = []any{object{"licenseId": "LicenseRef-Demo", "extractedText": "Test"}}
		d["externalDocumentRefs"] = []any{object{"externalDocumentId": "DocumentRef-Example", "spdxDocument": "https://example.invalid/external", "checksum": object{"algorithm": "SHA1", "checksumValue": strings.Repeat("0", 40)}}}
		d["relationships"] = []any{object{"spdxElementId": "SPDXRef-pkg", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "DocumentRef-Example:SPDXRef-External"}}
	}); r["status"] != "VALID" {
		t.Fatal(r)
	}
	for idx, tc := range []struct {
		code   string
		mutate func(object, object)
	}{
		{"SPDX_DOCUMENT_NAMESPACE_REQUIRED", func(d, p object) { delete(d, "documentNamespace") }},
		{"SPDX_DOCUMENT_ID_INVALID", func(d, p object) { d["SPDXID"] = "SPDXRef-Other" }},
		{"SPDX_CREATION_TIME_INVALID", func(d, p object) { asObject(d["creationInfo"])["created"] = "not-a-timestamp" }},
		{"SPDX_INVALID_ORIGINATOR", func(d, p object) { p["originator"] = "Tool: Agent" }},
		{"SPDX_MODEL_IMPORT_REJECTED", func(d, p object) { p["licenseDeclared"] = "MIT AND (" }},
		{"SPDX_MODEL_IMPORT_REJECTED", func(d, p object) { d["packages"] = []any{p, p} }},
		{"SPDX_MODEL_IMPORT_REJECTED", func(d, p object) { d["documentDescribes"] = []any{"SPDXRef-missing"} }},
		{"FORMAT_SCHEMA_VIOLATION", func(d, p object) { p["checksums"] = []any{object{"algorithm": "SHA1", "checksumValue": "zz"}} }},
		{"SPDX_MODEL_FINDING", func(d, p object) { p["packageVerificationCode"] = object{"packageVerificationCodeValue": "zz"} }},
		{"FORMAT_SCHEMA_VIOLATION", func(d, p object) { delete(d, "creationInfo") }},
		{"FORMAT_SCHEMA_VIOLATION", func(d, p object) {
			p["checksums"] = []any{object{"algorithm": "BOGUS", "checksumValue": strings.Repeat("0", 40)}}
		}},
	} {
		r := fixture(tc.mutate)
		if r["status"] != "INVALID" || first(t, r)["code"] != tc.code {
			t.Errorf("case %d expected %s got %v", idx, tc.code, r)
		}
		c := asObject(r["checks"])
		schema := tc.code == "FORMAT_SCHEMA_VIOLATION" || tc.code == "SPDX_DOCUMENT_NAMESPACE_REQUIRED" || tc.code == "SPDX_CREATION_TIME_INVALID"
		if schema != (c["schemaValidation"] == failed) {
			t.Fatal(r)
		}
	}
}

func TestGraphVerification(t *testing.T) {
	if _, err := (pinnedContext{}).LoadDocument("https://example.invalid/forbidden"); err == nil {
		t.Fatal("context allowlist failed")
	}
	for _, tc := range []struct {
		from, to string
		schema   bool
	}{
		{`"createdBy":["urn:test:author"]`, `"createdBy":["urn:test:pkg"]`, false},
		{`"createdBy":["urn:test:author"]`, `"createdBy":["urn:test:missing"]`, false},
		{`"created":"2025-01-01T00:00:00Z"`, `"created":false`, true},
		{`"createdBy":["urn:test:author"]`, `"createdBy":[]`, true},
	} {
		r := Validate([]byte(strings.Replace(spdx3, tc.from, tc.to, 1)))
		c := asObject(r["checks"])
		if r["status"] != "INVALID" || (c["schemaValidation"] == failed) != tc.schema {
			t.Fatalf("%s %v %v", tc.to, c, first(t, r))
		}
		if !tc.schema && (c["modelParsing"] != passed || c["modelVerification"] != failed || first(t, r)["code"] != "SPDX_SHACL_VIOLATION") {
			t.Fatal(r)
		}
	}
}

func TestFindingBudget(t *testing.T) {
	r := Validate([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[` + strings.Repeat("{},", 105) + "{}]}"))
	if len(list(r["findings"])) != maxFindings || asObject(r["summary"])["findingsTruncated"] != true {
		t.Fatal("finding budget")
	}
}

func TestLargeGraphAbsoluteLocations(t *testing.T) {
	doc, err := Parse([]byte(spdx3))
	if err != nil {
		t.Fatal(err)
	}
	graph := list(doc["@graph"])
	for i := len(graph); i < 128; i++ {
		graph = append(graph, asObject(graph[1]))
	}
	graph = append(graph, object{"type": "CreationInfo", "createdBy": []any{}, "specVersion": "3.0.1", "created": "2025-01-01T00:00:00Z"})
	doc["@graph"] = graph
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	r := Validate(raw)
	for _, v := range list(r["findings"]) {
		f := asObject(v)
		if f["schemaKeyword"] == "minItems" && asObject(f["location"])["jsonPointer"] == "/@graph/128/createdBy" {
			return
		}
	}
	t.Fatal("missing absolute graph item location")
}

func TestCycloneDXComponentBoundary(t *testing.T) {
	if testing.Short() {
		t.Skip("large document")
	}
	var b strings.Builder
	b.WriteString(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[`)
	for i := 0; i < 20000; i++ {
		if i != 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"type":"library","name":"demo-%d"}`, i)
	}
	b.WriteString("]}")
	r := Validate([]byte(b.String()))
	if r["status"] != "VALID" {
		t.Fatalf("boundary document %v", r["status"])
	}
}
