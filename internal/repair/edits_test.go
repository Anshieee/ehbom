package repair

import (
	"bytes"
	"strings"
	"testing"

	"github.com/embedharbor/ehbom/internal/format"
)

func TestSemanticEdits(t *testing.T) {
	const cdx = `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,`
	const parts = `"components":[{"name":"app","type":"application","bom-ref":"a"},{"name":"mod","type":"library","bom-ref":"b"}]`
	component := func(tail string) string {
		return `"components":[{"name":"app","type":"application","bom-ref":"a",` + tail + `}]`
	}
	replace := func(old any, replacement string) object { return object{"previous": old, "replacement": replacement} }
	h := strings.Repeat("a", 128)
	base := "/components/0"
	for _, tt := range []struct {
		method, source, path string
		ref                  any
		value                object
		want                 string
	}{
		{"EDIT_TIMESTAMP", `"metadata":{"timestamp":"2026-01-01T00:00:00Z"}`, "/metadata/timestamp", nil, replace("2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"), "2026-01-02T00:00:00Z"},
		{"EDIT_COMPONENT_NAME", parts, base + "/name", "a", replace("app", "application-one"), "application-one"},
		{"EDIT_RELEASE_VERSION", `"metadata":{"component":{"name":"app","type":"application","version":"1.0"}}`, "/metadata/component/version", nil, replace("1.0", "1.1"), "1.1"},
		{"EDIT_EXTERNAL_URL", `"externalReferences":[{"type":"security-contact","url":"https://example.invalid/old"}]`, "/externalReferences/0/url", nil, replace("https://example.invalid/old", "https://example.invalid/new"), "https://example.invalid/new"},
		{"EDIT_EXTERNAL_URL", component(`"externalReferences":[{"type":"bom","url":"https://example.invalid/old"}]`), base + "/externalReferences/0/url", "a", replace("https://example.invalid/old", "https://example.invalid/new"), "https://example.invalid/new"},
		{"EDIT_AFFECTED_REFERENCE", parts + `,"vulnerabilities":[{"id":"CVE-0000-0000","affects":[{"ref":"b"}]}]`, "/vulnerabilities/0/affects/0/ref", nil, replace("b", "a"), `"affects":[{"ref":"a"}]`},
		{"EDIT_TERMS_URL", component(`"licenses":[{"license":{"name":"Vendor terms"}}]`), base + "/licenses/0/license/url", "a", replace(nil, "https://example.invalid/license"), "https://example.invalid/license"},
		{"EDIT_LICENSE_TOKEN", component(`"licenses":[{"expression":"LicenseRef-App","acknowledgement":"concluded"}]`), base + "/licenses/0/expression", "a", replace("LicenseRef-App", "MIT"), `"expression":"MIT"`},
		{"EDIT_FILE_PROPERTY", component(`"properties":[{"name":"bsi:component:structured","value":"unstructured"}]`), base + "/properties/0/value", "a", replace("unstructured", "structured"), `"value":"structured"`},
		{"MOVE_DIGEST_BINDING", component(`"externalReferences":[{"type":"distribution","url":"https://example.invalid/a","hashes":[{"alg":"SHA-512","content":"` + h + `"}]},{"type":"distribution","url":"https://example.invalid/b"}]`), base + "/externalReferences/0/hashes", "a", object{"fromURL": "https://example.invalid/a", "toURL": "https://example.invalid/b", "sha512": h}, `"url":"https://example.invalid/b","hashes"`},
		{"ADD_COMPONENT", parts, "/components", nil, object{"ref": "c", "type": "library", "name": "other", "version": "1.0"}, `"bom-ref":"c"`},
		{"ADD_EDGE", parts, "/dependencies", nil, object{"from": "a", "to": "b"}, `"dependsOn":["b"]`},
		{"REVERSE_EDGE", parts + `,"dependencies":[{"ref":"b","dependsOn":["a"]}]`, "/dependencies", nil, object{"from": "a", "to": "b"}, `"dependsOn":["b"]`},
		{"EDIT_CONTAINMENT", parts, "/components", nil, object{"parent": "a", "child": "b"}, `"components":[{"bom-ref":"b"`},
		{"ASSIGN_PRODUCT_REFERENCE", `"metadata":{"component":{"name":"app","type":"application"}}`, "/metadata/component/bom-ref", nil, object{"ref": "app-1"}, `"bom-ref":"app-1"`},
		{"ENTER_EFFECTIVE_LICENSE", parts, base + "/properties", "a", object{"declaration": "MIT"}, `"bsi:component:effectiveLicense"`},
		{"NAME_PROPRIETARY_LICENSE", parts, base + "/licenses", "a", object{"name": "Vendor terms"}, `"name":"Vendor terms"`},
		{"ENTER_SOURCE_DIGEST", component(`"externalReferences":[{"type":"source-distribution","url":"https://example.invalid/src"}]`), base + "/externalReferences/0/hashes", "a", object{"declaration": h}, h},
	} {
		t.Run(tt.method, func(t *testing.T) {
			b := []byte(cdx + tt.source + "}")
			before := assess(t, b)
			if obj(before["format"])["status"] != "VALID" {
				t.Fatal("invalid test input")
			}
			facts := func() []byte { return factsFor(t, b, tt.path, tt.ref, tt.value, tt.method) }
			reject(t, b, facts(), before)
			tt.value["confirmedEdit"] = true
			candidate, p, err := Propose(b, facts(), before)
			if err != nil || !bytes.Contains(candidate, []byte(tt.want)) || p["outcome"] != "EDIT_ONLY" || len(arr(p["checks"])) > 0 {
				t.Fatal("incorrect edit", err)
			}
			after := assess(t, candidate)
			if err = Verify(before, after, p); err != nil {
				t.Fatal(err)
			}
			recordVector(t, b, facts(), candidate, p, tt.method)
			doc, _ := format.Parse(candidate)
			if n, _ := integer(doc["version"]); n != 2 {
				t.Fatal("incorrect revision")
			}
			tt.value["patch"] = "unsafe"
			reject(t, b, facts(), before)
		})
	}
}
