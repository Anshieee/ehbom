package repair

import (
	"bytes"
	"strings"
	"testing"
)

func TestReferencesRequireOneUnambiguousTarget(t *testing.T) {
	source := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"application","bom-ref":"app","name":"app"}},"components":[{"type":"library","name":"real","bom-ref":"real"}],"dependencies":[{"ref":"app","dependsOn":["missing"]}],"compositions":[{"aggregate":"incomplete","dependencies":["missing"]}]}`)
	facts := func(b []byte, replacement string) []byte {
		return factsFor(t, b, "/dependencies/0/dependsOn/0", nil, replacement, "RECONNECT_REFERENCE")
	}
	doc, p := verifyActual(t, source, facts(source, "real"), "RECONNECT_REFERENCE", "cra")
	if dep, _ := get(doc, "/compositions/0/dependencies/0"); dep != "real" || len(arr(p["operations"])) != 3 {
		t.Fatal("coverage and edge must change together")
	}
	for _, to := range []string{"app", "other", "urn:cdx:00000000-0000-4000-8000-000000000000/2#other"} {
		reject(t, source, facts(source, to), assess(t, source, "cra"))
	}
	for _, tail := range []string{`["missing","missing"]`, `["missing","real"]`, `["missing"]},{"ref":"app","dependsOn":["missing"]`, `["missing"],"provides":["missing"]`} {
		b := bytes.Replace(source, []byte(`["missing"]`), []byte(tail), 1)
		reject(t, b, facts(b, "real"), assess(t, b, "cra"))
	}
}

func TestAtomicFactsCannotOverwriteUnrelatedValues(t *testing.T) {
	const head = `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","bom-ref":"mod","name":"mod",`
	const path = "/components/0"
	const linked = `"externalReferences":[{"type":"bom","url":"https://example.invalid/sbom"}]`
	file := object{"delivered": true, "filename": "file", "sha512": strings.Repeat("a", 128), "url": "https://example.invalid/file", "executable": "executable", "structured": "structured", "archive": "no archive"}
	for _, tt := range []struct {
		fields, field, method, scope string
		value                        any
	}{
		{`"licenses":[{"expression":"MIT OR BSD-2-Clause","acknowledgement":"declared"}]`, "/licenses", "ENTER_CONCLUDED_LICENSE", "bsi", "MIT"},
		{`"licenses":[{"expression":"MIT OR BSD-2-Clause","acknowledgement":"concluded"}]`, "/licenses", "ENTER_DECLARED_LICENSE", "cisa", "MIT"},
		{`"licenses":[{"expression":"MIT AND BSD-2-Clause","acknowledgement":"concluded"}]`, "/licenses/0/expression", "FIX_LICENSE_EXCEPTION", "bsi", object{"license": "MIT", "exception": "BSD-2-Clause"}},
		{`"properties":[{"name":"bsi:component:filename","value":"other"}]`, "/properties", "ENTER_FILE_FACTS", "bsi", file},
		{`"externalReferences":[{"type":"distribution","url":"https://example.invalid/other"}]`, "/properties", "ENTER_FILE_FACTS", "bsi", file},
		{`"properties":[{"name":"bsi:component:executable","value":"non-executable"}]`, "/hashes", "ENTER_DIGEST", "cisa", strings.Repeat("a", 64)},
		{`"properties":[{"name":"sbom:disclosure:version","value":"?"},{"name":"sbom:disclosure:version","value":"?"}]`, "/properties/0/value", "CORRECT_DISCLOSURE", "cisa", "UNKNOWN"},
		{`"version":"1.0","properties":[{"name":"sbom:disclosure:version","value":"UNKNOWN"}]`, "/properties/0/value", "CORRECT_DISCLOSURE", "cisa", "CONFIRM_VERSION:2.0"},
		{linked + `,"purl":"pkg:npm/mod@1"`, "", "REMOVE_REDUNDANT_FIELDS", "bsi", object{"fields": []string{"purl", "name"}, "confirmedRedundant": true}},
		{linked + `,"purl":"pkg:npm/mod@1"`, "", "REMOVE_REDUNDANT_FIELDS", "bsi", object{"fields": []string{"purl"}, "confirmedRedundant": false}},
		{linked + `,"licenses":[{"expression":"MIT OR BSD-2-Clause"}]`, "", "REMOVE_REDUNDANT_FIELDS", "bsi", object{"fields": []string{"licenses"}, "confirmedRedundant": true}},
	} {
		t.Run(tt.method, func(t *testing.T) {
			b := []byte(head + tt.fields + "}]}")
			original := bytes.Clone(b)
			reject(t, b, factsFor(t, b, path+tt.field, "mod", tt.value, tt.method), assess(t, b, tt.scope))
			if !bytes.Equal(original, b) {
				t.Fatal("input mutated during blocked group")
			}
		})
	}
}

func TestPartialResolutionCannotClaimClosure(t *testing.T) {
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"mod-1"},{"type":"library","name":"mod-2"}]}`)
	f := factsFor(t, raw, "/components/0/version", nil, "2.0", "")
	before := assess(t, raw, "cisa")
	candidate, p, err := Propose(raw, f, before)
	if err != nil {
		t.Fatal(err)
	}
	if Verify(before, assess(t, candidate, "cisa"), p) == nil {
		t.Fatal("remaining CISA failure ignored")
	}
	// A CRA metadata recommendation has a different contract. The second
	// recommendation is valid and remains visible after repairing the first.
	doc, p := verifyActual(t, raw, f, "ENTER_COMPONENT_VERSION", "cra")
	if _, ok := get(doc, "/components/1/version"); ok || arr(p["checks"])[0] != "cra:metadata:VERSION_NOT_DECLARED" {
		t.Fatal("changed the second component or promoted a recommendation")
	}
	reject(t, raw, factsFor(t, raw, "/components/1/version", nil, "2.0", ""), assess(t, raw, "cra"))
}

func TestNoNewSelfReference(t *testing.T) {
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"externalReferences":[{"type":"bom","url":"urn:cdx:00000000-0000-4000-8000-000000000001/1"}]}`)
	f := factsFor(t, raw, "/serialNumber", nil, "urn:uuid:00000000-0000-4000-8000-000000000001", "")
	reject(t, raw, f, assess(t, raw, "bsi"))
}
