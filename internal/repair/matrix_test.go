package repair

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestProfileRepairs(t *testing.T) {
	component := func(fields string) string {
		return `{"bomFormat":"CycloneDX","specVersion":"1.6","version":2,"components":[{"bom-ref":"pkg","type":"library","name":"mod"` + fields + `}]}`
	}
	base := component("")
	empty := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":3,"metadata":{}}`
	for _, tc := range []struct {
		method, raw, pointer string
		ref, value           any
		profile              string
		complex              bool
	}{
		{"ENTER_DOCUMENT_REVISION", strings.Replace(empty, `"version":3`, `"version":0`, 1), "/version", nil, 12, "cra", false},
		{"CORRECT_FORMAT_DECLARATION", strings.Replace(empty, "CycloneDX", "CDX", 1), "/bomFormat", nil, "CycloneDX", "format", false},
		{"CORRECT_SPEC_VERSION", strings.Replace(empty, "1.6", "1.60", 1), "/specVersion", nil, "1.6", "format", false},
		{"ENTER_COMPONENT_VERSION", base, "/components/0/version", "pkg", "2.4", "cisa", false},
		{"ENTER_COMPONENT_VERSION", base, "/components/0/version", "pkg", "2.4", "cra", false},
		{"ENTER_COMPONENT_IDENTIFIER", base, "/components/0/purl", "pkg", "pkg:npm/mod@2.4", "cra", false},
		{"ENTER_COMPONENT_IDENTIFIER", base, "/components/0/purl", "pkg", "pkg:npm/mod@2.4", "cisa", false},
		{"ENTER_MANUFACTURER", base, "/components/0/manufacturer/name", "pkg", "ACME", "cisa", false},
		{"ENTER_DECLARED_LICENSE", base, "/components/0/licenses", "pkg", "MIT", "cisa", false},
		{"FIX_LICENSE_EXCEPTION", component(`,"licenses":[{"expression":"GPL-2.0-only AND Classpath-exception-2.0","acknowledgement":"concluded"}]`), "/components/0/licenses/0/expression", "pkg", object{"license": "GPL-2.0-only", "exception": "Classpath-exception-2.0"}, "bsi", true},
		{"ENTER_COVERAGE", `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"application","bom-ref":"app","name":"app"}},"dependencies":[{"ref":"app","dependsOn":[]}],"compositions":[{"aggregate":"complete","assemblies":["app"]}]}`, "/compositions", nil, object{"ref": "app", "aggregate": "complete", "confirmedScope": true}, "bsi", true},
		{"ENTER_DEPENDENCIES", `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"application","bom-ref":"app","name":"app"}}}`, "/dependencies", nil, object{"ref": "app", "dependsOn": []string{}, "confirmedComplete": true, "confirmedScope": true}, "bsi", true},
		{"ENTER_CREATION_TIME", empty, "/metadata/timestamp", nil, "2026-03-02T01:23:45Z", "cisa", false},
		{"ENTER_LIFECYCLE", empty, "/metadata/lifecycles/0/phase", nil, "build", "cisa", false},
		{"ENTER_CREATOR_ORGANIZATION", empty, "/metadata/manufacturer/name", nil, "ACME", "cisa", false},
		{"ENTER_GENERATOR_VERSION", string(input(t, "author")), "/metadata/tools/components/0/version", nil, "1.2.3", "cisa", false},
		{"ENTER_GENERATOR", empty, "/metadata/tools", nil, object{"name": "Demo", "version": "1.0.0"}, "cisa", true},
		{"ENTER_CREATOR_CONTACT", empty, "/metadata/manufacturer/contact/0/email", nil, "team@example.invalid", "bsi", false},
		{"ENTER_MANUFACTURER_CONTACT", base, "/components/0/manufacturer/contact/0/email", "pkg", "team@example.invalid", "bsi", false},
		{"ENTER_DIGEST", component(`,"properties":[{"name":"bsi:component:executable","value":"executable"}]`), "/components/0/hashes", "pkg", digest([]byte("synthetic")), "cisa", false},
		{"ENTER_CONCLUDED_LICENSE", component(`,"licenses":[{"expression":"MIT","acknowledgement":"declared"}]`), "/components/0/licenses", "pkg", "MIT", "bsi", true},
		{"REMOVE_REDUNDANT_FIELDS", component(`,"version":"1","purl":"pkg:npm/mod@1","externalReferences":[{"type":"bom","url":"https://example.invalid/bom"}]`), "/components/0", "pkg", object{"confirmedRedundant": true, "fields": []string{"purl"}}, "bsi", true},
		{"ENTER_FILE_FACTS", base, "/components/0/properties", "pkg", object{"delivered": true, "filename": "sample.bin", "executable": "executable", "archive": "no archive", "structured": "unstructured", "url": "https://example.invalid/sample.bin", "sha512": strings.Repeat("a", 128)}, "bsi", true},
		{"CORRECT_DISCLOSURE", component(`,"properties":[{"name":"sbom:disclosure:version","value":"?"}]`), "/components/0/properties/0/value", "pkg", "UNKNOWN", "cisa", false},
		{"CORRECT_DISCLOSURE", component(`,"version":"1.2","properties":[{"name":"sbom:disclosure:version","value":"UNKNOWN"}]`), "/components/0/properties/0/value", "pkg", "CONFIRM_VERSION:1.2", "cisa", false},
		{"RECONNECT_REFERENCE", `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"application","bom-ref":"app","name":"app"}},"components":[{"type":"library","name":"real","bom-ref":"real"}],"dependencies":[{"ref":"app","dependsOn":["missing"]}]}`, "/dependencies/0/dependsOn/0", nil, "real", "cra", false},
		{"ENTER_DEPENDENCIES", `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"application","bom-ref":"app","name":"app"}},"components":[{"type":"library","name":"real","bom-ref":"real"}]}`, "/dependencies", nil, object{"ref": "app", "dependsOn": []string{"real"}, "confirmedComplete": true}, "cra", true},
	} {
		t.Run(tc.method, func(t *testing.T) {
			raw := []byte(tc.raw)
			method := ""
			if tc.complex {
				method = tc.method
			}
			facts := factsFor(t, raw, tc.pointer, tc.ref, tc.value, method)
			doc, p := verifyActual(t, raw, facts, tc.method, tc.profile)
			if tc.pointer == "/version" && doc["version"] != json.Number("12") {
				t.Fatal("must use confirmed revision without extra increment")
			}
			if tc.method == "REMOVE_REDUNDANT_FIELDS" && obj(arr(doc["components"])[0])["purl"] != nil {
				t.Fatal("purl not removed")
			}
			if tc.method == "ENTER_CONCLUDED_LICENSE" && len(arr(obj(arr(doc["components"])[0])["licenses"])) != 2 {
				t.Fatal("lost declared license")
			}
			if tc.method == "CORRECT_DISCLOSURE" && fmt.Sprint(p["checks"]) != "[cisa:P4]" {
				t.Fatal(p)
			}
		})
	}
}
