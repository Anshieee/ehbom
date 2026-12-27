package repair

import (
	"strings"
	"testing"
)

func TestSPDX23(t *testing.T) {
	raw := input(t, "spdx-valid")
	for _, tc := range []struct{ field, value, method string }{
		{"externalRefs", "pkg:npm/training-codec@2.4.1", "ENTER_COMPONENT_IDENTIFIER"},
		{"originator", "Training", "ENTER_MANUFACTURER"},
		{"licenseDeclared", "MIT", "ENTER_DECLARED_LICENSE"},
		{"licenseConcluded", "MIT", "ENTER_CONCLUDED_LICENSE"},
	} {
		t.Run(tc.field, func(t *testing.T) {
			doc, proposal := verifyActual(t, raw, factsFor(t, raw, "/packages/0/"+tc.field, "SPDXRef-Training", tc.value, ""), tc.method, "cisa")
			if !strings.HasPrefix(str(doc["documentNamespace"]), "urn:sha256:") || obj(arr(proposal["operations"])[0])["path"] != "/documentNamespace" {
				t.Fatal("namespace change missing")
			}
		})
	}
}

func TestSPDXVersionConflict(t *testing.T) {
	raw := []byte(strings.Replace(string(input(t, "spdx-valid")), `"versionInfo": "2.4.1"`, `"externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/training-codec@1.0.0"}]`, 1))
	facts := func(version string) []byte {
		return factsFor(t, raw, "/packages/0/versionInfo", "SPDXRef-Training", version, "")
	}
	reject(t, raw, facts("2.4.1"), assess(t, raw, "cra"))
	verifyActual(t, raw, facts("1.0.0"), "ENTER_COMPONENT_VERSION", "cra")
}

func TestSPDX301(t *testing.T) {
	const ref = "https://example.invalid/training"
	raw := []byte(`{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[
 {"type":"CreationInfo","@id":"_:create","createdBy":["https://example.invalid/author"],"specVersion":"3.0.1","created":"2026-01-01T00:00:00Z"},
 {"type":"Person","spdxId":"https://example.invalid/author","name":"Author","creationInfo":"_:create"},
 {"type":"SpdxDocument","spdxId":"https://example.invalid/doc","creationInfo":"_:create","profileConformance":["core","software","simpleLicensing"],"rootElement":["https://example.invalid/bom"]},
 {"type":"software_Sbom","spdxId":"https://example.invalid/bom","creationInfo":"_:create","rootElement":["https://example.invalid/training"],"software_sbomType":["build"]},
 {"type":"software_Package","spdxId":"https://example.invalid/training","creationInfo":"_:create","name":"training"}]}`)
	for _, tc := range []struct{ field, value, method, profile string }{
		{"/software_packageVersion", "1.0", "ENTER_COMPONENT_VERSION", "bsi"},
		{"/externalIdentifier", "pkg:npm/training@1.0", "ENTER_COMPONENT_IDENTIFIER", "cisa"},
		{"", "MIT", "ENTER_DECLARED_LICENSE", "cisa"},
		{"", "MIT", "ENTER_CONCLUDED_LICENSE", "bsi"},
	} {
		t.Run(tc.method, func(t *testing.T) {
			doc, p := verifyActual(t, raw, factsFor(t, raw, "/@graph/4"+tc.field, ref, tc.value, tc.method), tc.method, tc.profile)
			if tc.field == "" && (len(arr(doc["@graph"])) != 7 || len(arr(p["operations"])) != 2) {
				t.Fatal("expected expression node and one relationship")
			}
		})
	}
}
