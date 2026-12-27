package repair

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func TestLocalSyntax(t *testing.T) {
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1, }`)
	index := bytes.LastIndexByte(raw, ',')
	f := factsFor(t, raw, "", nil, index, "REMOVE_TRAILING_COMMA")
	doc, p := verifyActual(t, raw, f, "REMOVE_TRAILING_COMMA", "cra")
	if n, _ := integer(doc["version"]); n != 2 || len(arr(p["operations"])) != 2 || obj(arr(p["operations"])[0])["byteOffset"] != int64(index) {
		t.Fatal("incorrect revision or byte offset")
	}
	a := assess(t, raw)
	reject(t, raw, factsFor(t, raw, "", nil, index-1, "REMOVE_TRAILING_COMMA"), a)
	for _, prefix := range []string{`"signature":{},`, `"version":1,`, `"unknown":[],,`} {
		b := bytes.Replace(raw, []byte("{"), []byte("{"+prefix), 1)
		reject(t, b, factsFor(t, b, "", nil, bytes.LastIndexByte(b, ','), "REMOVE_TRAILING_COMMA"), assess(t, b))
	}
}

func TestLegacyModel(t *testing.T) {
	for _, source := range []string{"1.4", "1.5"} {
		raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"` + source + `","version":7,"metadata":{"tools":[{"name":"demo","version":"1.0"}],"timestamp":"2026-01-01T00:00:00Z"}}`)
		v := object{"source": source, "target": "1.6", "application": "demo", "version": "1.0", "confirmedMigration": true}
		facts := func(b []byte) []byte { return factsFor(t, b, "/specVersion", nil, v, "MIGRATE_LEGACY_TOOL_MODEL") }
		doc, p := verifyActual(t, raw, facts(raw), "MIGRATE_LEGACY_TOOL_MODEL", "bsi")
		if value, _ := get(doc, "/metadata/tools/components/0/name"); value != "demo" || doc["specVersion"] != "1.6" ||
			len(arr(p["operations"])) != 3 || arr(p["checks"])[0] != "bsi:format-version" {
			t.Fatal("lossy conversion")
		}
		reject(t, raw, facts(raw), assess(t, raw))
		extra := bytes.Replace(raw, []byte(`"name":"demo"`), []byte(`"name":"demo","vendor":"ACME"`), 1)
		reject(t, extra, facts(extra), assess(t, extra, "bsi"))
		v["confirmedMigration"] = false
		reject(t, raw, facts(raw), assess(t, raw, "bsi"))
	}
}

func TestArtifactBinding(t *testing.T) {
	h := strings.Repeat("aa", 32)
	component := func(s string) []byte {
		return []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"mod","bom-ref":"mod","properties":[{"name":"bsi:component:executable","value":"executable"}],` + s + `}]}`)
	}
	const uri = "https://example.invalid/file"
	const path = "/components/0/"
	for _, tt := range []struct{ method, fieldPath, source, artifact, alg, content string }{
		{"NORMALIZE_DIGEST", "hashes/0/content", fmt.Sprintf(`"hashes":[{"alg":"SHA-256","content":"%s"}]`, strings.Repeat("aa:", 31)+"aa"), "mod", "SHA-256", h},
		{"NORMALIZE_ALGORITHM", "hashes/0/alg", fmt.Sprintf(`"hashes":[{"alg":"sha256","content":"%s"}]`, h), "mod", "SHA-256", h},
		{"FIX_HASH_BINDING", "hashes/0/alg", fmt.Sprintf(`"hashes":[{"content":"%s"}]`, h), "mod", "SHA-256", h},
		{"FIX_DISTRIBUTION_HASH_LABEL", "externalReferences/0/hashes/0/alg", fmt.Sprintf(`"externalReferences":[{"type":"distribution","url":"%s","hashes":[{"alg":"sha512","content":"%s"}]}]`, uri, h+h), uri, "SHA-512", h + h},
	} {
		t.Run(tt.method, func(t *testing.T) {
			raw := component(tt.source)
			v := object{"artifact": tt.artifact, "alg": tt.alg, "content": tt.content}
			f := factsFor(t, raw, path+tt.fieldPath, "mod", v, tt.method)
			verifyActual(t, raw, f, tt.method, "format")
			a := assess(t, raw)
			v["artifact"] = "other"
			reject(t, raw, factsFor(t, raw, path+tt.fieldPath, "mod", v, tt.method), a)
			v["artifact"] = tt.artifact
			v["content"] = "bb" + tt.content[2:]
			reject(t, raw, factsFor(t, raw, path+tt.fieldPath, "mod", v, tt.method), a)
			if tt.artifact == "mod" {
				v["content"] = tt.content
				raw = bytes.Replace(raw, []byte(`"value":"executable"`), []byte(`"value":"unknown"`), 1)
				reject(t, raw, factsFor(t, raw, path+tt.fieldPath, "mod", v, tt.method), assess(t, raw))
			}
		})
	}
}

func TestReferenceURLs(t *testing.T) {
	for _, tt := range []struct{ method, kind string }{
		{"ENTER_SOURCE_URL", "source-distribution"},
		{"ENTER_DISTRIBUTION_URL", "distribution"},
		{"ENTER_BOM_URL", "bom"},
		{"ENTER_SECURITY_URL", "rfc-9116"},
	} {
		t.Run(tt.method, func(t *testing.T) {
			raw := []byte(fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"mod","externalReferences":[{"type":"%s","url":"relative"}],"properties":[{"name":"bsi:component:filename","value":"app"}]}]}`, tt.kind))
			f := factsFor(t, raw, "/components/0/externalReferences/0/url", nil, "https://example.invalid/item", tt.method)
			verifyActual(t, raw, f, tt.method, "bsi")
		})
	}
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1}`)
	verifyActual(t, raw, factsFor(t, raw, "/serialNumber", nil, "urn:uuid:00000000-0000-4000-8000-000000000000", ""), "ENTER_SERIAL_NUMBER", "bsi")
}
