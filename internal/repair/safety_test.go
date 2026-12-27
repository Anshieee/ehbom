package repair

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/embedharbor/ehbom/internal/format"
)

func reject(t *testing.T, raw, facts []byte, a object) {
	t.Helper()
	if candidate, p, err := Propose(raw, facts, a); err == nil || p != nil || candidate != nil {
		t.Fatal("accepted invalid operation or returned partial state")
	}
}

func TestBoundFacts(t *testing.T) {
	src := input(t, "bom")
	facts := input(t, "facts")
	a := assess(t, src)
	for label, change := range map[string]func(object){
		"unbound":               func(f object) { delete(f, "sourceSha256") },
		"stale":                 func(f object) { f["sourceSha256"] = digest([]byte("other")) },
		"same name wrong owner": func(f object) { obj(f["target"])["componentRef"] = "codec-3" },
		"missing identity":      func(f object) { obj(f["target"])["componentRef"] = nil },
		"patch":                 func(f object) { f["operations"] = []any{} },
		"unapproved key":        func(f object) { obj(f["record"])["extra"] = "data" },
		"empty reference":       func(f object) { obj(f["record"])["reference"] = " " },
		"verified claim":        func(f object) { f["origin"] = "VERIFIED" },
		"placeholder":           func(f object) { f["value"] = "UNKNOWN" },
		"structured":            func(f object) { f["value"] = object{"name": "codec"} },
		"arbitrary":             func(f object) { obj(f["target"])["pointer"] = "/components/0/extra" },
		"null pointer":          func(f object) { obj(f["target"])["pointer"] = nil },
		"escaped":               func(f object) { obj(f["target"])["pointer"] = "/components/0/~1name" },
		"index":                 func(f object) { obj(f["target"])["pointer"] = "/components/00/name" },
		"unrelated":             func(f object) { obj(f["target"])["pointer"] = "/components/0/version" },
		"wrong method":          func(f object) { f["contractVersion"] = 2; f["method"] = "EDIT_GENERATOR" },
	} {
		t.Run(label, func(t *testing.T) {
			f, err := format.Parse(facts)
			if err != nil {
				t.Fatal(err)
			}
			change(f)
			reject(t, src, encoded(t, f), a)
		})
	}
	reject(t, src, bytes.Replace(facts, []byte("{"), []byte(`{"value":"unsafe",`), 1), a)
	for _, change := range []string{
		`"signature":{},`, `"signatures":[],`, `"annotations":[{"signature":{}}],`, `"dsseEnvelope":null,`,
		`"x":{"privateKey":"redacted"},`, `"spdxVersion":"SPDX-2.3",`, `"bomFormat":"CycloneDX",`,
		`"serialNumber":"urn:uuid:00000000-0000-0000-0000-000000000001","x":"urn:cdx:00000000-0000-0000-0000-000000000001/7#other",`,
		`"x":{"bom-ref":"codec-4"},`,
	} {
		b := bytes.Replace(src, []byte("{"), []byte("{"+change), 1)
		reject(t, b, factsFor(t, b, "/components/0/name", "codec-4", "codec", ""), a)
	}
	for _, revision := range []string{"0", "null", "1e0", "9007199254740991", "9007199254740992"} {
		b := bytes.Replace(src, []byte(`"version": 7`), []byte(`"version": `+revision), 1)
		reject(t, b, factsFor(t, b, "/components/0/name", "codec-4", "codec", ""), a)
	}
	reject(t, src, facts, nil)
	obj(obj(a["format"])["summary"])["findingsTruncated"] = true
	reject(t, src, facts, a)
}

func TestPreciseReplay(t *testing.T) {
	raw := bytes.Replace(input(t, "bom"), []byte(`"version": "2.4.1"`), []byte(`"version":"2.4.1","name":null,"properties":[{"name":"vendor:label","value":"ok"}]`), 1)
	f := factsFor(t, raw, "/components/0/name", "codec-4", "module", "")
	doc, p := verifyActual(t, raw, f, "ENTER_COMPONENT_NAME")
	op := obj(arr(p["operations"])[1])
	if old, ok := op["oldValue"]; !ok || old != nil || op["op"] != "replace" {
		t.Fatal("lost null precondition")
	}
	if value, _ := get(doc, "/components/0/properties/0/value"); value != "ok" {
		t.Fatal("lost property")
	}
	original := input(t, "bom")
	_, proposal, err := Propose(original, input(t, "facts"), assess(t, original))
	if err != nil || obj(arr(proposal["operations"])[1])["expected"] != "ABSENT" {
		t.Fatal("incorrect absence precondition", err)
	}
	b := bytes.Replace(original, []byte("{"), []byte(`{"x":{"id":99999999999999999999999999,"x":[1.000001e-100]},`), 1)
	candidate, err := render(b, arr(proposal["operations"]))
	if bytes.Contains(candidate, []byte("\n")) {
		t.Fatal("unexpected noncompact serialization")
	}
	if err != nil || !bytes.Contains(candidate, []byte("99999999999999999999999999")) || !bytes.Contains(candidate, []byte("1.000001e-100")) {
		t.Fatal("lossy rendering or wrong precondition", err)
	}
}

func TestVerificationRequiresCompleteEvidence(t *testing.T) {
	raw, facts := input(t, "author"), input(t, "author-facts")
	before := assess(t, raw, "cisa")
	b, p, err := Propose(raw, facts, before)
	if err != nil {
		t.Fatal(err)
	}
	after := assess(t, b, "cisa")
	current := rule(after, "cisa:1.3")
	current["findingsTruncated"] = true
	if Verify(before, after, p) == nil {
		t.Fatal("truncated evidence")
	}
	delete(current, "findingsTruncated")
	delete(after, "cisa")
	if Verify(before, after, p) == nil {
		t.Fatal("missing profile")
	}
	rule(before, "cisa:1.3")["affectedCount"] = json.Number("10000")
	reject(t, raw, facts, before)
}

func TestEditOnly(t *testing.T) {
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"tools":{"components":[{"type":"application","name":"builder","version":"1.2.3"}]}}}`)
	path := "/metadata/tools/components/0/version"
	v := object{"previous": "1.2.3", "replacement": "1.3.0", "confirmedEdit": true}
	before := assess(t, raw, "cisa")
	candidate, p, err := Propose(raw, factsFor(t, raw, path, nil, v, "EDIT_GENERATOR"), before)
	if err != nil || len(arr(p["checks"])) != 0 || p["outcome"] != "EDIT_ONLY" || obj(p["intent"])["ruleId"] != nil || !bytes.Contains(candidate, []byte("1.3.0")) {
		t.Fatal("incorrect edit semantics", err)
	}
	after := assess(t, candidate, "cisa")
	if err = Verify(before, after, p); err != nil {
		t.Fatal(err)
	}
	recordVector(t, raw, factsFor(t, raw, path, nil, v, "EDIT_GENERATOR"), candidate, p, "EDIT_GENERATOR", "cisa")
	p["checks"] = []any{"cisa:1.5"}
	if Verify(before, after, p) == nil {
		t.Fatal("credited edit as a repair")
	}
	v["previous"] = "0.0.0"
	reject(t, raw, factsFor(t, raw, path, nil, v, "EDIT_GENERATOR"), before)
	v["previous"] = "1.2.3"
	v["confirmedEdit"] = false
	reject(t, raw, factsFor(t, raw, path, nil, v, "EDIT_GENERATOR"), before)
	reject(t, raw, factsFor(t, raw, path, nil, "1.3.0", ""), before)
}

func TestConflict(t *testing.T) {
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"library","name":"mod","version":"1.0.0","purl":"pkg:npm/mod@2.0.0"}]}`)
	path := "/components/0/version"
	v := object{"previousVersion": "1.0.0", "version": "2.0.0", "purl": "pkg:npm/mod@2.0.0"}
	f := factsFor(t, raw, path, nil, v, "RECONCILE_COMPONENT_VERSION")
	for _, selected := range []string{"cisa", "cra"} {
		doc, _ := verifyActual(t, raw, f, "RECONCILE_COMPONENT_VERSION", selected)
		if val, _ := get(doc, path); val != "2.0.0" {
			t.Fatal("unaligned release")
		}
	}
	b := []byte(strings.ReplaceAll(string(raw), "npm", "generic"))
	reject(t, b, factsFor(t, b, path, nil, object{"previousVersion": "1.0.0", "version": "2.0.0", "purl": "pkg:generic/mod@2.0.0"}, "RECONCILE_COMPONENT_VERSION"), assess(t, b, "cisa", "cra"))
	before := assess(t, raw, "cisa")
	obj(before["cisa"])["versionConsistencyComplete"] = false
	reject(t, raw, f, before)
}
