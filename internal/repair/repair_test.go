package repair

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/embedharbor/ehbom/internal/format"
	"github.com/embedharbor/ehbom/internal/profile"
)

func input(t *testing.T, file string) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../testdata/" + file + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func encoded(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func assess(t *testing.T, b []byte, selected ...string) object {
	t.Helper()
	f := format.Validate(b)
	a, err := profile.Assess(b, f, selected, false)
	if err != nil {
		t.Fatal(err)
	}
	a["format"] = f
	return a
}
func factsFor(t *testing.T, raw []byte, path string, ref any, value any, method string) []byte {
	t.Helper()
	f := object{"contractVersion": 1, "kind": "facts", "sourceSha256": digest(raw), "synthetic": true, "target": object{"pointer": path, "componentRef": ref}, "value": value, "record": object{"reference": "synthetic", "buildId": "local"}, "origin": "USER_SUPPLIED_UNVERIFIED"}
	if method != "" {
		f["contractVersion"] = 2
		f["method"] = method
	}
	return encoded(t, f)
}
func verifyActual(t *testing.T, raw, facts []byte, method string, selected ...string) (object, object) {
	t.Helper()
	before := assess(t, raw, selected...)
	candidate, proposal, err := Propose(raw, facts, before)
	if err != nil {
		t.Fatalf("%s: %v (format %v)", method, err, obj(before["format"])["status"])
	}
	if obj(proposal["intent"])["method"] != method {
		t.Fatal(proposal["intent"])
	}
	after := assess(t, candidate, selected...)
	if err = Verify(before, after, proposal); err != nil {
		t.Fatal(err, proposal["checks"], obj(after["format"])["status"])
	}
	var roundtrip object
	if json.Unmarshal(encoded(t, proposal), &roundtrip) != nil || Verify(before, after, roundtrip) != nil {
		t.Fatal("wire proposal not verified")
	}
	if Verify(before, before, proposal) == nil {
		t.Fatal("unchanged output accepted")
	}
	doc, err := format.Parse(candidate)
	if err != nil {
		t.Fatal(err)
	}
	recordVector(t, raw, facts, candidate, proposal, method, selected...)
	return doc, proposal
}

func TestAuthor(t *testing.T) {
	raw := input(t, "author")
	doc, p := verifyActual(t, raw, input(t, "author-facts"), "ENTER_SBOM_AUTHOR", "cisa", "bsi", "cra")
	if len(arr(p["operations"])) != 2 || doc["version"] != json.Number("2") || !reflect.DeepEqual(obj(doc["metadata"])["authors"], []any{object{"name": "HP"}}) {
		t.Fatal("unexpected operation or output")
	}
}

func TestName(t *testing.T) {
	raw := input(t, "bom")
	doc, p := verifyActual(t, raw, input(t, "facts"), "ENTER_COMPONENT_NAME")
	if len(arr(p["operations"])) != 2 || doc["version"] != json.Number("8") || obj(arr(doc["components"])[0])["name"] != "lumen-codec" {
		t.Fatal("unexpected operation or output")
	}
	for _, spec := range []string{"1.4", "1.5", "1.6", "1.7"} {
		b := []byte(strings.Replace(string(raw), "1.6", spec, 1))
		verifyActual(t, b, factsFor(t, b, "/components/0/name", "codec-4", "new", ""), "ENTER_COMPONENT_NAME")
	}
}

func recordVector(t *testing.T, raw, facts, candidate []byte, proposal object, method string, selected ...string) {
	t.Helper()
	// The opt-in release harness uses the very same synthetic positive
	// vectors. Never export test data in ordinary test runs or to stdout.
	if out := os.Getenv("EHBOM_VECTOR_DIR"); out != "" {
		b := encoded(t, object{"raw": raw, "facts": facts, "profiles": selected, "method": method, "outcome": proposal["outcome"], "candidate": digest(candidate)})
		f, e := os.CreateTemp(out, "vector-*.json")
		if e != nil {
			t.Fatal(e)
		}
		_, e = f.Write(b)
		if f.Close() != nil || e != nil {
			t.Fatal("test vector could not be recorded")
		}
	}
}
