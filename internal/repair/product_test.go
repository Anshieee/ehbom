package repair

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/embedharbor/ehbom/internal/format"
)

func demoProduct() object {
	return object{
		"type": "application", "name": "demo-app", "version": "1.0.0", "ref": "app",
		"purl": "pkg:generic/demo-app@1.0.0", "manufacturer": "Sample Labs", "email": "product@example.invalid",
		"declaredLicense": "MIT", "license": "Apache-2.0", "dependsOn": []any{"sample"},
		"coverage": "complete", "confirmedComplete": true,
	}
}

func TestDeclareCRAProduct(t *testing.T) {
	for _, spec := range []string{"1.6", "1.7"} {
		t.Run(spec, func(t *testing.T) {
			raw := bytes.Replace(input(t, "author"), []byte("1.6"), []byte(spec), 1)
			facts := factsFor(t, raw, "/metadata/component", nil, demoProduct(), declareProduct)
			doc, p := verifyActual(t, raw, facts, declareProduct, "cisa", "bsi", "cra")
			if !reflect.DeepEqual(p["checks"], []any{"cra:CRA-003", "cra:CRA-005"}) || len(arr(p["operations"])) != 4 {
				t.Fatal("expected both checks, subject, dependencies, scope and one revision")
			}
			for path, want := range map[string]string{
				"/metadata/component/licenses/0/license/id": "MIT",
				"/metadata/component/licenses/1/license/id": "Apache-2.0",
				"/metadata/component/bom-ref":               "app",
				"/dependencies/0/ref":                       "app", "/dependencies/0/dependsOn/0": "sample",
				"/compositions/0/aggregate": "complete", "/compositions/0/dependencies/0": "app",
			} {
				if got, _ := get(doc, path); got != want {
					t.Errorf("%s got %v", path, got)
				}
			}
			a, b := assess(t, raw, "cra"), assess(t, encoded(t, doc), "cra")
			if !CanDeclareCRAProduct(mustProductDoc(t, raw), a) || CanDeclareCRAProduct(doc, b) {
				t.Fatal("invalid eligibility")
			}
			for _, key := range []string{"cra:CRA-003", "cra:CRA-005"} {
				row := rule(b, key)
				row["status"] = "REVIEW_REQUIRED"
				if Verify(a, b, p) == nil {
					t.Fatal("one unresolved check accepted")
				}
				row["status"] = "PASSED"
			}
			p["checks"] = []any{"cra:CRA-003"}
			if Verify(a, b, p) == nil {
				t.Fatal("partial checks accepted")
			}
		})
	}
}

func mustProductDoc(t *testing.T, raw []byte) object {
	t.Helper()
	d, err := format.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestProductDependencyScope(t *testing.T) {
	d := mustProductDoc(t, input(t, "author"))
	d["components"] = append(arr(d["components"]), object{"name": "extra", "type": "library", "bom-ref": "extra"})
	d["dependencies"] = []any{object{"ref": "sample", "dependsOn": []any{"extra"}}}
	d["compositions"] = []any{object{"dependencies": []any{"sample"}, "aggregate": "complete"}}
	raw := encoded(t, d)
	before := assess(t, raw, "cra")
	for _, targets := range [][]any{{}, {"extra", "sample"}} {
		v := demoProduct()
		v["dependsOn"], v["coverage"] = targets, "incomplete"
		candidate, p, e := Propose(raw, factsFor(t, raw, "/metadata/component", nil, v, declareProduct), before)
		if e != nil || Verify(before, assess(t, candidate, "cra"), p) != nil {
			t.Fatalf("verified declaration failed %v", e)
		}
		result := mustProductDoc(t, candidate)
		for _, key := range []string{"components", "dependencies", "compositions"} {
			old := arr(d[key])
			if !reflect.DeepEqual(arr(result[key])[:len(old)], old) {
				t.Fatal("overwritten", key)
			}
		}
		if got, _ := get(result, "/dependencies/1/dependsOn"); !reflect.DeepEqual(got, targets) {
			t.Fatal("wrong direct dependencies")
		}
		if got, _ := get(result, "/compositions/1/aggregate"); got != "incomplete" {
			t.Fatal("overclaimed scope")
		}
	}
}

func TestRejectUnsubstantiatedProduct(t *testing.T) {
	raw := input(t, "author")
	before := assess(t, raw, "cra")
	reject := func(b []byte, v object, a object) {
		t.Helper()
		if _, _, err := Propose(b, factsFor(t, b, "/metadata/component", nil, v, declareProduct), a); err == nil {
			t.Fatal("unexpectedly approved declaration")
		}
	}
	for field, bad := range map[string][]any{
		"type": {"unknown"}, "name": {"", "other"}, "ref": {"sample", "urn:cdx:remote", "bad ref"}, "version": {"latest", "1.1"},
		"purl": {"pkg:generic/demo-app", "pkg:generic/other@1.0.0", "bad"}, "license": {"unknown", "MIT OR Apache-2.0"},
		"declaredLicense": {"NOASSERTION"}, "email": {"unavailable"}, "manufacturer": {""}, "coverage": {"unknown"},
		"confirmedComplete": {false, "yes"}, "dependsOn": {nil, "sample", []any{"sample", "sample"}, []any{"app"}, []any{"unknown"}},
		"patch": {object{"version": 4}},
	} {
		t.Run(field, func(t *testing.T) {
			for _, x := range bad {
				v := demoProduct()
				v[field] = x
				reject(raw, v, before)
			}
		})
	}
	for _, field := range []string{"dependsOn", "declaredLicense", "confirmedComplete"} {
		v := demoProduct()
		delete(v, field)
		reject(raw, v, before)
	}
	reject(raw, demoProduct(), assess(t, raw, "cisa", "bsi"))
	for _, mutate := range []func(object){
		func(d object) { d["specVersion"] = "1.5" },
		func(d object) { d["signature"] = object{} },
		func(d object) { obj(d["metadata"])["component"] = nil },
		func(d object) { obj(d["metadata"])["component"] = object{"name": "old"} },
		func(d object) { d["dependencies"] = []any{object{"ref": "sample", "dependsOn": []any{"app"}}} },
		func(d object) {
			d["compositions"] = []any{object{"aggregate": "complete", "dependencies": []any{"app"}}}
		},
		func(d object) { d["services"] = []any{object{"bom-ref": "sample"}} },
		func(d object) { d["components"] = []any{}; d["services"] = []any{object{"bom-ref": "sample"}} },
	} {
		d := mustProductDoc(t, raw)
		mutate(d)
		reject(encoded(t, d), demoProduct(), before)
	}
	for _, change := range []func(object){
		func(a object) { rule(a, "cra:CRA-005")["status"] = "PASSED" },
		func(a object) { rule(a, "cra:CRA-003")["complete"] = false },
		func(a object) { obj(a["cra"])["findingsTruncated"] = true },
		func(a object) { obj(obj(a["cra"])["structure"])["binding"] = "EXPLICIT" },
	} {
		a := assess(t, raw, "cra")
		change(a)
		reject(raw, demoProduct(), a)
	}
}
