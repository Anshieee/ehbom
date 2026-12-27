package repair

import (
	"slices"
	"strings"

	"github.com/package-url/packageurl-go"
)

// A missing document subject has no JSON pointer in the original findings.
// Require BOTH structural diagnoses, not just an unresolved CRA rule.
const declareProduct = "DECLARE_CRA_PRODUCT"

func productMissing(doc object) bool {
	if doc["bomFormat"] != "CycloneDX" || (doc["specVersion"] != "1.6" && doc["specVersion"] != "1.7") {
		return false
	}
	meta, exists := doc["metadata"]
	_, declared := obj(meta)["component"]
	return (!exists || obj(meta) != nil) && !declared
}

func productChecks(a object) []any {
	s := obj(obj(a["cra"])["structure"])
	if obj(a["format"])["status"] != "VALID" || s["binding"] != "UNDETERMINED" ||
		s["subject"] != nil || s["dependencies"] != "SUBJECT_UNDETERMINED" {
		return nil
	}
	for _, k := range []string{"cra:CRA-003", "cra:CRA-005"} {
		row := rule(a, k)
		if !complete(row) || row["status"] != "REVIEW_REQUIRED" {
			return nil
		}
	}
	return []any{"cra:CRA-003", "cra:CRA-005"}
}

// CanDeclareCRAProduct reports whether the guided declaration is applicable.
// bind and diagnoses repeat the checks against the trusted source and report.
func CanDeclareCRAProduct(doc, assessment object) bool {
	return productMissing(doc) && available(assessment) && productChecks(assessment) != nil
}

func (e *editor) declareProduct(v object) error {
	if !keys(v, "type", "name", "version", "ref", "purl", "manufacturer", "email", "declaredLicense", "license", "dependsOn", "coverage", "confirmedComplete") ||
		v["confirmedComplete"] != true || (v["coverage"] != "complete" && v["coverage"] != "incomplete") ||
		!name(str(v["name"])) || !version(str(v["version"])) || !concrete(str(v["ref"])) ||
		!validText(v["purl"], 512) || !name(str(v["manufacturer"])) || !email(str(v["email"])) {
		return errFacts
	}
	// CycloneDX licenses with separate roles use license entries. A list
	// of expressions is not interchangeable with these two SPDX IDs.
	for _, field := range []string{"declaredLicense", "license"} {
		id := str(v[field])
		if !idPattern.MatchString(id) || !license(id) {
			return errFacts
		}
	}
	switch v["type"] {
	case "application", "framework", "library", "container", "platform", "operating-system", "device", "device-driver",
		"firmware", "file", "machine-learning-model", "data", "cryptographic-asset":
	default:
		return errFacts
	}
	id, err := packageurl.FromString(str(v["purl"]))
	if err != nil || !strings.EqualFold(id.Name, str(v["name"])) || id.Version != v["version"] {
		return errFacts
	}
	ref := str(v["ref"])
	// A fresh ID must not silently adopt any existing (even dangling) edge.
	if !e.unusedRef(ref) || containsID(e.doc["components"], str(v["purl"])) {
		return errTarget
	}
	if err := e.checkDirectTargets(ref, v["dependsOn"]); err != nil {
		return err
	}
	product := object{
		"type": v["type"], "name": v["name"], "version": v["version"], "bom-ref": ref, "purl": v["purl"],
		"manufacturer": object{"name": v["manufacturer"], "contact": []any{object{"email": v["email"]}}},
		"licenses": []any{
			object{"license": object{"acknowledgement": "declared", "id": v["declaredLicense"]}},
			object{"license": object{"acknowledgement": "concluded", "id": v["license"]}},
		},
	}
	e.choose(declareProduct)
	if err := e.writeLeaf(e.path, product); err != nil {
		return err
	}
	if err := e.appendTo("/dependencies", object{"ref": ref, "dependsOn": v["dependsOn"]}); err != nil {
		return err
	}
	return e.recordScope(ref, str(v["coverage"]))
}

func verifiedProduct(before, after object, checks []any) bool {
	s := obj(obj(after["cra"])["structure"])
	return len(checks) == 2 && slices.Equal(checks, productChecks(before)) &&
		s["binding"] == "EXPLICIT" && s["subject"] == "/metadata/component" &&
		(s["dependencies"] == "DIRECT_DEPENDENCIES_DECLARED" || s["dependencies"] == "EXPLICITLY_NO_DEPENDENCIES")
}
