package repair

import (
	"strings"

	"github.com/package-url/packageurl-go"
)

// Check every package identifier on the selected component. SPDX stores
// PURLs in an array, so relying on the first entry could hide a conflict.
func matchesPackageVersion(owner object, version string) bool {
	urls := []string{}
	for _, key := range []string{"purl", "software_packageUrl"} {
		if v, ok := owner[key]; ok {
			urls = append(urls, str(v))
		}
	}
	for _, raw := range arr(owner["externalRefs"]) {
		if strings.EqualFold(str(obj(raw)["referenceType"]), "purl") {
			urls = append(urls, str(obj(raw)["referenceLocator"]))
		}
	}
	for _, raw := range arr(owner["externalIdentifier"]) {
		if obj(raw)["externalIdentifierType"] == "packageUrl" {
			urls = append(urls, str(obj(raw)["identifier"]))
		}
	}
	for _, s := range urls {
		id, err := packageurl.FromString(s)
		if err != nil || id.Version != "" && id.Version != version {
			return false
		}
	}
	return true
}

// An explicit editor request has no finding, so it cannot contribute to a
// repaired-rule count. Only a known tool's existing leaf may be replaced.
func (e *editor) editGenerator(v object) error {
	p, k := parent(e.path)
	raw, _ := get(e.doc, p)
	tool := obj(raw)
	if !keys(v, "previous", "replacement", "confirmedEdit") || v["confirmedEdit"] != true ||
		!name(str(tool["name"])) || !version(str(tool["version"])) || tool[k] != v["previous"] {
		return errFacts
	}
	s := str(v["replacement"])
	if k == "name" && !name(s) || k == "version" && !version(s) {
		return errFacts
	}
	return e.scalar("EDIT_GENERATOR", s)
}

// Only a version conflict identified by the evaluator can enter this route.
// The evidence selects a precise release, preserving every PURL qualifier,
// subpath, and the original package identity.
func (e *editor) reconcile(v object) error {
	if !keys(v, "previousVersion", "purl", "version") || !version(str(v["previousVersion"])) ||
		e.owner["version"] != v["previousVersion"] || !version(str(v["version"])) ||
		!validText(v["purl"], 512) || e.owner["purl"] != v["purl"] {
		return errFacts
	}
	id, err := packageurl.FromString(str(v["purl"]))
	if err != nil || !strings.EqualFold(id.Name, str(e.owner["name"])) || id.Version != v["version"] {
		return errFacts
	}
	return e.scalar("RECONCILE_COMPONENT_VERSION", str(v["version"]))
}

func conflictStatus(a object, profile, pointer string) string {
	base, field := parent(pointer)
	if field != "version" || base == "" {
		return ""
	}
	report := obj(a[profile])
	items, ok := report["versionConsistency"].([]any)
	if profile == "cra" {
		items, ok = report["recommendations"].([]any)
		if report["recommendationsAssessed"] != true {
			return ""
		}
	} else if report["versionConsistencyComplete"] != true {
		return ""
	}
	if !ok {
		return ""
	}
	status := "CLEAR"
	for _, raw := range items {
		v := obj(raw)
		if profile == "cra" {
			if v["ruleId"] == "RECOMMENDATIONS_PARTIAL" {
				return ""
			}
			v = obj(v["versionConsistency"])
			if v == nil {
				continue
			}
		}
		if v["versionPointer"] == pointer || v["purlPointer"] == base+"/purl" {
			if v["versionPointer"] != pointer || v["purlPointer"] != base+"/purl" || v["code"] != "VERSION_CONFLICT" || status != "CLEAR" {
				return ""
			}
			status = "CONFLICT"
		}
	}
	return status
}

// CRA recommendations are advisory metadata. Keep their identities distinct
// from the five CRA rules. The observations may be representative samples,
// so compare only the named component, and never claim document-wide closure.
func metadataIssue(a object, method, target string) string {
	if method != "ENTER_COMPONENT_IDENTIFIER" && method != "ENTER_COMPONENT_VERSION" {
		return ""
	}
	report := obj(a["cra"])
	items, ok := report["recommendations"].([]any)
	if !ok || report["recommendationsAssessed"] != true {
		return ""
	}
	base, _ := parent(target)
	if base == "" {
		return ""
	}
	pending := "CLEAR"
	for _, raw := range items {
		rec := obj(raw)
		code, p := str(rec["ruleId"]), str(rec["jsonPointer"])
		if code == "RECOMMENDATIONS_PARTIAL" {
			return ""
		}
		if p != base && p != target {
			continue
		}
		if method == "ENTER_COMPONENT_IDENTIFIER" && (code == "IDENTIFIER_NOT_DECLARED" || code == "INVALID_PURL") ||
			method == "ENTER_COMPONENT_VERSION" && (code == "VERSION_NOT_DECLARED" || code == "PLACEHOLDER_VERSION") {
			pending = code
		}
	}
	return pending
}
