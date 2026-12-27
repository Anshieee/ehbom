package profile

import (
	"strings"

	purl "github.com/package-url/packageurl-go"
)

// A version element is about one component. The provider's short display ID may
// collide and does not identify a version expressed only in a package URL.
func assessComponentVersions(doc *Document) standardRule {
	return scopedComponentRule(doc, "2.2", func(component Object, path string, record func(standardEvidence)) {
		item := componentVersionEvidence(doc, component, path)
		if doc.Format == "CycloneDX" {
			item = versionPropertyEvidence(component, path, item)
		}
		record(item)
	})
}

func scopedComponentRule(doc *Document, id string, visit func(Object, string, func(standardEvidence))) standardRule {
	rule := standardRule{ID: id, Status: "NOT_APPLICABLE", Basis: "DOCUMENT_DECLARATION", Evidence: []standardEvidence{}}
	var positives []standardEvidence
	visitStandardComponents(doc, func(component Object, path string) {
		visit(component, path, func(item standardEvidence) {
			item.Component = cisaBounded(text(component, "name"))
			item.Provider = "embedharbor"
			if item.Status == rulePassed || item.Status == "NOT_APPLICABLE" {
				if item.Status == rulePassed && rule.Status == "NOT_APPLICABLE" {
					rule.Status = rulePassed
				}
				rule.AffectedCount++
				if len(positives) < 100 {
					positives = append(positives, item)
				}
				return
			}
			if rule.Status != ruleFailed {
				rule.Status = item.Status
			}
			rule.add(item)
		})
	})
	// Retain actionable evidence before positive observations within the report limit.
	room := 100 - len(rule.Evidence)
	rule.Evidence = append(rule.Evidence, positives[:min(room, len(positives))]...)
	return rule
}

func visitStandardComponents(doc *Document, visit func(Object, string)) {
	if doc.Encoding != "JSON-LD" {
		visitComponents(doc, visit)
		return
	}
	for index, raw := range arr(doc.Raw["@graph"]) {
		component := obj(raw)
		if text(component, "type") == "software_Package" {
			visit(component, bsiIndex("/@graph", index))
		}
	}
}

func componentVersionEvidence(doc *Document, component Object, path string) standardEvidence {
	field := "version"
	if doc.Format == "SPDX" {
		field = "versionInfo"
	}
	if doc.Encoding == "JSON-LD" {
		field = "software_packageVersion"
	}
	version := strings.TrimSpace(text(component, field))
	pointer := path
	if _, present := component[field]; present {
		pointer = path + "/" + field
	}
	item := standardEvidence{Status: ruleFailed, Code: "DECLARATION_MISSING_OR_INVALID", JSONPointer: cisaPointer(pointer)}
	if version != "" {
		item.Status, item.Code, item.Actual = rulePassed, "VERSION_DECLARED", cisaBounded(version)
		if cisaUnknown(version) {
			item.Status, item.Code = ruleUnassessed, "VALUE_EXPLICITLY_UNKNOWN"
		}
		return item
	}
	// Only a uniquely declared concrete version can supply the missing element.
	var selected string
	ambiguous := false
	consider := func(raw, pointer string) {
		parsed, err := purl.FromString(raw)
		if err != nil || parsed.Version == "" || !plausiblePackageOwner(component, parsed) {
			return
		}
		v := parsed.Version
		if cisaUnknown(v) || strings.EqualFold(v, "latest") || strings.ContainsAny(v, "*^~<>=|") {
			return
		}
		if selected != "" && v != selected {
			ambiguous = true
			return
		}
		selected = v
		item.Status, item.Code = rulePassed, "VERSION_FROM_PURL"
		item.Actual, item.JSONPointer = cisaBounded(v), cisaPointer(pointer)
	}
	if doc.Format == "CycloneDX" {
		consider(text(component, "purl"), path+"/purl")
	} else if doc.Encoding == "JSON-LD" {
		for index, entry := range arr(component["externalIdentifier"]) {
			if ref := obj(entry); text(ref, "externalIdentifierType") == "packageUrl" {
				consider(text(ref, "identifier"), bsiIndex(path+"/externalIdentifier", index)+"/identifier")
			}
		}
	} else {
		for i, entry := range arr(component["externalRefs"]) {
			ref := obj(entry)
			if text(ref, "referenceType") == "purl" {
				consider(text(ref, "referenceLocator"), bsiIndex(path+"/externalRefs", i)+"/referenceLocator")
			}
		}
	}
	if ambiguous {
		item.Status, item.Code, item.Actual, item.JSONPointer = ruleUnassessed, "PURL_VERSIONS_AMBIGUOUS", "", cisaPointer(path)
	}
	if item.Status == ruleFailed {
		if disclosure, ok := localAlternative(doc, component, path, "2.2"); ok {
			return disclosure
		}
	}
	return item
}
