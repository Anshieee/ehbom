package profile

import (
	"net/url"
	"strings"
)

func localAlternative(doc *Document, component Object, path, field string) (standardEvidence, bool) {
	owner := newDeclarationOwner(path, false)
	if doc.Format == "CycloneDX" {
		owner.properties(component)
	} else {
		owner.comment(component, path+"/comment")
	}
	declaration := owner.Fields[field]
	item := standardEvidence{Status: ruleUnassessed, Code: "COMPONENT_DECLARATION_NEEDS_REVIEW", JSONPointer: declaration.MarkerPointer}
	switch declaration.Marker {
	case disclosureUnknown:
		item.Code, item.Disclosure = "VALUE_EXPLICITLY_UNKNOWN", disclosureUnknown
		switch field {
		case "2.4":
			item.Status, item.Code = rulePassed, "UNKNOWN_PROVENANCE_DISCLOSED"
		case "2.7":
			item.Status, item.Code = rulePassed, "LICENSE_UNKNOWN_DISCLOSED"
		}
	case disclosureWithheld:
		item.Disclosure = disclosureWithheld
	default:
		return standardEvidence{}, false
	}
	return item, true
}

func assessSPDXComponents(doc *Document, graph bsiSPDXGraph, field string) standardRule {
	return scopedComponentRule(doc, field, func(component Object, path string, record func(standardEvidence)) {
		missing := func() {
			if alternative, ok := localAlternative(doc, component, path, field); ok {
				record(alternative)
				return
			}
			if field == "2.5" || field == "2.6" {
				record(standardEvidence{Status: ruleUnassessed, Code: "EXECUTABLE_SCOPE_UNKNOWN", JSONPointer: cisaPointer(path)})
				return
			}
			record(standardEvidence{Status: ruleFailed, Code: "DECLARATION_MISSING_OR_INVALID", JSONPointer: cisaPointer(path)})
		}
		switch field {
		case "2.1":
			record(cisaComponentName(component, path))
		case "2.3":
			if !spdxIdentifiers(component, path, record) {
				missing()
			}
		case "2.4":
			if !spdxProducers(component, path, graph, record) {
				missing()
			}
		case "2.5", "2.6":
			key, value := "checksums", "checksumValue"
			if doc.Encoding == "JSON-LD" {
				key, value = "verifiedUsing", "hashValue"
			}
			if len(arr(component[key])) == 0 {
				missing()
			}
			for index, raw := range arr(component[key]) {
				hash := obj(raw)
				location := bsiIndex(path+"/"+key, index)
				if key == "verifiedUsing" && text(hash, "type") != "Hash" {
					record(standardEvidence{Status: ruleUnassessed, Code: "UNMAPPED_VERIFICATION", JSONPointer: cisaPointer(location)})
					continue
				}
				item := cisaHashDeclaration(field, Object{"alg": hash["algorithm"], "content": hash[value]}, location)
				if field == "2.5" {
					item.JSONPointer = cisaPointer(location + "/" + value)
					if item.Status == rulePassed {
						item.Status, item.Code = ruleUnassessed, "EXECUTABLE_SCOPE_UNKNOWN"
					}
				} else {
					item.JSONPointer = cisaPointer(location + "/algorithm")
				}
				record(item)
			}
		case "2.7":
			if !spdxComponentLicenses(component, path, graph, record) {
				missing()
			}
		}
	})
}

func spdxContactIdentifier(kind string) bool {
	return kind == "email" || kind == "urlScheme"
}

func spdxIdentifiers(component Object, path string, record func(standardEvidence)) bool {
	key, kind, value := "externalRefs", "referenceType", "referenceLocator"
	if component["spdxId"] != nil {
		key, kind, value = "externalIdentifier", "externalIdentifierType", "identifier"
	}
	observed := false
	for index, raw := range arr(component[key]) {
		identifier := obj(raw)
		pointer := cisaPointer(bsiIndex(path+"/"+key, index) + "/" + value)
		literal := text(identifier, value)
		item := standardEvidence{Status: ruleUnassessed, Code: "IDENTIFIER_SCHEME_NOT_VERIFIED"}
		identifierType := text(identifier, kind)
		if spdxContactIdentifier(identifierType) {
			continue
		}
		switch identifierType {
		case "purl", "packageUrl":
			item = cisaComponentIdentifier(Object{"name": component["name"], "purl": literal}, path)
		case "cpe22Type", "cpe23Type", "cpe22", "cpe23":
			item = cisaComponentIdentifier(Object{"cpe": literal}, path)
		case "swid":
			if parsed, err := url.Parse(literal); err == nil && parsed.IsAbs() {
				item.Status, item.Code = rulePassed, "COMPONENT_IDENTIFIER_DECLARED"
			}
		default:
			if cisaIntrinsicID.MatchString(literal) {
				item.Status, item.Code = rulePassed, "COMPONENT_IDENTIFIER_DECLARED"
			}
		}
		item.JSONPointer = pointer
		record(item)
		observed = true
	}
	return observed
}

func spdxProducers(component Object, path string, graph bsiSPDXGraph, record func(standardEvidence)) bool {
	if kind, name, found := strings.Cut(text(component, "originator"), ":"); found && (kind == "Person" || kind == "Organization") && concreteCisaValue(name) {
		record(standardEvidence{Status: rulePassed, Code: "COMPONENT_PRODUCER_DECLARED", JSONPointer: cisaPointer(path + "/originator")})
		return true
	}
	refs := bsiSPDXRefs(component["originatedBy"])
	organizations := map[string]bool{}
	for index, ref := range refs {
		node := graph.nodes[ref]
		kind := text(node, "type")
		item := standardEvidence{Status: ruleUnassessed, Code: "PRODUCER_REFERENCE_UNRESOLVED", JSONPointer: cisaPointer(bsiIndex(path+"/originatedBy", index))}
		if (kind == "Organization" || kind == "Person" || kind == "Agent") && concreteCisaValue(text(node, "name")) {
			item.Status, item.Code = rulePassed, "COMPONENT_PRODUCER_DECLARED"
			if kind == "Organization" {
				organizations[strings.ToLower(strings.Join(strings.Fields(text(node, "name")), " "))] = true
			}
		}
		record(item)
	}
	if len(organizations) > 1 {
		record(standardEvidence{Status: ruleFailed, Code: "MULTIPLE_PRODUCER_ORGANIZATIONS", JSONPointer: cisaPointer(path + "/originatedBy")})
	}
	return len(refs) != 0
}

func spdxComponentLicenses(component Object, path string, graph bsiSPDXGraph, record func(standardEvidence)) bool {
	observed := false
	for _, key := range []string{"licenseDeclared", "licenseConcluded"} {
		if value := text(component, key); concreteCisaValue(value) {
			record(cisaLicenseEntry(value, path+"/"+key))
			observed = true
		}
	}
	for _, relation := range graph.outgoing[text(component, "spdxId")] {
		if kind := text(relation, "relationshipType"); kind != "hasDeclaredLicense" && kind != "hasConcludedLicense" {
			continue
		}
		for _, target := range bsiSPDXRefs(relation["to"]) {
			node := graph.nodes[target]
			if text(node, "type") == "simplelicensing_LicenseExpression" {
				record(cisaLicenseEntry(text(node, "simplelicensing_licenseExpression"), graph.positions[target]+"/simplelicensing_licenseExpression"))
			} else if text(node, "type") == "expandedlicensing_ListedLicense" && strings.HasPrefix(target, "https://spdx.org/licenses/") {
				record(cisaLicenseEntry(strings.TrimPrefix(target, "https://spdx.org/licenses/"), graph.positions[target]+"/spdxId"))
			} else if spdxBSISpecial(target, "NoAssertionElement") || spdxBSISpecial(target, "NoneElement") ||
				target == "https://spdx.org/rdf/3.0.1/terms/ExpandedLicensing/NoAssertionLicense" {
				continue
			} else {
				record(standardEvidence{Status: ruleUnassessed, Code: "LICENSE_TERMS_NOT_VERIFIED", JSONPointer: cisaPointer(path)})
			}
			observed = true
		}
	}
	return observed
}
