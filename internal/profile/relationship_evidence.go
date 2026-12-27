package profile

import (
	"slices"
	"strings"
)

type relationshipReport struct {
	Total  int                `json:"total"`
	Owners []*relationshipSet `json:"owners"`
	local  *standardRule
}

type relationshipSet struct {
	Owner      string             `json:"owner"`
	Named      bool               `json:"named"`
	Versioned  bool               `json:"versioned"`
	Identifier bool               `json:"identifier"`
	Count      int                `json:"count"`
	Records    []relationshipFact `json:"records"`
	local      *standardRule
	direct     bool
	empty      bool
}

type relationshipFact struct {
	Kind    string `json:"kind"`
	Pointer string `json:"pointer"`
	Target  string `json:"target,omitempty"`
	State   string `json:"state"`
}

func (input *evidenceSet) relationships() relationshipReport {
	if input.relations == nil {
		observed := collectRelationships(input.doc)
		input.relations = &observed
	}
	return *input.relations
}

func (owner *relationshipSet) add(kind, pointer, target, state string) {
	if owner == nil {
		return
	}
	owner.Count++
	if owner.Records != nil && len(owner.Records) < 16 && cisaPointer(pointer) != "" && len(target) <= 512 {
		owner.Records = append(owner.Records, relationshipFact{kind, pointer, target, state})
	}
	if kind != "DIRECT" && kind != "CONTAINS" {
		return
	}
	status := rulePassed
	switch state {
	case "RESOLVED":
		owner.direct = owner.direct || kind == "DIRECT"
	case "EMPTY":
		owner.empty = owner.empty || kind == "DIRECT"
	case "AMBIGUOUS_OR_SELF":
		status = ruleFailed
	default:
		status = ruleUnassessed
	}
	code := kind + "_" + state
	if owner.direct && owner.empty {
		status, code = ruleFailed, "CONFLICTING_DEPENDENCY_DECLARATION"
	}
	if status == ruleFailed || status == ruleUnassessed && owner.local.Status != ruleFailed {
		owner.local.Status = status
	}
	if status != rulePassed {
		owner.local.add(standardEvidence{Code: code, JSONPointer: cisaPointer(pointer), Status: status, Provider: "embedharbor"})
	} else if owner.local.Basis == "NO_MAPPED_RELATIONSHIPS" {
		owner.local.Basis = "LOCAL_RELATIONSHIPS"
	}
}

func collectRelationships(doc *Document) relationshipReport {
	report := relationshipReport{Owners: []*relationshipSet{}, local: &standardRule{ID: "1.9", Status: rulePassed, Basis: "NO_MAPPED_RELATIONSHIPS", Evidence: []standardEvidence{}}}
	positions := map[string]string{}
	byRef := map[string]*relationshipSet{}
	byPath := map[string]*relationshipSet{}
	visitStandardComponents(doc, func(component Object, location string) {
		ref, version := doc.Ref(component), doc.VersionOf(component)
		identifier := false
		if doc.Encoding == "JSON-LD" {
			ref, version = text(component, "spdxId"), text(component, "software_packageVersion")
			identifier = spdxExternalIdentifier(component)
		} else if coordinate := doc.PURL(component); coordinate != "" {
			identifier = bsiPURL(coordinate)
		}
		report.Total++
		owner := &relationshipSet{Owner: location, Named: bsiDeclared(text(component, "name")), Versioned: bsiDeclared(version), Identifier: identifier, local: report.local}
		byPath[location] = owner
		if len(report.Owners) < 32 && cisaPointer(location) != "" {
			owner.Records = []relationshipFact{}
			report.Owners = append(report.Owners, owner)
		}
		if ref == "" {
			return
		}
		if _, found := positions[ref]; found {
			positions[ref], byRef[ref] = "", nil
		} else {
			positions[ref], byRef[ref] = location, owner
		}
	})
	link := func(from, to, kind, pointer string) {
		owner := byRef[from]
		if owner == nil {
			return
		}
		if doc.Format == "SPDX" {
			switch {
			case to == "NONE" || spdxBSISpecial(to, "NoneElement"):
				owner.add(kind, pointer, "", "EMPTY")
				return
			case to == "NOASSERTION" || spdxBSISpecial(to, "NoAssertionElement"):
				owner.add(kind, pointer, "", "UNKNOWN")
				return
			}
		}
		target, exists := positions[to]
		switch {
		case !exists:
			owner.add(kind, pointer, "", "NOT_LOCAL_PACKAGE")
		case target == "" || target == owner.Owner:
			owner.add(kind, pointer, "", "AMBIGUOUS_OR_SELF")
		default:
			owner.add(kind, pointer, target, "RESOLVED")
		}
	}
	if doc.Format == "CycloneDX" {
		visitComponents(doc, func(component Object, location string) {
			owner := byPath[location]
			for index := range arr(component["components"]) {
				child := bsiIndex(location+"/components", index)
				owner.add("CONTAINS", child, child, "RESOLVED")
			}
		})
		for index, raw := range arr(doc.Raw["dependencies"]) {
			entry := obj(raw)
			targets, declared := entry["dependsOn"].([]any)
			if !declared {
				continue
			}
			ref := text(entry, "ref")
			pointer := bsiIndex("/dependencies", index)
			if len(targets) == 0 {
				byRef[ref].add("DIRECT", pointer, "", "EMPTY")
			}
			for position, target := range targets {
				link(ref, str(target), "DIRECT", bsiIndex(pointer+"/dependsOn", position))
			}
		}
		for index, raw := range arr(doc.Raw["compositions"]) {
			entry := obj(raw)
			for _, key := range []string{"assemblies", "dependencies"} {
				for position, target := range arr(entry[key]) {
					ref := str(target)
					if obj(target) != nil {
						ref = text(obj(target), "ref")
					}
					pointer := bsiIndex(bsiIndex("/compositions", index)+"/"+key, position)
					byRef[ref].add(strings.ToUpper(key), pointer, "", relationshipScope(text(entry, "aggregate")))
				}
			}
		}
	} else if doc.Encoding == "JSON-LD" {
		for index, raw := range arr(doc.Raw["@graph"]) {
			entry := obj(raw)
			if !slices.Contains([]string{"Relationship", "LifecycleScopedRelationship"}, text(entry, "type")) {
				continue
			}
			kind := "DIRECT"
			switch text(entry, "relationshipType") {
			case "contains":
				kind = "CONTAINS"
			case "dependsOn", "hasStaticLink", "hasDynamicLink", "hasOptionalDependency", "hasProvidedDependency":
			default:
				continue
			}
			from := craSpdx3Ref(entry["from"])
			pointer := bsiIndex("/@graph", index)
			for position, target := range arr(entry["to"]) {
				link(from, craSpdx3Ref(target), kind, bsiIndex(pointer+"/to", position))
			}
			if scope := text(entry, "completeness"); scope != "" {
				byRef[from].add("SCOPE_"+kind, pointer+"/completeness", "", relationshipScope(scope))
			}
		}
	} else {
		for index, raw := range arr(doc.Raw["relationships"]) {
			entry := obj(raw)
			from, to := text(entry, "spdxElementId"), text(entry, "relatedSpdxElement")
			pointer := bsiIndex("/relationships", index)
			kind := text(entry, "relationshipType")
			switch {
			case slices.Contains([]string{"DEPENDS_ON", "STATIC_LINK", "DYNAMIC_LINK"}, kind):
				link(from, to, "DIRECT", pointer+"/relatedSpdxElement")
			case kind == "DEPENDENCY_OF" || strings.HasSuffix(kind, "_DEPENDENCY_OF"):
				link(to, from, "DIRECT", pointer+"/spdxElementId")
			case kind == "CONTAINS":
				link(from, to, "CONTAINS", pointer+"/relatedSpdxElement")
			case kind == "CONTAINED_BY":
				link(to, from, "CONTAINS", pointer+"/spdxElementId")
			}
		}
	}
	return report
}

func relationshipScope(value string) string {
	switch value {
	case "complete", "incomplete", "unknown":
		return strings.ToUpper(value)
	case "noAssertion":
		return "UNKNOWN"
	default:
		return "OTHER"
	}
}

func relationshipRule(report relationshipReport, native standardRule) standardRule {
	if report.Total == 0 {
		return native
	}
	rule := *report.local
	if rule.Basis == "NO_MAPPED_RELATIONSHIPS" && rule.AffectedCount == 0 {
		rule.Status = ruleUnassessed
		rule.add(standardEvidence{Code: "NO_MAPPED_RELATIONSHIPS", Status: ruleUnassessed, Provider: "embedharbor"})
	} else {
		rule.Basis = "LOCAL_RELATIONSHIPS"
	}
	return rule
}
