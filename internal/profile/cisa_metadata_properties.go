package profile

import (
	"regexp"
	"slices"
	"strings"
)

// Attribute names can carry an organization-specific namespace. Only match
// complete field names within the original metadata or component object.
func cisaLocalPropertyName(name string) string {
	name = name[strings.LastIndexByte(name, ':')+1:]
	return strings.Join(strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return r == '-' || r == '_' || r == ' '
	}), "-")
}

type cisaProperty struct{ value, pointer string }

func cisaProperties(owner Object, path string, names ...string) []cisaProperty {
	var properties []cisaProperty
	for i, raw := range arr(owner["properties"]) {
		property := obj(raw)
		value := strings.TrimSpace(text(property, "value"))
		if value != "" && slices.Contains(names, cisaLocalPropertyName(text(property, "name"))) {
			properties = append(properties, cisaProperty{value, cisaPointer(bsiIndex(path+"/properties", i) + "/value")})
		}
	}
	return properties
}

const phaseName = `(before[- ](the )?build|pre[- ]?build|during[- ](the )?build|build([- ]time)?|post[- ]?build|after[- ](the )?build|design|operations|discovery|decommission|source|analy[sz]ed)`

var declaredGenerationPhase = regexp.MustCompile(`(?i)^` + phaseName + `\.?$`)
var booleanAttributes = regexp.MustCompile(`(?i)^([\w.:-]+\s*:\s*(true|false)\s*;?\s*)+$`)
var describedGenerationPhase = regexp.MustCompile(`(?i)^` + phaseName + `, (the |this )?(sbom|((software|component|dependency) )?inventory) (is|was) (generated|assembled|derived|collected|built|created|obtained) (from|using|with) [\pL\pN][\pL\pN /_+-]{0,150}\.?$`)
var namedUnversionedTool = regexp.MustCompile(`(?i)^(the )?(tool|generator|script) is (an? )?unversioned( [a-z-]+){0,3}$`)
var toolVersionUnavailable = regexp.MustCompile(`(?i)^(no (tool |generator )?version( identifier)? is available|(the )?(tool |generator )?version( identifier)? is (unknown|unavailable))( to (the )?(sbom )?author)?$`)

func unversionedToolDisclosure(value string) bool {
	// An optional factual description may precede the explicit declaration.
	// Reject appended qualifications and statements about other subjects.
	parts := strings.Split(strings.TrimSuffix(value, "."), ". ")
	if len(parts) == 2 && namedUnversionedTool.MatchString(parts[0]) {
		parts = parts[1:]
	}
	return len(parts) == 1 && (strings.EqualFold(parts[0], "unknown") || toolVersionUnavailable.MatchString(parts[0]))
}

func singleUnversionedTool(metadata Object) bool {
	tools := arr(metadata["tools"])
	if grouped := obj(metadata["tools"]); grouped != nil {
		components, services := arr(grouped["components"]), arr(grouped["services"])
		if len(components) == 0 {
			tools = services
		} else if len(services) == 0 {
			tools = components
		} else {
			return false
		}
	}
	return len(tools) == 1 && strings.TrimSpace(text(obj(tools[0]), "name")) != "" && strings.TrimSpace(text(obj(tools[0]), "version")) == ""
}

func assessMetadataProperty(rule standardRule, metadata Object) standardRule {
	if rule.Status == rulePassed {
		return rule
	}
	var properties []cisaProperty
	var code string
	var known func(string) bool
	switch rule.ID {
	case "1.8":
		properties = cisaProperties(metadata, "/metadata", "generation-context", "sbom-generation-context", "sbom-lifecycle-phase")
		code = "GENERATION_PHASE_DECLARED"
		known = func(value string) bool {
			return declaredGenerationPhase.MatchString(value) || describedGenerationPhase.MatchString(value)
		}
	case "1.5":
		properties = cisaProperties(metadata, "/metadata", "tool-version", "generator-version", "sbom-generator-version", "sbom-tool-version")
		code = "TOOL_VERSION_UNKNOWN_DISCLOSED"
		known = func(value string) bool { return singleUnversionedTool(metadata) && unversionedToolDisclosure(value) }
	default:
		return rule
	}
	if len(properties) == 0 {
		return rule
	}
	result := standardRule{ID: rule.ID, Basis: "DOCUMENT_DECLARATION", Status: ruleUnassessed}
	for _, p := range properties {
		item := standardEvidence{Status: ruleUnassessed, Code: "METADATA_DECLARATION_NEEDS_REVIEW", JSONPointer: p.pointer, Provider: "embedharbor"}
		if len(properties) == 1 && known(p.value) {
			item.Status, item.Code, result.Status = rulePassed, code, rulePassed
		}
		result.add(item)
	}
	return result
}

func (result *standardValidation) metadataRule(native standardRule) standardRule {
	var source *declarationOwner
	for index := range result.Declarations.Owners {
		candidate := &result.Declarations.Owners[index]
		if _, document := candidate.Fields["1.1"]; document {
			if source != nil {
				return standardRule{ID: native.ID, Status: ruleUnassessed, Basis: "MULTIPLE_DOCUMENTS", Evidence: []standardEvidence{}}
			}
			source = candidate
		}
	}
	if source == nil {
		return native
	}
	field := source.Fields[native.ID]
	if native.ID == "1.5" {
		return source.toolVersions(native)
	}
	status, code, pointer := rulePassed, "METADATA_DECLARED", field.ValuePointer
	if !field.Present {
		pointer = source.Owner
		switch native.ID {
		case "1.4":
			status, code = ruleUnassessed, "TOOL_USE_NOT_ESTABLISHED"
		case "1.6":
			status, code = ruleUnassessed, "REVISION_NOT_EXPLICIT"
		case "1.8":
			if native.Status == ruleUnassessed && native.Basis != "SPDX_JSONLD_PARTIAL_MAPPING" || native.Status == rulePassed && result.Format == "SPDX" {
				return native
			}
			status, code = ruleFailed, "GENERATION_PHASE_MISSING"
		default:
			status, code = ruleFailed, "DECLARATION_MISSING_OR_INVALID"
		}
	} else if native.ID == "1.7" && native.Status != rulePassed {
		return native
	}
	rule := standardRule{ID: native.ID, Status: status, Basis: "DOCUMENT_DECLARATION"}
	rule.add(standardEvidence{Code: code, Status: status, JSONPointer: cisaPointer(pointer), Provider: "embedharbor"})
	return rule
}

func (owner declarationOwner) toolVersions(native standardRule) standardRule {
	field := owner.Fields["1.5"]
	if len(owner.tools) == 0 {
		return standardRule{ID: native.ID, Status: ruleUnassessed, Basis: "TOOL_USE_NOT_ESTABLISHED", Evidence: []standardEvidence{}}
	}
	if len(owner.tools) == 1 && field.Marker == "" && native.Status == rulePassed && len(native.Evidence) == 1 && native.Evidence[0].Code == "TOOL_VERSION_UNKNOWN_DISCLOSED" {
		return native
	}
	rule := standardRule{ID: native.ID, Status: rulePassed, Basis: "DOCUMENT_DECLARATION"}
	var positives []standardEvidence
	for _, tool := range owner.tools {
		item := standardEvidence{Provider: "embedharbor", Code: "TOOL_VERSION_DECLARED", Status: rulePassed, JSONPointer: cisaPointer(tool.version)}
		if tool.version == "" {
			if len(owner.tools) == 1 && field.Marker == disclosureUnknown {
				item.Code, item.JSONPointer = "TOOL_VERSION_UNKNOWN_DISCLOSED", field.MarkerPointer
			} else {
				item.Code, item.Status, item.JSONPointer = "TOOL_VERSION_MISSING", ruleFailed, cisaPointer(tool.pointer)
				rule.Status = ruleFailed
				rule.add(item)
				continue
			}
		}
		rule.AffectedCount++
		if len(positives) < 100 {
			positives = append(positives, item)
		}
	}
	rule.Evidence = append(rule.Evidence, positives[:min(100-len(rule.Evidence), len(positives))]...)
	return rule
}
