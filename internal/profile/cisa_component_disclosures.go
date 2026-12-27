package profile

import (
	"regexp"
	"strings"
)

const digestField = `(executable |artifact )?(digest|hash)( value)?`
const versionField = `(component |release )?version( identifier)?`

var otherVersionOwner = regexp.MustCompile(`(?i)^(the )?((value (in|of) (the )?)?(component )?version( field)?) (is|contains|records|specifies|identifies) (the )?((product|build|sbom) )*(compiler|generator|toolchain|build tool)('s)? (version|release)\.?$`)
var versionNotAssigned = regexp.MustCompile(`(?i)^((the )?(producer|upstream|maintainer) (does not|did not|doesn't) (provide|assign|publish|use) (releases? )?(a |any )?versions?( identifiers?)?|this component is unversioned)$`)
var artifactUnavailable = regexp.MustCompile(`(?i)^(` + author + ` ((has|had) only (a |the )?(source (listing|code)|manifest) and )?(cannot access|does not (have|possess)|lacks access to) (the |this )?(target |component )?executable( artifact)?|(the |this )?(executable|binary)( artifact)? is unavailable( to ` + author + `)?)$`)

func unknownFieldStatement(field string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)^((the |its |this component[’']s )?` + field + ` is unknown( to ` + author + `)?|` + author + ` (reports|declares|records) (the |its )?` + field + ` as unknown)$`)
}

var unknownVersion = unknownFieldStatement(versionField)
var unknownDigest = unknownFieldStatement(digestField)

// The author's stated exception and the field disposition must refer to the
// same component. One sentence alone can otherwise leave the fact ambiguous.
func declaredAlternative(value string, condition, disposition *regexp.Regexp) bool {
	parts := strings.Split(strings.TrimSuffix(strings.TrimSpace(value), "."), ". ")
	if len(parts) != 2 {
		return false
	}
	return condition.MatchString(parts[0]) && disposition.MatchString(parts[1]) ||
		disposition.MatchString(parts[0]) && condition.MatchString(parts[1])
}

func versionPropertyEvidence(component Object, path string, declared standardEvidence) standardEvidence {
	properties := cisaProperties(component, path, "version", "component-version", "release-version")
	if len(properties) == 0 {
		return declared
	}
	if len(properties) == 1 {
		p := properties[0]
		if otherVersionOwner.MatchString(p.value) {
			// A separate, versioned package identifier can still identify the component.
			if declared.Code == "VERSION_FROM_PURL" {
				return declared
			}
			return standardEvidence{Status: ruleFailed, Code: "VERSION_DESCRIBES_OTHER_SUBJECT", JSONPointer: p.pointer}
		}
		if declared.Status != rulePassed && declaredAlternative(p.value, versionNotAssigned, unknownVersion) {
			return standardEvidence{Status: rulePassed, Code: "UNASSIGNED_VERSION_DISCLOSED", JSONPointer: p.pointer}
		}
	}
	if declared.Status == ruleFailed {
		return standardEvidence{Status: ruleUnassessed, Code: "COMPONENT_DECLARATION_NEEDS_REVIEW", JSONPointer: properties[0].pointer}
	}
	return declared
}

func digestDisclosure(component Object, path string) (standardEvidence, bool) {
	properties := cisaProperties(component, path, "component-executable-digest", "executable-digest", "component-executable-hash", "executable-hash")
	if len(properties) == 0 {
		return standardEvidence{}, false
	}
	p := properties[0]
	if len(properties) == 1 && declaredAlternative(p.value, artifactUnavailable, unknownDigest) {
		return standardEvidence{Status: rulePassed, Code: "UNAVAILABLE_ARTIFACT_DISCLOSED", JSONPointer: p.pointer}, true
	}
	return standardEvidence{Status: ruleUnassessed, Code: "COMPONENT_DECLARATION_NEEDS_REVIEW", JSONPointer: p.pointer}, true
}
