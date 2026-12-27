package profile

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"strings"

	"github.com/github/go-spdx/v2/spdxexp"
)

const CISA2026Profile = "cisa-2026-minimum-elements"

type standardEvidence struct {
	Field       string `json:"field,omitempty"`
	Disclosure  string `json:"disclosure,omitempty"`
	Status      string `json:"status,omitempty"`
	Component   string `json:"component,omitempty"`
	Actual      string `json:"actual,omitempty"`
	JSONPointer string `json:"jsonPointer,omitempty"`
	Code        string `json:"code"`
	Provider    string `json:"provider"`
}

type standardRule struct {
	ID            string             `json:"providerRuleId"`
	Status        string             `json:"status"`
	Basis         string             `json:"basis"`
	AffectedCount int                `json:"affectedCount"`
	Evidence      []standardEvidence `json:"evidence"`
}

type standardValidation struct {
	Declarations       declarationReport  `json:"declarations"`
	ProfileID          string             `json:"profileId"`
	Format             string             `json:"format"`
	Version            string             `json:"version"`
	Encoding           string             `json:"encoding"`
	Coverage           string             `json:"coverage"`
	Rules              []standardRule     `json:"rules"`
	Disclosures        []standardEvidence `json:"disclosures,omitempty"`
	VersionConsistency *ObservationResult `json:"versionConsistency,omitempty"`
}

var cisaRuleIDs = []string{
	"1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.9", "1.10",
	"2.1", "2.2", "2.3", "2.4", "2.5", "2.6", "2.7",
}

const rulePassed = "PASSED"
const ruleFailed = "FAILED"
const ruleUnassessed = "NOT_ASSESSED"

// Directly evaluate declarations. No score, remote provider or tool execution
// is used to infer the result of a document or practice check.
func cisaObservations(input *evidenceSet, strict bool) *standardValidation {
	doc := input.doc
	isCDX, spdx23, jsonLD := doc.Format == "CycloneDX", doc.Version == "SPDX-2.3", doc.Encoding == "JSON-LD"
	result := standardValidation{ProfileID: CISA2026Profile, Format: doc.Format, Version: strings.TrimPrefix(doc.Version, "SPDX-"), Encoding: doc.Encoding, Coverage: "DOCUMENT"}
	if jsonLD {
		result.Coverage = "PARTIAL"
	}
	result.collectDeclarations(doc)
	result.Declarations.Relationships = input.relationships()
	components := 0
	visitStandardComponents(doc, func(Object, string) { components++ })
	var graph bsiSPDXGraph
	if jsonLD {
		graph = newBSISPDXGraph(arr(doc.Raw["@graph"]))
	}
	for _, id := range cisaRuleIDs {
		rule := localDeclaration(doc, id, components, strict)
		if id == "2.2" && components > 0 {
			rule = assessComponentVersions(doc)
		}
		if !isCDX && components > 0 && strings.HasPrefix(id, "2.") && id != "2.2" {
			rule = assessSPDXComponents(doc, graph, id)
		}
		if isCDX && components > 0 && (id == "2.5" || id == "2.6") {
			rule = assessCycloneDXHashes(doc, id)
		}
		if isCDX && (id == "1.8" || id == "1.5") {
			rule = assessMetadataProperty(rule, obj(doc.Raw["metadata"]))
		}
		if strings.HasPrefix(id, "1.") && id != "1.9" && id != "1.10" {
			if spdx23 && id == "1.8" && booleanAttributes.MatchString(strings.TrimSpace(text(obj(doc.Raw["creationInfo"]), "comment"))) {
				rule.Status = ruleFailed
			}
			rule = result.metadataRule(rule)
		}
		if isCDX && components > 0 {
			switch id {
			case "2.1":
				rule = assessCycloneDXIdentity(doc, id, cisaComponentName)
			case "2.3":
				rule = assessCycloneDXIdentity(doc, id, cisaComponentIdentifier)
			case "2.4":
				rule = assessCycloneDXIdentity(doc, id, cisaProducer)
			case "2.7":
				rule = assessCycloneDXLicenses(doc)
			}
		}
		if id == "1.9" {
			rule = relationshipRule(result.Declarations.Relationships, rule)
		}
		if id == "1.9" && !jsonLD {
			dependencies := input.dependencies()
			if !dependencies.Complete && rule.Status != ruleFailed {
				rule.Status = ruleUnassessed
				rule.Basis = "DEPENDENCY_EVIDENCE_INCOMPLETE"
			}
			for _, fact := range dependencies.Observations {
				rule.Status = ruleFailed
				rule.Basis = "REFERENCE_VALIDITY"
				rule.add(standardEvidence{Component: cisaBounded(fact.Reference), Code: fact.Code,
					JSONPointer: cisaPointer(fact.Path), Status: ruleFailed, Provider: "embedharbor"})
			}
			if dependencies.Complete && len(dependencies.Observations) == 0 && isCDX && components == 1 &&
				explicitDependencyFree(doc) {
				rule.Status, rule.Basis = "NOT_APPLICABLE", "DECLARED_NO_DEPENDENCIES"
				rule.Evidence, rule.AffectedCount = []standardEvidence{}, 0
				rule.add(standardEvidence{Code: "DECLARED_NO_DEPENDENCIES", JSONPointer: "/dependencies/0/dependsOn",
					Provider: "embedharbor"})
			}
		}
		result.Rules = append(result.Rules, rule)
	}
	if !jsonLD {
		identity := input.versions()
		consistency := ObservationResult{[]TechnicalObservation{}, identity.Complete}
		for _, observed := range identity.Observations {
			if observed.Code == versionConflict || observed.Code == versionUncertain {
				if len(consistency.Observations) == 100 {
					consistency.Complete = false
					break
				}
				consistency.add(observed)
			}
		}
		result.VersionConsistency = &consistency
		for index := range result.Rules {
			rule := &result.Rules[index]
			if rule.ID == "2.3" {
				mergeIdentity(rule, identity)
			}
		}
	}

	return &result
}

func cycloneSignature(doc *Document, rule standardRule) standardRule {
	signature := obj(doc.Raw["signature"])
	if signature == nil {
		return rule
	}
	item := standardEvidence{Provider: "embedharbor", Code: "SIGNATURE_DECLARED", Status: ruleUnassessed, JSONPointer: "/signature"}
	if text(signature, "algorithm") == "ES256" {
		value := text(signature, "value")
		if len(value) != base64.RawURLEncoding.EncodedLen(64) || !validES256Encoding(value) {
			item.Code, item.Status, item.JSONPointer = "INVALID_ES256_ENCODING", ruleFailed, "/signature/value"
			rule.Status, rule.Basis = ruleFailed, "SIGNATURE_ENCODING_INVALID"
		}
	}
	rule.Evidence, rule.AffectedCount = []standardEvidence{item}, 1
	return rule
}

func validES256Encoding(value string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(decoded) == 64
}

func assessLicenseValue(value string) (string, string, string) {
	if parsed, err := url.Parse(value); err == nil && (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Host != "" {
		return ruleUnassessed, "LICENSE_TERMS_NOT_VERIFIED", "embedharbor"
	}
	for _, part := range strings.Split(value, ";") {
		// Bound SPDX parser complexity. Provider descriptions and custom
		// terms may need review rather than an invented identifier.
		expression := strings.TrimSpace(part)
		if cisaUnknown(expression) || len(expression) > 256 || len(strings.Fields(expression)) > 15 {
			return ruleUnassessed, "LICENSE_TERMS_NOT_VERIFIED", "embedharbor"
		}
		if _, err := spdxexp.ExtractLicenses(expression); err != nil {
			if strings.Contains(expression, " AND ") || strings.Contains(expression, " OR ") || strings.Contains(expression, " WITH ") {
				return ruleFailed, "INVALID_LICENSE_EXPRESSION", "embedharbor"
			}
			return ruleUnassessed, "LICENSE_TERMS_NOT_VERIFIED", "embedharbor"
		}
	}
	return rulePassed, "LICENSE_DECLARED", "embedharbor"
}

var cisaLifecycle = regexp.MustCompile(`(?i)\b(before[- ]build|pre[- ]build|build[- ]time|during[- ]build|after[- ]build|post[- ]build|design|operations|discovery|decommission)\b`)
var cisaIntrinsicID = regexp.MustCompile(`(?i)^(swh:1:[a-z]{3}:[0-9a-f]{40}(;.*)?|gitoid:(blob|tree|commit|tag):(sha1:[0-9a-f]{40}|sha256:[0-9a-f]{64})|urn:uuid:[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12})$`)
var cisaWeakHash = regexp.MustCompile(`(?i)^(md[245]|sha[- ]?1|adler32)$`)

func cisaHashSize(algorithm string) int {
	// SHA-2 and SHA-3 output lengths in hex characters.
	switch strings.ToLower(strings.NewReplacer("-", "", " ", "", "_", "").Replace(algorithm)) {
	case "sha224", "sha3224", "sha512/224":
		return 56
	case "sha256", "sha3256", "sha512/256":
		return 64
	case "sha384", "sha3384":
		return 96
	case "sha512", "sha3512":
		return 128
	default:
		return 0
	}
}

func cisaUnknown(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "unknown", "noassertion", "no assertion", "none", "n/a", "unspecified", "withheld", "redacted":
		return true
	default:
		return false
	}
}

func cisaBounded(value string) string {
	runes := []rune(value)
	if len(runes) > 300 {
		return string(runes[:300])
	}
	return value
}

func cisaPointer(value string) string {
	if len(value) > 512 || !strings.HasPrefix(value, "/") {
		return ""
	}
	return value
}

func explicitDependencyFree(doc *Document) bool {
	ref := text(doc.Root, "bom-ref")
	nodes := arr(doc.Raw["dependencies"])
	if ref == "" || len(nodes) != 1 {
		return false
	}
	node := obj(nodes[0])
	dependsOn, explicit := node["dependsOn"].([]any)
	return text(node, "ref") == ref && explicit && len(dependsOn) == 0
}

func (rule *standardRule) add(evidence standardEvidence) {
	rule.AffectedCount++
	if len(rule.Evidence) < 100 {
		rule.Evidence = append(rule.Evidence, evidence)
	} else if evidence.Status == ruleFailed && evidence.JSONPointer != "" {
		for _, retained := range rule.Evidence {
			if retained.Status == ruleFailed && retained.JSONPointer != "" {
				return
			}
		}
		rule.Evidence[len(rule.Evidence)-1] = evidence
	}
}

func mergeIdentity(rule *standardRule, result ObservationResult) {
	type diagnostic struct{ code, pointer string }
	seen := make(map[diagnostic]bool)
	for _, item := range rule.Evidence {
		if item.Status == ruleFailed && item.JSONPointer != "" {
			seen[diagnostic{item.Code, item.JSONPointer}] = true
		}
	}
	for _, finding := range result.Observations {
		applies := finding.Code == "INVALID_PURL" || finding.Code == "INVALID_CPE"
		if !applies {
			continue
		}
		rule.Status = ruleFailed
		rule.Basis = "IDENTIFIER_SYNTAX"
		pointer := cisaPointer(finding.Path)
		if pointer != "" {
			key := diagnostic{finding.Code, pointer}
			if seen[key] {
				continue
			}
			seen[key] = true
		}
		rule.add(standardEvidence{Component: cisaBounded(finding.Component), Code: finding.Code,
			JSONPointer: pointer, Status: ruleFailed, Provider: "embedharbor"})
	}
	if !result.Complete && rule.Status != ruleFailed {
		rule.Status, rule.Basis = ruleUnassessed, "IDENTITY_EVIDENCE_INCOMPLETE"
	}
}
