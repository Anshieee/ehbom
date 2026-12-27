package profile

import (
	"encoding/base64"
	"strings"
	"time"
)

// For each field start with an explicit gap. Observation-specific helpers
// replace it only where this document supports an actual declaration check.
func localDeclaration(doc *Document, id string, components int, strict bool) standardRule {
	rule := standardRule{ID: id, Status: ruleUnassessed, Basis: "DOCUMENT_DECLARATION", Evidence: []standardEvidence{}}
	if strings.HasPrefix(id, "2.") && components == 0 {
		rule.Basis = "COMPONENT_MAPPING_INCOMPLETE"
	}
	// A readable CDX document with no inventory (including no product)
	// supplies neither an identifiable component nor relationship evidence.
	// This is one document-level failure per rule, not a fabricated node.
	if doc.Format == "CycloneDX" && components == 0 && (id == "1.9" || id == "2.1") {
		item := standardEvidence{Code: "DECLARATION_MISSING_OR_INVALID", Status: ruleFailed, Provider: "empty-inventory"}
		if id == "2.1" {
			item.Component = "SBOM"
		}
		rule.Status = ruleFailed
		rule.add(item)
		return rule
	}
	if doc.Encoding == "JSON-LD" && id != "1.1" && id != "1.2" && id != "1.3" && id != "1.7" {
		rule.Basis = "SPDX_JSONLD_PARTIAL_MAPPING"
		return rule
	}
	switch id {
	case "1.6":
		if doc.Format == "SPDX" {
			rule.Basis = "SPDX_REVISION_NOT_EXPLICIT"
		}
	case "1.7":
		// Resolve the document's creation record, never an arbitrary package's date.
		when := text(obj(doc.Raw["metadata"]), "timestamp")
		if doc.Version == "SPDX-2.3" {
			when = text(obj(doc.Raw["creationInfo"]), "created")
		}
		if doc.Encoding == "JSON-LD" {
			graph := newBSISPDXGraph(arr(doc.Raw["@graph"]))
			for _, entry := range arr(doc.Raw["@graph"]) {
				node := obj(entry)
				if text(node, "type") == "SpdxDocument" {
					when = text(graph.nodes[text(node, "creationInfo")], "created")
					break
				}
			}
		}
		if _, err := time.Parse(time.RFC3339, when); err == nil {
			rule.Status = rulePassed
		} else {
			rule.Status = ruleFailed
		}
	case "1.8":
		rule.Status = ruleFailed
		if doc.Version == "SPDX-2.3" {
			comment := strings.TrimSpace(text(obj(doc.Raw["creationInfo"]), "comment"))
			if comment != "" && !booleanAttributes.MatchString(comment) {
				if cisaLifecycle.MatchString(comment) {
					rule.Status = rulePassed
				} else {
					rule.Status = ruleUnassessed
					rule.add(standardEvidence{Code: "CONTEXT_NEEDS_INTERPRETATION", Provider: "embedharbor", Actual: cisaBounded(comment)})
				}
			}
		}
	case "1.10":
		rule.Basis = "SIGNATURE_TRUST_REQUIRED"
		if doc.Format == "CycloneDX" {
			return cisaSignature(doc, rule, strict)
		}
	}
	return rule
}

var signatureSizes = map[string]int{"ES256": 64, "Ed25519": 64, "ES384": 96, "ES512": 132, "Ed448": 114}

func cisaSignature(doc *Document, rule standardRule, strict bool) standardRule {
	rule = cycloneSignature(doc, rule)
	if rule.Status == ruleFailed {
		return rule
	}
	outcome := func(code, status, path string) standardRule {
		rule.Status, rule.Basis = status, code
		rule.Evidence = []standardEvidence{{Code: code, Status: status, JSONPointer: path, Provider: "embedharbor"}}
		rule.AffectedCount = 1
		return rule
	}
	if _, present := doc.Raw["signature"]; !present && strict {
		return outcome("EMBEDDED_SIGNATURE_MISSING", ruleFailed, "/signature")
	}
	sig := obj(doc.Raw["signature"])
	if _, chain := sig["chain"]; chain {
		return rule
	}
	if _, signers := sig["signers"]; signers {
		return rule
	}
	n := signatureSizes[text(sig, "algorithm")]
	if n == 0 {
		return rule
	}
	value := text(sig, "value")
	enc := base64.RawURLEncoding.Strict()
	if len(value) == enc.EncodedLen(n) {
		if decoded, err := enc.DecodeString(value); err == nil && len(decoded) == n && enc.EncodeToString(decoded) == value {
			return outcome("SIGNATURE_ENCODING_VALID", rulePassed, "/signature/value")
		}
	}
	return outcome("INVALID_SIGNATURE_ENCODING", ruleFailed, "/signature/value")
}
