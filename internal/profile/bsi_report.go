package profile

import (
	"bytes"
	"encoding/xml"
	"regexp"
	"strconv"
	"strings"
)

const bsiSource = "https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03183/BSI-TR-03183-2_v2_1_0.pdf?__blob=publicationFile&v=6"
const formatRecommendation = "Regenerate the SBOM using SPDX 3.0.1 or later, or CycloneDX 1.6 or later."

var versionSyntax = regexp.MustCompile(`^[0-9]{1,6}([.][0-9]{1,6}){1,2}$`)

func belowMinimum(kind, version string) bool {
	if !versionSyntax.MatchString(version) {
		return false
	}
	limits := [3]int{1, 6, 0}
	if kind == "SPDX" {
		limits = [3]int{3, 0, 1}
	}
	parts := strings.Split(version, ".")
	for i, limit := range limits {
		n := 0
		if i < len(parts) {
			n, _ = strconv.Atoi(parts[i])
		}
		if n != limit {
			return n < limit
		}
	}
	return false
}

// Recognize only a bounded XML root for the admission response. Neither
// external entities nor the document contents are used for an assessment.
func xmlDeclaration(raw []byte) (string, string) {
	const cdx = "http://cyclonedx.org/schema/bom/"
	dec := xml.NewDecoder(bytes.NewReader(raw[:min(8192, len(raw))]))
	for {
		t, err := dec.Token()
		if err != nil {
			return "", ""
		}
		switch root := t.(type) {
		case xml.Directive:
			return "", ""
		case xml.StartElement:
			if root.Name.Local == "bom" && strings.HasPrefix(root.Name.Space, cdx) {
				return "CYCLONEDX", strings.TrimPrefix(root.Name.Space, cdx)
			}
			if root.Name.Local == "RDF" && root.Name.Space == "http://www.w3.org/1999/02/22-rdf-syntax-ns#" {
				for _, attr := range root.Attr {
					if attr.Name.Space != "xmlns" && attr.Name.Local != "xmlns" {
						continue
					}
					uri := strings.TrimPrefix(strings.TrimPrefix(attr.Value, "https://"), "http://")
					if strings.HasPrefix(uri, "spdx.org/rdf/") || uri == "spdx.org/terms#" {
						return "SPDX", ""
					}
				}
			}
			return "", ""
		}
	}
}

func (a assessment) bsi() Object {
	report := Object{"profileId": BSI21Profile, "standardVersion": "2.1.0", "sourceUrl": bsiSource, "engine": nil, "providerDurationMs": 0, "rules": []any{}}
	finish := func(status, message string) Object {
		report["status"], report["message"] = status, message
		return report
	}
	reject := func(code, title, recommendation, reason, message string, findings []Object) Object {
		report["rules"] = []Object{{"code": code, "reference": "4", "title": title, "recommendation": recommendation,
			"requirementLevel": "MUST", "status": ruleFailed, "reason": reason, "affectedCount": len(findings), "findings": findings}}
		return finish("FORMAT_REJECTED", message)
	}
	kind, version := a.kind, a.version
	if kind == "" {
		kind, version = xmlDeclaration(a.raw)
	}
	if kind != "" && belowMinimum(kind, version) {
		family, minimum, path := "CycloneDX", "1.6", "/specVersion"
		if kind == "SPDX" {
			family, minimum, path = "SPDX", "3.0.1", "/spdxVersion"
			if strings.HasPrefix(version, "3.") {
				path = "/@context"
			}
		}
		if a.checks["jsonSyntax"] != rulePassed {
			path = ""
		}
		msg := "BSI TR-03183-2 v2.1.0 requires " + family + " " + minimum + " or later."
		return reject("format-version", "SBOM format version does not meet BSI requirements", formatRecommendation, msg,
			"BSI content checks were skipped because the declared version is below the required minimum.",
			[]Object{{"status": ruleFailed, "description": msg, "jsonPointer": location(path)}})
	}
	if a.status == "UNSUPPORTED" || (a.kind == "" && kind != "") {
		return finish("UNSUPPORTED", "This serialization or specification version is outside the validator’s supported scope.")
	}
	if a.status == "ENGINE_ERROR" {
		return finish("ERROR", "The BSI assessment could not complete.")
	}
	if a.status == "INVALID" && a.checks["versionSupport"] == rulePassed {
		findings := []Object{}
		for _, row := range arr(a.format["findings"]) {
			finding := obj(row)
			if text(finding, "severity") == "ERROR" {
				findings = append(findings, Object{"status": ruleFailed, "description": finding["message"],
					"jsonPointer": obj(finding["location"])["jsonPointer"]})
			}
		}
		msg := "The document violates its declared specification. BSI content checks were skipped."
		return reject("format-validity", "Invalid document for the declared format",
			"Correct the errors in Format Specification before running content checks.", msg, msg, findings)
	}
	if a.status != "VALID" {
		return finish("NOT_ASSESSED", "BSI content checks require the file to pass format validation.")
	}
	rules := assessBSIDeclarations(a.input)
	report["engine"], report["rules"] = engine(), rules
	return finish("PARTIAL", "Results cover declarations in this file. Items that cannot be evaluated from the file are marked Not assessed.")
}
