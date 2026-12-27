// Package profile evaluates document evidence in-process for ehbom.
//
// Provenance: the declaration, relationship, version and document observations
// and their regression tests are adapted from EmbedHarbor's Go SBOM engine.
// Report assembly follows the CISA, BSI and CRA assessment contracts in the
// product. No upstream score, network lookup or external executable is used.
// Reproduce assessment changes with synthetic fixtures and regression tests.
package profile

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	sbomformat "github.com/embedharbor/ehbom/internal/format"
)

// Identity changes with the mapping and report semantics. These profiles use
// compiled Go rules and consume the exact specification result for the input.
func Identity() string { return "ehbom-profiles/1.0.0" }

func engine() Object { return Object{"name": "ehbom", "version": Identity()} }

type assessment struct {
	raw                   []byte
	format                Object
	checks                Object
	kind, version, status string
	input                 *evidenceSet
}

func (a assessment) readable() bool {
	return a.checks["schemaValidation"] == rulePassed && a.checks["modelParsing"] == rulePassed
}

// Assess requires the original bytes and the format result computed from them.
// Scope aliases are normalized, while unrequested assessments are omitted.
func Assess(raw []byte, format map[string]any, selected []string, strict bool) (map[string]any, error) {
	wanted := map[string]bool{}
	for _, name := range selected {
		switch strings.ToLower(name) {
		case "format":
			continue
		case "cisa", CISA2026Profile, "cisa-2026":
			wanted["cisa"] = true
		case "bsi", BSI21Profile:
			wanted["bsi"] = true
		case "cra", CRAReadinessProfile:
			wanted["cra"] = true
		default:
			return nil, errors.New("unknown assessment profile")
		}
	}
	if len(wanted) == 0 {
		return Object{}, nil
	}
	a := assessment{raw: raw, format: format, checks: obj(format["checks"]), status: text(format, "status"), kind: strings.ToUpper(text(format, "format")), version: text(format, "specificationVersion")}
	switch a.status {
	case "VALID", "INVALID", "UNSUPPORTED", "ENGINE_ERROR", "INCOMPLETE":
	default:
		return nil, errors.New("invalid format result")
	}
	if a.status == "VALID" && !a.readable() {
		return nil, errors.New("missing format prerequisites")
	}
	if a.readable() {
		doc, err := a.parse()
		if err != nil {
			return nil, err
		}
		a.input = &evidenceSet{doc: doc}
	}
	reports := Object{}
	if wanted["cisa"] {
		reports["cisa"] = a.cisa(strict)
	}
	if wanted["bsi"] {
		reports["bsi"] = a.bsi()
	}
	if wanted["cra"] {
		reports["cra"] = a.cra()
	}
	// The wire contract is JSON. Keep callers independent of private Go types,
	// including all nested evidence arrays, optional pointers and numeric fields.
	data, err := json.Marshal(reports)
	if err != nil {
		return nil, errors.New("assessment result could not be encoded")
	}
	var result Object
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, errors.New("assessment result could not be normalized")
	}
	return result, nil
}

func (a assessment) parse() (*Document, error) {
	mismatch := errors.New("assessment input does not match format result")
	root, err := sbomformat.Parse(a.raw)
	if err != nil {
		return nil, mismatch
	}
	doc := &Document{Raw: root, Format: a.kind, Version: a.version, Encoding: "JSON"}
	switch {
	case a.kind == "CYCLONEDX" && text(root, "bomFormat") == "CycloneDX" && text(root, "specVersion") == a.version &&
		(a.version == "1.4" || a.version == "1.5" || a.version == "1.6" || a.version == "1.7"):
		doc.Format = "CycloneDX"
		doc.Root = obj(obj(root["metadata"])["component"])
	case a.kind == "SPDX" && a.version == "2.3" && text(root, "spdxVersion") == "SPDX-2.3":
		doc.Version = "SPDX-2.3"
		for _, item := range arr(root["packages"]) {
			doc.Components = append(doc.Components, obj(item))
		}
	case a.kind == "SPDX" && a.version == "3.0.1" && text(root, "@context") == "https://spdx.org/rdf/3.0.1/spdx-context.jsonld":
		doc.Encoding = "JSON-LD"
	default:
		return nil, mismatch
	}
	return doc, nil
}

func optional(value string) any {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return value
}
func location(value string) any { return optional(cisaPointer(value)) }

func versionEvidence(item TechnicalObservation) Object {
	if item.Code != versionConflict && item.Code != versionUncertain {
		return nil
	}
	var related string
	if len(item.RelatedPaths) > 0 {
		related = item.RelatedPaths[0]
	}
	return Object{"code": item.Code, "basis": optional(item.Basis), "component": optional(item.Component),
		"versionPointer": location(related), "purlPointer": location(item.Path)}
}
func id(prefix string, n int) string { return fmt.Sprintf("%s-%d", prefix, n) }
