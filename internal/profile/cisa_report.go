package profile

import (
	"sort"
)

const cisaSource = "https://www.cyber.gov.au/sites/default/files/2026-07/2026_minimum_elements_for_a_software_bill_of_materials_sbom.pdf"

func (a assessment) cisa(strict bool) Object {
	var obs *standardValidation
	status, coverage := "NOT_ASSESSED", "NOT_EXECUTED"
	limit := "The format check could not establish a reliable, readable document for assessment."
	switch {
	case a.status == "UNSUPPORTED":
		status = "UNSUPPORTED"
		limit = "The format or serialization is outside direct CISA assessment support."
	case a.status == "ENGINE_ERROR":
		status, coverage = "ERROR", "NOT_COMPLETED"
		limit = "The standard assessment provider could not complete the check."
	case a.readable():
		obs = cisaObservations(a.input, strict)
		status, coverage = "PARTIAL", obs.Coverage
		limit = "The assessment covers only observable declarations and relationships. Artifact integrity, authorship and operating practices need separate evidence."
		if a.status != "VALID" {
			limit = "The format result contains issues. The standard assessment is limited to checks that could run on the readable document."
		}
		if strict {
			limit += " Strict mode requires an embedded signature on supported CycloneDX files."
		}
	}
	report := Object{"profileId": CISA2026Profile, "standardVersion": "2026", "documentVersion": "2.1", "publicationDate": "2026-07-29",
		"sourceUrl": cisaSource, "status": status, "engine": nil, "providerDurationMs": 0, "coverage": coverage,
		"limitations":        []string{limit, "Assessed coverage counts passed and failed requirements out of all listed requirements. No overall compliance percentage is calculated."},
		"versionConsistency": []Object{}, "versionConsistencyComplete": nil, "declarations": nil}
	byID := map[string]standardRule{}
	var algorithm string
	if obs != nil {
		algorithm = text(obj(a.input.doc.Raw["signature"]), "algorithm")
		report["engine"] = engine()
		report["declarations"] = obs.Declarations
		if consistency := obs.VersionConsistency; consistency != nil {
			findings := []Object{}
			for _, item := range consistency.Observations {
				if v := versionEvidence(item); v != nil {
					findings = append(findings, v)
				}
			}
			report["versionConsistency"] = findings
			report["versionConsistencyComplete"] = consistency.Complete
		}
		for _, rule := range obs.Rules {
			byID[rule.ID] = rule
		}
	}
	checks := make([]Object, 0, len(definitions))
	counts := map[string]int{}
	for _, def := range definitions {
		row := Object{"id": def.id, "title": def.title, "group": def.group, "expected": def.expected, "suggestedResolution": def.expected,
			"status": ruleUnassessed, "explanation": limit, "providerRuleId": def.id, "affectedCount": 0, "evidence": []Object{}}
		if def.needed != "" {
			row["explanation"], row["suggestedResolution"], row["providerRuleId"] = def.needed, def.needed, nil
			if def.id == "P4" && obs != nil {
				disclosurePractice(row, obs)
			}
		} else if rule, ok := byID[def.id]; ok {
			row["status"], row["explanation"], row["affectedCount"] = rule.Status, explanation(rule.Basis, rule.Status, algorithm), rule.AffectedCount
			evidence := make([]Object, 0, len(rule.Evidence))
			for i, item := range rule.Evidence {
				if item.Status == "" {
					item.Status = rule.Status
				}
				evidence = append(evidence, cisaEvidence(def.id, i+1, item))
			}
			row["evidence"] = evidence
			if rule.Basis == "SIGNATURE_ENCODING_VALID" || rule.Basis == "INVALID_SIGNATURE_ENCODING" || rule.Basis == "EMBEDDED_SIGNATURE_MISSING" {
				row["expected"] = "Declare an embedded signature with a supported encoding."
				row["suggestedResolution"] = row["explanation"]
				if rule.Status == ruleFailed {
					row["suggestedResolution"] = "Request a valid signature from the authorized issuer."
				}
			}
		} else if status == "ERROR" {
			row["status"] = "ERROR"
		}
		counts[text(row, "status")]++
		checks = append(checks, row)
	}
	report["requirements"] = checks
	report["summary"] = Object{"totalRequirements": len(checks), "passed": counts[rulePassed], "failed": counts[ruleFailed],
		"notApplicable": counts["NOT_APPLICABLE"], "notAssessed": counts[ruleUnassessed], "executionErrors": counts["ERROR"],
		"assessedRequirements": counts[rulePassed] + counts[ruleFailed]}
	return report
}

func cisaEvidence(ruleID string, n int, item standardEvidence) Object {
	locationKind := "DOCUMENT_POINTER"
	if item.Provider == "empty-inventory" {
		locationKind = "COMPONENT_LABEL"
	}
	severity := "INFO"
	if item.Status == ruleFailed {
		severity = "ERROR"
	}
	return Object{"findingId": id("cisa-"+ruleID, n), "code": optional(item.Code), "severity": severity, "component": optional(cisaBounded(item.Component)),
		"actual": optional(cisaBounded(item.Actual)), "jsonPointer": location(item.JSONPointer), "locationKind": locationKind, "status": item.Status}
}

// P4 can expose missing or contradictory disclosures. A document alone
// cannot demonstrate that recipients can inquire about redactions.
func disclosurePractice(row Object, obs *standardValidation) {
	items := []Object{}
	scoped, fields := map[string]bool{}, map[string]bool{}
	review, omission := false, false
	add := func(item standardEvidence, code string, failed bool) {
		item.Code, item.Actual, item.Status = code, "", rulePassed
		if failed {
			item.Status = ruleFailed
		}
		items = append(items, cisaEvidence("P4", len(items)+1, item))
	}
	for _, item := range obs.Disclosures {
		pointer := cisaPointer(item.JSONPointer)
		field := pointer + ":" + item.Field
		if pointer == "" || fields[field] || item.Provider != "embedharbor" {
			continue
		}
		failed := false
		switch item.Code {
		case disclosureUnknown, disclosureWithheld:
		case disclosureAmbiguous, disclosureConflict, "NOASSERTION":
			failed = true
		default:
			continue
		}
		fields[field], scoped[pointer] = true, true
		review = review || failed
		add(item, item.Code, failed)
	}
	for _, rule := range obs.Rules {
		for _, item := range rule.Evidence {
			pointer := cisaPointer(item.JSONPointer)
			if pointer == "" || scoped[pointer] || item.Provider != "embedharbor" {
				continue
			}
			code := item.Disclosure
			if code == "" && (item.Code == "UNKNOWN_PROVENANCE_DISCLOSED" || item.Code == "LICENSE_UNKNOWN_DISCLOSED") {
				code = disclosureUnknown
			}
			failed := code == "NO_DISCLOSURE"
			if !failed && code != disclosureUnknown && code != disclosureWithheld {
				continue
			}
			omission = omission || failed
			add(item, code, failed)
		}
	}
	if len(items) == 0 {
		return
	}
	message := "The indicated fields distinguish unknown or withheld information."
	if omission {
		message = "A required component field is absent without an explanation in this inventory."
	} else if review {
		message = "At least one disclosure is ambiguous or conflicts with another declaration."
	}
	if omission || review {
		row["status"] = ruleFailed
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i]["status"] == ruleFailed && items[j]["status"] != ruleFailed })
	row["explanation"] = message + " The recipient inquiry process requires independent evidence."
	row["affectedCount"], row["evidence"] = len(items), items[:min(100, len(items))]
}
