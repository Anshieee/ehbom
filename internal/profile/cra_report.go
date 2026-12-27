package profile

import (
	"fmt"
)

const (
	craReference = "Regulation (EU) 2024/2847 · Annex I, Part II (1)"
	craReview    = "REVIEW_REQUIRED"
)

var craTitles = []string{"Machine-readable format", "Specification validity", "Product identification", "Component identification", "Top-level dependency evidence"}

type craReport struct {
	rules, findings, recommendations []Object
	structure                        Object
	recommendationsChecked           bool
}

func (r *craReport) rule(n int, status, message string) Object {
	title := craTitles[n-1]
	source := Identity()
	if n <= 2 {
		source = "ehbom format"
	}
	row := Object{"id": fmt.Sprintf("CRA-%03d", n), "title": title, "status": status, "description": message, "source": source, "reference": craReference}
	r.rules = append(r.rules, row)
	return row
}

func craFinding(rule Object, recommendation string, item TechnicalObservation) Object {
	severity := "WARNING"
	if rule["status"] == ruleFailed {
		severity = "ERROR"
	}
	return Object{"ruleId": rule["id"], "title": rule["title"], "severity": severity,
		"description": rule["description"], "source": rule["source"], "reference": rule["reference"], "recommendation": optional(recommendation),
		"component": optional(item.Component), "componentRef": optional(item.Reference), "jsonPointer": location(item.Path), "versionConsistency": versionEvidence(item)}
}

func (a assessment) cra() Object {
	r := craReport{findings: []Object{}, recommendations: []Object{}}
	detected := a.checks["formatDetection"] == rulePassed
	unsupported := a.status == "UNSUPPORTED"
	status := ruleUnassessed
	if detected && !unsupported {
		status = rulePassed
	} else if a.checks["jsonSyntax"] == ruleFailed {
		status = ruleFailed
	}
	message := "A supported format could not be established. See Format Specification."
	if unsupported {
		message = "The validator does not support this format or specification version."
	} else if detected {
		message = "A supported machine-readable SBOM format was identified."
	}
	r.rule(1, status, message)
	switch a.status {
	case "VALID":
		r.rule(2, rulePassed, "All applicable checks in Format Specification passed.")
	case "INVALID":
		r.rule(2, ruleFailed, "The file has a format issue. See Format Specification for the diagnostic.")
	default:
		r.rule(2, ruleUnassessed, "Specification validity could not be assessed. See Format Specification.")
	}
	readable := a.readable() && (a.status == "VALID" || a.checks["modelVerification"] == ruleFailed)
	admission := "BLOCKED_BY_PREREQUISITE"
	if unsupported {
		admission = "UNSUPPORTED"
	} else if a.status == "ENGINE_ERROR" {
		admission = "FORMAT_ENGINE_ERROR"
	} else if readable {
		admission = "PROVIDER_ERROR"
		if ev := observeCRA(a.input); !ev.Unsupported {
			r.apply(ev)
			admission = "ASSESSED"
			if a.status != "VALID" {
				admission = "STRUCTURE_ONLY"
			}
		}
	}
	if len(r.rules) == 2 {
		reason := "This check requires a readable SBOM that passes its specification schema."
		if unsupported {
			reason = "This format or serialization is outside direct CRA readiness support."
		} else if readable {
			reason = "The structural assessment provider could not complete this check."
		}
		for n := 3; n <= 5; n++ {
			r.rule(n, ruleUnassessed, reason)
		}
	}
	counts := map[string]int{}
	for _, row := range r.rules {
		counts[text(row, "status")]++
	}
	overall := rulePassed
	for _, priority := range []string{ruleFailed, craReview, ruleUnassessed} {
		if counts[priority] > 0 {
			overall = priority
			break
		}
	}
	return Object{"profileId": CRAReadinessProfile, "regulation": craReference, "sourceUrl": "https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng",
		"status": overall, "passed": counts[rulePassed], "rules": r.rules, "recommendationsAssessed": r.recommendationsChecked,
		"recommendations": r.recommendations, "findings": r.findings, "structure": r.structure, "admission": admission,
		"notice": "This assessment evaluates SBOM readiness against selected EU CRA requirements. It does not establish the completeness of actual dependencies or demonstrate overall CRA conformity.",
		"limitations": []string{"Actual top-level dependency completeness requires external verification.",
			"Completeness of vulnerability documentation cannot be established from this SBOM alone.",
			"Vulnerability handling processes are not assessed.", "Overall CRA conformity is not assessed."}}
}

func (r *craReport) apply(ev craEvidence) {
	subject := TechnicalObservation{}
	binding := "UNDETERMINED"
	if ev.Subject != nil {
		subject = *ev.Subject
		binding = "EXPLICIT"
		if ev.Inferred {
			binding = "INFERRED"
		}
	}
	r.structure = Object{"subject": optional(subject.Path), "binding": binding, "dependencies": ev.Dependencies, "dependencyCount": ev.DependencyCount, "relationships": ev.Relationships}
	reason := "The document does not establish a single unambiguous product subject."
	if ev.Inferred {
		reason = "The sole package is a possible subject. Confirm it or declare an explicit product relationship."
	}
	if binding == "EXPLICIT" {
		name := subject.Component
		if name == "" {
			name = "in the document"
		}
		r.rule(3, rulePassed, "Identified product subject "+name+".")
	} else {
		row := r.rule(3, craReview, reason)
		r.findings = append(r.findings, craFinding(row, "Declare the product subject using the selected specification’s identification fields.", subject))
	}
	if len(ev.Components.Observations) > 0 {
		row := r.rule(4, ruleFailed, "A declared component is unidentifiable or shares a reference with another component.")
		for _, item := range ev.Components.Observations {
			if len(r.findings) >= 20 {
				break
			}
			r.findings = append(r.findings, craFinding(row, "Use identifiable components and unique local references.", item))
		}
	} else if !ev.ComponentsDeclared {
		row := r.rule(4, craReview, "The document contains no software component or product declaration to identify.")
		r.findings = append(r.findings, craFinding(row, "Declare the product or the software components in scope.", subject))
	} else {
		r.rule(4, rulePassed, "The declared software components can be identified.")
	}
	dependency := TechnicalObservation{}
	if len(ev.DependencyIssues) > 0 {
		dependency = ev.DependencyIssues[0]
	}
	outcome, description := dependencyState(ev)
	row := r.rule(5, outcome, description)
	if outcome == ruleFailed || outcome == craReview {
		r.findings = append(r.findings, craFinding(row, "Declare direct dependencies with resolvable references, or an explicit no-dependency statement.", dependency))
	}
	r.recommendationsChecked = ev.RecommendationsChecked
	for _, item := range ev.Recommendations {
		if desc := recommendation(item.Code); desc != "" {
			row := Object{"id": item.Code, "title": "Recommended metadata", "description": desc, "status": craReview, "source": Identity()}
			r.recommendations = append(r.recommendations, craFinding(row, "", item))
		}
	}
}

func dependencyState(ev craEvidence) (string, string) {
	switch ev.Dependencies {
	case "DIRECT_DEPENDENCIES_DECLARED":
		return rulePassed, fmt.Sprintf("%d declared direct dependency reference(s) resolve in this document.", ev.DependencyCount)
	case "EXPLICITLY_NO_DEPENDENCIES":
		return rulePassed, "The document explicitly declares no direct dependencies. The declaration requires independent verification."
	case "INVALID_DIRECT_REFERENCE":
		return ruleFailed, "A declared direct dependency reference does not uniquely resolve within the document."
	case "EXTERNAL_DEPENDENCY":
		return craReview, "A declared direct dependency points to external evidence that requires separate review."
	case "CONFLICTING_DEPENDENCY_DECLARATION":
		return craReview, "The document gives conflicting direct dependency declarations."
	case "DEPENDENCIES_UNKNOWN":
		return craReview, "The document leaves direct dependencies unknown."
	case "DEPENDENCIES_UNDECLARED":
		return craReview, "The product has no explicit direct dependency declaration."
	case "SUBJECT_UNDETERMINED":
		return craReview, "The product subject must be identified before its direct dependencies can be reviewed."
	default:
		return ruleUnassessed, "The dependency expression could not be evaluated."
	}
}

func recommendation(code string) string {
	switch code {
	case "IDENTIFIER_NOT_DECLARED":
		return "Add a Package URL or CPE where one exists."
	case "SUPPLIER_NOT_DECLARED":
		return "Record the supplier when known."
	case "VERSION_NOT_DECLARED", "PLACEHOLDER_VERSION":
		return "Provide a precise component version when known."
	case "INVALID_PURL", "INVALID_CPE":
		return "Check the syntax of the optional component identifier."
	case "VERSION_CONFLICT":
		return "Reconcile the component version and Package URL version using records for this delivery."
	case "VERSION_UNCERTAIN":
		return "The version relationship could not be established. Check records for this delivery."
	case "RECOMMENDATIONS_PARTIAL":
		return "Review recommended metadata manually where provider observations reached their limit."
	default:
		return ""
	}
}
