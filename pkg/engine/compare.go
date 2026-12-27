package engine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	c "github.com/embedharbor/ehbom/pkg/contract"
)

type Comparison struct {
	Status string   `json:"status"`
	Fields []string `json:"fields"`
	Exit   int      `json:"exitCode"`
}

func validLock(l c.Lock) bool {
	want := fingerprint(nil, l.Scope)
	return ValidScope(l.Scope) && l.Kind == want.Kind && l.ContractVersion == want.ContractVersion &&
		digestPattern.MatchString(l.Source.SHA256) && l.Source.Bytes >= 0 && l.Source.Bytes <= c.MaxSource &&
		l.Core == want.Core && l.Rules == want.Rules && l.Resources == want.Resources && l.Limits == want.Limits &&
		(l.Parent == "" || digestPattern.MatchString(l.Parent))
}

// A missing or duplicated rule is not a match, even if it is absent on both
// sides of a comparison. This is the rule inventory for this wire version.
var catalog = map[string][]string{
	"format": strings.Fields("jsonSyntax formatDetection versionSupport schemaValidation modelParsing modelVerification"),
	"cisa":   strings.Fields("1.1 1.2 1.3 1.4 1.5 1.6 1.7 1.8 1.9 1.10 2.1 2.2 2.3 2.4 2.5 2.6 2.7 P1 P2 P3 P4 P5 P6"),
	"bsi":    strings.Fields("property-consistency signature-encoding signature format vulnerabilities author timestamp uri creator name version filename dependencies distribution-license deployable-hash executable archive structured source-uri deployable-uri identifiers original-license effective-license source-hash security-txt build-scope artifact-integrity linked-sbom-fields linked-sboms"),
	"cra":    strings.Fields("CRA-001 CRA-002 CRA-003 CRA-004 CRA-005"),
}

func completeRows(r c.Report) bool {
	if len(r.Assessment) != len(r.Run.Scope.Profiles) {
		return false
	}
	for _, k := range r.Run.Scope.Profiles {
		doc := objectOf(r.Assessment[k])
		state := str(doc["status"])
		if state == "" {
			return false
		}
		expected := catalog[k]
		if k == "format" {
			checks := objectOf(doc["checks"])
			if len(checks) != len(expected) {
				return false
			}
			for _, id := range expected {
				v := str(checks[id])
				if v == "" || (state == "VALID" && v != "PASSED" && !(id == "modelVerification" && v == "NOT_APPLICABLE")) {
					return false
				}
			}
			continue
		}
		group, id := "rules", "id"
		if k == "cisa" {
			group = "requirements"
		}
		if k == "bsi" {
			id = "code"
		}
		set, ok := doc[group].([]any)
		if !ok {
			return false
		}
		if k == "bsi" {
			switch state {
			case "FORMAT_REJECTED":
				if len(set) != 1 {
					return false
				}
				code := str(objectOf(set[0])[id])
				if code != "format-version" && code != "format-validity" {
					return false
				}
				expected = []string{code}
			case "ERROR", "UNSUPPORTED", "NOT_ASSESSED":
				expected = nil
			}
		}
		if len(set) != len(expected) {
			return false
		}
		seen := map[string]bool{}
		for _, v := range set {
			item := objectOf(v)
			code := str(item[id])
			if seen[code] || !slices.Contains(expected, code) || str(item["status"]) == "" {
				return false
			}
			seen[code] = true
		}
	}
	return true
}

// Consistent verifies the report envelope, coverage and computed gate. It
// cannot prove origin or replace local reassessment of the submitted bytes.
func Consistent(r c.Report) bool {
	if r.Kind != "assessment" || r.ContractVersion != c.Version || (r.Command != "validate" && r.Command != "inspect") ||
		!validLock(r.Run) || !completeRows(r) {
		return false
	}
	f := objectOf(r.Assessment["format"])
	fs, ok := f["findings"].([]any)
	if !ok {
		return false
	}
	if _, ok := f["coverageGaps"].([]any); !ok {
		return false
	}
	cts := map[string]int{"errors": 0, "warnings": 0, "information": 0}
	for _, v := range fs {
		row := objectOf(v)
		if str(row["code"]) == "" || str(row["stage"]) == "" {
			return false
		}
		switch row["severity"] {
		case "ERROR":
			cts["errors"]++
		case "WARNING":
			cts["warnings"]++
		case "INFO":
			cts["information"]++
		default:
			return false
		}
	}
	summary := objectOf(f["summary"])
	for k, n := range cts {
		if fmt.Sprint(summary[k]) != fmt.Sprint(n) {
			return false
		}
	}
	if _, ok := summary["findingsTruncated"].(bool); !ok {
		return false
	}
	ex, gate, code := decision(r)
	return ex == r.Execution && gate == r.Gate && code == r.Exit
}

func wellFormed(r c.Report) bool {
	return r.Command == "validate" && r.Execution == "COMPLETE" && Consistent(r)
}

// Preserve array order unless the particular result collection is unordered.
// In particular, never deduplicate findings or reorder component/edge paths.
func normalized(x any, key string) any {
	switch v := x.(type) {
	case object:
		m := object{}
		for k, t := range v {
			if k != "durationMs" && k != "providerDurationMs" {
				m[k] = normalized(t, k)
			}
		}
		return m
	case []any:
		all := make([]any, len(v))
		for i, o := range v {
			all[i] = normalized(o, "")
		}
		switch key {
		case "requirements", "rules", "findings", "coverageGaps", "evidence":
			sort.SliceStable(all, func(i, j int) bool {
				a, _ := json.Marshal(all[i])
				b, _ := json.Marshal(all[j])
				return bytes.Compare(a, b) < 0
			})
		}
		return all
	default:
		return v
	}
}

func Compare(a, b c.Report) Comparison {
	if !wellFormed(a) || !wellFormed(b) {
		return Comparison{"NOT_COMPARABLE", []string{"incompleteOrIncompatibleReport"}, 3}
	}
	bad := []string{}
	if a.Run.Source != b.Run.Source {
		bad = append(bad, "source")
	}
	if !equal(a.Run.Scope, b.Run.Scope) {
		bad = append(bad, "scope")
	}
	if len(bad) > 0 {
		return Comparison{"NOT_COMPARABLE", bad, 3}
	}
	if a.Gate != b.Gate {
		bad = append(bad, "gate")
	}
	for _, name := range a.Run.Scope.Profiles {
		left := objectOf(a.Assessment[name])
		right := objectOf(b.Assessment[name])
		keys := []string{"checks", "status", "coverageGaps", "summary", "findings", "requirements", "rules", "recommendations", "structure", "declarations", "versionConsistency"}
		for _, k := range keys {
			u, ok := left[k]
			v, present := right[k]
			if ok != present || !equal(normalized(u, k), normalized(v, k)) {
				bad = append(bad, name+"."+k)
			}
		}
		if !equal(normalized(left, ""), normalized(right, "")) {
			bad = append(bad, name)
		}
	}
	slices.Sort(bad)
	if len(bad) > 0 {
		return Comparison{"DIFFERENT", bad, 1}
	}
	return Comparison{"MATCH", bad, 0}
}
