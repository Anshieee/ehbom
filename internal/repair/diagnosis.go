package repair

import (
	"encoding/json"
	"slices"
	"strings"
)

func rule(a object, key string) object {
	profile, id, ok := strings.Cut(key, ":")
	if !ok {
		return nil
	}
	field, name := "rules", "id"
	switch profile {
	case "cisa":
		field = "requirements"
	case "bsi":
		name = "code"
	case "cra":
	default:
		return nil
	}
	var match object
	for _, raw := range arr(obj(a[profile])[field]) {
		row := obj(raw)
		if row[name] == id {
			if match != nil {
				return nil
			}
			match = row
		}
	}
	return match
}
func evidence(a object, key string) []any {
	r := rule(a, key)
	if strings.HasPrefix(key, "cisa:") {
		return arr(r["evidence"])
	}
	if strings.HasPrefix(key, "bsi:") {
		return append(slices.Clone(arr(r["findings"])), arr(r["checks"])...)
	}
	var items []any
	for _, v := range arr(obj(a["cra"])["findings"]) {
		if obj(v)["ruleId"] == strings.TrimPrefix(key, "cra:") {
			items = append(items, v)
		}
	}
	return items
}
func bad(s any) bool { return s == "FAILED" || s == "WARNING" || s == "REVIEW_REQUIRED" }
func complete(r object) bool {
	if r == nil || r["findingsTruncated"] == true || r["truncated"] == true || r["complete"] == false {
		return false
	}
	if _, ok := r["evidence"]; ok {
		var count int64
		switch n := r["affectedCount"].(type) {
		case json.Number:
			count, _ = n.Int64()
		case float64:
			count = int64(n)
		case int:
			count = int64(n)
		}
		if count > int64(len(arr(r["evidence"]))) {
			return false
		}
	}
	return true
}
func formatMatch(f object, path string) bool {
	if f["severity"] != "ERROR" || str(f["code"]) == "" {
		return false
	}
	if path == "" {
		return f["stage"] == "JSON_SYNTAX" && f["code"] == "INVALID_JSON"
	}
	loc := obj(f["location"])
	p, ok := loc["jsonPointer"].(string)
	if !ok {
		return false
	}
	return path == p || str(loc["property"]) != "" && path == p+"/"+str(loc["property"])
}
func (e *editor) matches(item object) bool {
	p := str(item["jsonPointer"])
	if p == "" {
		p = str(item["owner"])
	}
	if p == "" {
		return false
	}
	if p == e.path || slices.Contains(e.aliases, p) {
		return true
	}
	if p == "/metadata" && e.base == "" && strings.HasPrefix(e.path, "/metadata/") {
		switch e.method {
		case "ENTER_CREATION_TIME", "ENTER_GENERATOR", "ENTER_LIFECYCLE", "ENTER_CREATOR_ORGANIZATION":
			return true
		}
	}
	if e.method == "CORRECT_DISCLOSURE" {
		return false
	}
	if e.base != "" && p == e.base {
		return true
	}
	return strings.HasPrefix(p, e.path+"/")
}
func available(a object) bool {
	f := obj(a["format"])
	if f == nil || f["status"] == "ENGINE_ERROR" || f["status"] == "INCOMPLETE" || obj(f["summary"])["findingsTruncated"] == true {
		return false
	}
	for _, p := range []string{"cisa", "bsi", "cra"} {
		r := obj(a[p])
		if r["status"] == "ERROR" || r["status"] == "ENGINE_ERROR" || r["status"] == "INCOMPLETE" || r["findingsTruncated"] == true {
			return false
		}
	}
	return true
}

func (e *editor) diagnoses(a object) []any {
	if !available(a) {
		return nil
	}
	if e.method == declareProduct {
		return productChecks(a)
	}
	var checks []any
	f := obj(a["format"])
	if e.method == "REMOVE_TRAILING_COMMA" && (f["status"] != "INVALID" || len(arr(f["findings"])) != 1 || obj(f["checks"])["jsonSyntax"] != "FAILED") {
		return nil
	}
	for _, v := range arr(f["findings"]) {
		item := obj(v)
		if formatMatch(item, e.path) {
			checks = append(checks, "format:"+str(item["code"]))
			break
		}
	}
	// An unrelated schema error is not a ticket to edit a component, even
	// when an assessment reports dependent checks as skipped.
	if f["status"] != "VALID" {
		if len(checks) == 0 || e.method == "MIGRATE_LEGACY_TOOL_MODEL" {
			return nil
		}
		if rule(a, "bsi:format-validity")["status"] == "FAILED" {
			checks = append(checks, "bsi:format-validity")
		}
		if rule(a, "cra:CRA-002")["status"] == "FAILED" {
			checks = append(checks, "cra:CRA-002")
		}
		if e.method == "REMOVE_TRAILING_COMMA" && rule(a, "cra:CRA-001")["status"] == "FAILED" {
			checks = append(checks, "cra:CRA-001")
		}
		return checks
	}
	if e.method == "RECONCILE_COMPONENT_VERSION" {
		for _, profile := range []string{"cisa", "cra"} {
			if conflictStatus(a, profile, e.path) == "CONFLICT" {
				checks = append(checks, profile+":version-consistency")
			}
		}
		return checks
	}
	if code := metadataIssue(a, e.method, e.path); code != "" && code != "CLEAR" {
		checks = append(checks, "cra:metadata:"+code)
	}
	for _, key := range e.rules {
		row := rule(a, key)
		if !complete(row) {
			continue
		}
		entries := evidence(a, key)
		unmapped := row["status"] == "NOT_ASSESSED" && (e.method == "ENTER_FILE_FACTS" || e.method == "ENTER_CONCLUDED_LICENSE" || e.method == "ENTER_COMPONENT_VERSION" || e.method == "ENTER_GENERATOR")
		if !bad(row["status"]) && !unmapped {
			continue
		}
		// Singleton document declarations are assessed at document scope
		// even when the field does not yet exist and has no source pointer.
		ok := e.base == "" && strings.HasPrefix(key, "cisa:1.") && key != "cisa:1.9" && len(entries) == 0
		if key == "cra:CRA-005" && e.method == "ENTER_DEPENDENCIES" {
			structure := obj(obj(a["cra"])["structure"])
			ok = structure["binding"] == "EXPLICIT" && structure["dependencies"] == "DEPENDENCIES_UNDECLARED"
		}
		for _, entry := range entries {
			i := obj(entry)
			if i["status"] != nil && !bad(i["status"]) && !(unmapped && i["status"] == "NOT_ASSESSED" && (i["basis"] == "UNMAPPED" || i["code"] == "VALUE_EXPLICITLY_UNKNOWN" || i["code"] == "TOOL_USE_NOT_ESTABLISHED")) {
				continue
			}
			if e.matches(i) {
				if key == "cisa:P4" && (i["code"] != "AMBIGUOUS_DISCLOSURE" && i["code"] != "CONFLICTING_DISCLOSURE") {
					continue
				}
				ok = true
				break
			}
		}
		if ok {
			checks = append(checks, key)
		}
	}
	return checks
}

func disclosureVerified(before, after object, pointer string) bool {
	if rule(after, "cisa:P4")["status"] != "NOT_ASSESSED" {
		return false
	}
	for _, v := range evidence(before, "cisa:P4") {
		item := obj(v)
		if item["jsonPointer"] != pointer || item["status"] != "FAILED" {
			continue
		}
		switch item["code"] {
		case "AMBIGUOUS_DISCLOSURE":
			for _, a := range evidence(after, "cisa:P4") {
				i := obj(a)
				if i["jsonPointer"] == pointer && i["status"] == "PASSED" && (i["code"] == "UNKNOWN" || i["code"] == "WITHHELD") {
					return true
				}
			}
		case "CONFLICTING_DISCLOSURE":
			owner, _, ok := strings.Cut(pointer, "/properties/")
			if !ok || rule(after, "cisa:2.2")["status"] != "PASSED" {
				return false
			}
			for _, decl := range arr(obj(obj(after["cisa"])["declarations"])["owners"]) {
				entry := obj(decl)
				field := obj(obj(entry["fields"])["2.2"])
				if entry["owner"] == owner && field["present"] == true && field["valuePointer"] == owner+"/version" {
					return true
				}
			}
		}
	}
	return false
}

// Verify must be called with the trusted proposal recomputed from the source,
// and with a fresh assessment of its exact candidate under the same run lock.
// Assertions such as recipient inquiries or issuer identity remain external.
func Verify(before, after, proposal object) error {
	intent := obj(proposal["intent"])
	target := str(obj(intent["target"])["pointer"])
	checks := arr(proposal["checks"])
	if !available(before) || !available(after) || obj(after["format"])["status"] != "VALID" || (target == "") != (intent["method"] == "REMOVE_TRAILING_COMMA") ||
		!slices.Contains(Methods(), str(intent["method"])) || len(arr(proposal["operations"])) == 0 {
		return errUnresolved
	}
	for _, p := range []string{"cisa", "bsi", "cra"} {
		if (before[p] == nil) != (after[p] == nil) {
			return errUnresolved
		}
	}
	if proposal["outcome"] == "EDIT_ONLY" {
		if slices.Contains(editMethods(), str(intent["method"])) && obj(before["format"])["status"] == "VALID" &&
			len(checks) == 0 && intent["ruleId"] == nil {
			return nil
		}
		return errUnresolved
	}
	if len(checks) == 0 || str(checks[0]) != str(intent["ruleId"]) || slices.Contains(editMethods(), str(intent["method"])) {
		return errUnresolved
	}
	if intent["method"] == declareProduct && (target != "/metadata/component" || !verifiedProduct(before, after, checks)) {
		return errUnresolved
	}
	for _, v := range checks {
		key := str(v)
		switch {
		case strings.HasPrefix(key, "cra:metadata:"):
			method := str(intent["method"])
			if "cra:metadata:"+metadataIssue(before, method, target) != key || metadataIssue(after, method, target) != "CLEAR" {
				return errUnresolved
			}
		case key == "cisa:version-consistency" || key == "cra:version-consistency":
			p, _, _ := strings.Cut(key, ":")
			if intent["method"] != "RECONCILE_COMPONENT_VERSION" || conflictStatus(before, p, target) != "CONFLICT" || conflictStatus(after, p, target) != "CLEAR" {
				return errUnresolved
			}
		case strings.HasPrefix(key, "format:"):
			found := false
			for _, row := range arr(obj(before["format"])["findings"]) {
				f := obj(row)
				if "format:"+str(f["code"]) == key && formatMatch(f, target) {
					found = true
				}
			}
			if !found {
				return errUnresolved
			}
			for _, row := range arr(obj(after["format"])["findings"]) {
				if obj(row)["severity"] == "ERROR" {
					return errUnresolved
				}
			}
		case key == "bsi:format-validity" || key == "bsi:format-version":
			status := obj(after["bsi"])["status"]
			if rule(before, key)["status"] != "FAILED" || rule(after, key) != nil || (status != "PARTIAL" && status != "COMPLETE") ||
				rule(after, "bsi:format")["status"] != "PASSED" || len(arr(obj(after["bsi"])["rules"])) < 2 {
				return errUnresolved
			}
		case key == "cisa:P4":
			if !complete(rule(before, key)) || !complete(rule(after, key)) || !disclosureVerified(before, after, target) {
				return errUnresolved
			}
		case key == "bsi:linked-sboms":
			// Correcting the locator does not validate the referenced SBOM.
			base, _, found := strings.Cut(target, "/externalReferences/")
			old, current := rule(before, key), rule(after, key)
			if !found || intent["method"] != "ENTER_BOM_URL" || !complete(old) || !complete(current) ||
				old["status"] != "FAILED" || current["status"] != "NOT_ASSESSED" ||
				!bsiObserved(old, base+"/externalReferences", "FAILED") || !bsiObserved(current, base, "NOT_ASSESSED") {
				return errUnresolved
			}
		default:
			old, current := rule(before, key), rule(after, key)
			if !complete(old) || !complete(current) || (!bad(old["status"]) && old["status"] != "NOT_ASSESSED") {
				return errUnresolved
			}
			if current["status"] != "PASSED" {
				return errUnresolved
			}
			for _, item := range evidence(after, key) {
				if bad(obj(item)["status"]) {
					return errUnresolved
				}
			}
		}
	}
	return nil
}

func bsiObserved(row object, path, status string) bool {
	for _, v := range arr(row["checks"]) {
		item := obj(v)
		if item["jsonPointer"] == path && item["status"] == status {
			return true
		}
	}
	return false
}
