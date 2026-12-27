package repair

import (
	"net/url"
	"strconv"
)

// A license in SPDX 3 is a graph node and a typed relationship. A declaration
// and a conclusion may coexist, but one never replaces the other.
func (e *editor) graphLicense(s string) error {
	if !license(s) {
		return errFacts
	}
	kind, role := "hasDeclaredLicense", "declared"
	switch e.facts["method"] {
	case "ENTER_CONCLUDED_LICENSE":
		kind, role = "hasConcludedLicense", "concluded"
		e.choose("ENTER_CONCLUDED_LICENSE", "bsi:distribution-license")
	case "ENTER_DECLARED_LICENSE":
		e.choose("ENTER_DECLARED_LICENSE", "cisa:2.7", "bsi:original-license")
	default:
		return errTarget
	}
	ref := str(e.owner["spdxId"])
	creation := str(e.owner["creationInfo"])
	if ref == "" || creation == "" || e.refs[creation] != 1 {
		return errTarget
	}
	nodes := arr(e.doc["@graph"])
	created := false
	for _, v := range nodes {
		node := obj(v)
		if node["type"] == "CreationInfo" && (node["spdxId"] == creation || node["@id"] == creation) {
			created = true
		}
		if (node["type"] == "Relationship" || node["type"] == "LifecycleScopedRelationship") && containsID(node["from"], ref) && node["relationshipType"] == kind {
			return errTarget
		}
	}
	if !created {
		return errTarget
	}
	prefix := "urn:embedharbor:license-repair:" + url.QueryEscape(ref) + ":" + role + ":"
	licenseID := prefix + "0"
	relationID := prefix + "1"
	// Reject collisions with external references too. Never turn an existing
	// external reference into a reference to our newly appended node.
	if containsID(e.doc, licenseID) || containsID(e.doc, relationID) {
		return errTarget
	}
	for _, node := range []object{
		{"type": "simplelicensing_LicenseExpression", "spdxId": licenseID, "creationInfo": creation, "simplelicensing_licenseExpression": s},
		{"type": "Relationship", "spdxId": relationID, "creationInfo": creation, "from": ref, "to": []any{licenseID}, "completeness": "complete", "relationshipType": kind},
	} {
		e.ops = append(e.ops, object{"op": "add", "path": "/@graph/" + strconv.Itoa(len(nodes)), "expected": "ABSENT", "value": node})
		nodes = append(nodes, node)
	}
	e.doc["@graph"] = nodes
	return nil
}

func containsID(v any, id string) bool {
	switch value := v.(type) {
	case string:
		return value == id
	case object:
		for _, item := range value {
			if containsID(item, id) {
				return true
			}
		}
	case []any:
		for _, item := range value {
			if containsID(item, id) {
				return true
			}
		}
	}
	return false
}
