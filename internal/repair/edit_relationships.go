package repair

import (
	"slices"
	"strconv"
	"strings"
)

var fileChoices = map[string][]string{"executable": {"executable", "non-executable"}, "archive": {"archive", "no archive"}, "structured": {"structured", "unstructured"}}

func index(n int) string { return strconv.Itoa(n) }

func (e *editor) editRelationships(method string, v object) error {
	switch method {
	case "ADD_COMPONENT":
		if e.path != "/components" || !keys(v, "confirmedEdit", "ref", "type", "name", "version") || !e.unusedRef(v["ref"]) ||
			!name(str(v["name"])) || !version(str(v["version"])) || !slices.Contains([]string{"application", "library", "firmware", "file"}, str(v["type"])) {
			return errFacts
		}
		for _, item := range arr(e.doc["components"]) {
			if obj(item)["name"] == v["name"] && obj(item)["version"] == v["version"] {
				return errTarget
			}
		}
		return e.appendTo(e.path, object{"bom-ref": v["ref"], "type": v["type"], "name": v["name"], "version": v["version"]})
	case "ASSIGN_PRODUCT_REFERENCE":
		if e.path != "/metadata/component/bom-ref" || e.owner["bom-ref"] != nil || !keys(v, "confirmedEdit", "ref") || !e.unusedRef(v["ref"]) || !name(str(e.owner["name"])) {
			return errTarget
		}
		return e.set(e.path, v["ref"])
	case "EDIT_CONTAINMENT":
		return e.contain(v)
	}
	if !keys(v, "confirmedEdit", "from", "to") || e.path != "/dependencies" {
		return errFacts
	}
	from, to := str(v["from"]), str(v["to"])
	if from == to || e.componentRef(from) == "" || e.componentRef(to) == "" || len(arr(e.doc["compositions"])) != 0 {
		return errTarget
	}
	a := slices.Clone(arr(e.doc["dependencies"]))
	supplier, consumer := -1, -1
	for i, item := range a {
		row := obj(item)
		switch row["ref"] {
		case from:
			if supplier >= 0 || !keys(row, "ref", "dependsOn") || slices.Contains(arr(row["dependsOn"]), any(to)) {
				return errTarget
			}
			supplier = i
		case to:
			if consumer >= 0 || !keys(row, "ref", "dependsOn") {
				return errTarget
			}
			consumer = i
		}
	}
	if method == "REVERSE_EDGE" {
		if consumer < 0 {
			return errTarget
		}
		deps := arr(obj(a[consumer])["dependsOn"])
		i := slices.Index(deps, any(from))
		if i < 0 || slices.Contains(deps[i+1:], any(from)) {
			return errTarget
		}
		a[consumer] = object{"ref": to, "dependsOn": slices.Delete(slices.Clone(deps), i, i+1)}
	} else if consumer >= 0 && slices.Contains(arr(obj(a[consumer])["dependsOn"]), any(from)) {
		return errTarget
	}
	if supplier < 0 {
		a = append(a, object{"ref": from, "dependsOn": []any{to}})
	} else {
		deps := slices.Clone(arr(obj(a[supplier])["dependsOn"]))
		a[supplier] = object{"ref": from, "dependsOn": append(deps, to)}
	}
	return e.set(e.path, a)
}

func (e *editor) unusedRef(value any) bool {
	s := str(value)
	if !validText(value, 512) || strings.HasPrefix(s, "urn:") || !idPattern.MatchString(s) || e.refs[s] != 0 {
		return false
	}
	// Do not silently bind dangling endpoints, vulnerability references,
	// composition scopes or other declarations to a newly allocated identity.
	return !containsID(e.doc, s)
}

// Move a whole component between two top-level positions, retaining both
// identities, every nested field, and all existing dependency relationships.
func (e *editor) contain(v object) error {
	if e.path != "/components" || !keys(v, "confirmedEdit", "parent", "child") || !validText(v["parent"], 512) ||
		!validText(v["child"], 512) || v["parent"] == v["child"] || len(arr(e.doc["compositions"])) > 0 {
		return errTarget
	}
	c := slices.Clone(arr(e.doc["components"]))
	i, j := -1, -1
	for n, item := range c {
		switch obj(item)["bom-ref"] {
		case v["parent"]:
			i = n
		case v["child"]:
			j = n
		}
	}
	if i < 0 || j < 0 || e.refs[str(v["parent"])] != 1 || e.refs[str(v["child"])] != 1 {
		return errTarget
	}
	wrapper := object{}
	for k, val := range obj(c[i]) {
		wrapper[k] = val
	}
	wrapper["components"] = append(slices.Clone(arr(wrapper["components"])), c[j])
	c[i] = wrapper
	return e.set(e.path, slices.Delete(c, j, j+1))
}
