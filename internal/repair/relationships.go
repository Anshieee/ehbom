package repair

import (
	"slices"
	"strconv"
	"strings"
)

// Local references may name only actual declarations. A tool, annotation,
// license, or reference string itself is not a component declaration.
func (e *editor) componentRef(ref string) string {
	if !validText(ref, 512) || e.refs[ref] != 1 || strings.HasPrefix(ref, "urn:cdx:") {
		return ""
	}
	var visit func(object, string) string
	visit = func(c object, path string) string {
		if c["bom-ref"] == ref && path != "" {
			return path
		}
		for i, v := range arr(c["components"]) {
			if p := visit(obj(v), path+"/components/"+strconv.Itoa(i)); p != "" {
				return p
			}
		}
		return ""
	}
	if p := visit(obj(obj(e.doc["metadata"])["component"]), "/metadata/component"); p != "" {
		return p
	}
	return visit(e.doc, "")
}

func (e *editor) reconnect(replacement string) error {
	old, ok := get(e.doc, e.path)
	if !ok || !validText(old, 512) || strings.HasPrefix(str(old), "urn:cdx:") || e.refs[str(old)] > 0 || e.componentRef(replacement) == "" {
		return errTarget
	}
	list, _ := parent(e.path)
	row, _ := parent(list)
	entry, _ := get(e.doc, row)
	from := str(obj(entry)["ref"])
	fromPath := e.componentRef(from)
	if fromPath == "" || from == replacement {
		return errTarget
	}
	e.choose("RECONNECT_REFERENCE", "cisa:1.9", "bsi:dependencies", "cra:CRA-005")
	e.aliases = []string{list, row, fromPath + "/bom-ref", fromPath}
	// Do not repoint a second occurrence on the strength of a single answer.
	// A composition containing the same missing target must be updated in the
	// same plan or the coverage assertion would keep a dangling reference.
	sources := 0
	for _, v := range arr(e.doc["dependencies"]) {
		item := obj(v)
		if item["ref"] == old || slices.Contains(arr(item["provides"]), old) {
			return errTarget
		}
		if item["ref"] == from {
			sources++
		}
		i := 0
		for _, dep := range arr(item["dependsOn"]) {
			if dep == old {
				i++
			}
			if item["ref"] == from && dep == replacement {
				return errTarget
			}
		}
		if item["ref"] == from && i != 1 || item["ref"] != from && i != 0 {
			return errTarget
		}
	}
	if sources != 1 {
		return errTarget
	}
	if err := e.set(e.path, replacement); err != nil {
		return err
	}
	for i, v := range arr(e.doc["compositions"]) {
		j := -1
		duplicate := false
		for n, target := range arr(obj(v)["dependencies"]) {
			if target == replacement {
				duplicate = true
			}
			if target == old {
				if j >= 0 {
					return errTarget
				}
				j = n
			}
		}
		if j >= 0 {
			if duplicate {
				return errTarget
			}
			if err := e.set("/compositions/"+strconv.Itoa(i)+"/dependencies/"+strconv.Itoa(j), replacement); err != nil {
				return err
			}
		}
	}
	return nil
}

func (e *editor) checkDirectTargets(from string, value any) error {
	targets, ok := value.([]any)
	if !ok || len(targets) > 250 {
		return errFacts
	}
	seen := map[string]bool{from: true}
	for _, target := range targets {
		ref := str(target)
		if seen[ref] || e.componentRef(ref) == "" {
			return errTarget
		}
		seen[ref] = true
	}
	return nil
}

func (e *editor) dependencies(v object) error {
	addScope := keys(v, "ref", "dependsOn", "confirmedComplete", "confirmedScope") && v["confirmedScope"] == true
	if (!addScope && !keys(v, "ref", "dependsOn", "confirmedComplete")) || v["confirmedComplete"] != true {
		return errFacts
	}
	from := str(v["ref"])
	path := e.componentRef(from)
	if path == "" {
		return errTarget
	}
	if err := e.checkDirectTargets(from, v["dependsOn"]); err != nil {
		return err
	}
	for _, raw := range arr(e.doc["dependencies"]) {
		if obj(raw)["ref"] == from {
			return errTarget
		}
	}
	e.choose("ENTER_DEPENDENCIES", "bsi:dependencies")
	e.aliases = []string{path, path + "/bom-ref"}
	if path == "/metadata/component" {
		e.rules = append(e.rules, "cra:CRA-005", "cisa:1.9")
	}
	if err := e.appendTo(e.path, object{"ref": from, "dependsOn": v["dependsOn"]}); err != nil {
		return err
	}
	if addScope {
		if e.doc["specVersion"] != "1.6" {
			return errTarget
		}
		return e.recordScope(from, "complete")
	}
	return nil
}

// A containment declaration is not a declaration of dependency coverage.
// Add a new scoped composition, leaving existing assemblies untouched.
func (e *editor) coverage(v object) error {
	if !keys(v, "ref", "aggregate", "confirmedScope") || v["confirmedScope"] != true ||
		(v["aggregate"] != "complete" && v["aggregate"] != "incomplete") {
		return errFacts
	}
	ref := str(v["ref"])
	base := e.componentRef(ref)
	if base == "" {
		return errTarget
	}
	count := 0
	seen := map[string]bool{ref: true}
	for _, raw := range arr(e.doc["dependencies"]) {
		entry := obj(raw)
		if entry["ref"] != ref {
			continue
		}
		if _, ok := entry["dependsOn"].([]any); !ok {
			return errTarget
		}
		count++
		for _, to := range arr(entry["dependsOn"]) {
			if seen[str(to)] || e.componentRef(str(to)) == "" {
				return errTarget
			}
			seen[str(to)] = true
		}
	}
	if count != 1 {
		return errTarget
	}
	e.choose("ENTER_COVERAGE", "bsi:dependencies")
	e.aliases = []string{base + "/bom-ref"}
	return e.recordScope(ref, str(v["aggregate"]))
}

func (e *editor) recordScope(ref, state string) error {
	for _, raw := range arr(e.doc["compositions"]) {
		for _, dep := range arr(obj(raw)["dependencies"]) {
			if dep == ref || obj(dep)["ref"] == ref {
				return errTarget
			}
		}
	}
	return e.appendTo("/compositions", object{"aggregate": state, "dependencies": []any{ref}})
}
