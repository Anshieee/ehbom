package repair

import "slices"

func fieldsAllowed(record object, names ...string) bool {
	for key := range record {
		if !slices.Contains(names, key) {
			return false
		}
	}
	return true
}

// Migrate one legacy tool to the newer component representation. No other
// model change is inferred. This closed source subset has no license roles,
// extension fields, links, or tool properties that might be lost in conversion.
func (e *editor) convert(v object) error {
	old := str(e.doc["specVersion"])
	if old != "1.4" && old != "1.5" || !keys(v, "source", "target", "application", "version", "confirmedMigration") ||
		v["source"] != old || v["target"] != "1.6" || v["confirmedMigration"] != true || !name(str(v["application"])) || !version(str(v["version"])) {
		return errFacts
	}
	if !fieldsAllowed(e.doc, "$schema", "bomFormat", "specVersion", "serialNumber", "version", "metadata", "components", "dependencies") {
		return errTarget
	}
	metadata := obj(e.doc["metadata"])
	tools := arr(metadata["tools"])
	if !fieldsAllowed(metadata, "timestamp", "tools", "authors", "component", "manufacturer") || len(tools) != 1 {
		return errTarget
	}
	tool := obj(tools[0])
	if !keys(tool, "name", "version") || tool["name"] != v["application"] || tool["version"] != v["version"] {
		return errTarget
	}
	validComponent := func(c object) bool {
		return fieldsAllowed(c, "type", "bom-ref", "group", "name", "version", "purl", "description") &&
			slices.Contains([]string{"application", "library", "firmware", "file"}, str(c["type"])) && name(str(c["name"])) &&
			(c["bom-ref"] == nil || e.refs[str(c["bom-ref"])] == 1)
	}
	if metadata["component"] != nil && !validComponent(obj(metadata["component"])) {
		return errTarget
	}
	for _, item := range arr(e.doc["components"]) {
		if !validComponent(obj(item)) {
			return errTarget
		}
	}
	for _, raw := range arr(e.doc["dependencies"]) {
		row := obj(raw)
		if !keys(row, "ref", "dependsOn") || e.componentRef(str(row["ref"])) == "" {
			return errTarget
		}
		for _, to := range arr(row["dependsOn"]) {
			if e.componentRef(str(to)) == "" {
				return errTarget
			}
		}
	}
	if existing, ok := e.doc["$schema"]; ok {
		const prefix = "http://cyclonedx.org/schema/bom-"
		if existing != prefix+old+".schema.json" {
			return errTarget
		}
		if err := e.set("/$schema", prefix+"1.6.schema.json"); err != nil {
			return err
		}
	}
	e.choose("MIGRATE_LEGACY_TOOL_MODEL", "bsi:format-version")
	if err := e.set(e.path, "1.6"); err != nil {
		return err
	}
	application := object{"type": "application", "name": tool["name"], "version": tool["version"]}
	return e.set("/metadata/tools", object{"components": []any{application}})
}
