package profile

import (
	"regexp"
	"strings"
)

// Property namespaces belong to publishers. Recognize the field on its owner,
// and accept only complete, attributable statements about that field.
var licensePropertyName = regexp.MustCompile("^(component-)?licen[cs]e(-disclosure|-status)?$")

const licenseSubject = `(component('s)? licen[cs]e( information)?|licen[cs]e( information)? (of|for) (this|the) component)`
const author = `(the )?(sbom )?author`

var unknownLicenseStatement = regexp.MustCompile(`(?i)^(` + author + ` (does not know|is unaware of) (the )?` + licenseSubject +
	`|(the |this )?(component('s)? )?licen[cs]e( information)? is unknown( to ` + author + `)?)\.?$`)

var withheldLicenseStatement = regexp.MustCompile(`(?i)^` + author + ` (deliberately |intentionally )?(withholds|is withholding) (the )?` + licenseSubject + `\.?$`)

// Certify silence only in an inventory composed exclusively of structural and identity fields.
// Text, extensions or linked material outside those fields can supply context we cannot interpret.
func inventoryWithoutNotes(value any) bool {
	switch node := value.(type) {
	case map[string]any:
		for key, child := range node {
			switch key {
			case "$schema", "bomFormat", "specVersion", "serialNumber", "version", "timestamp",
				"type", "group", "name", "bom-ref", "ref", "purl", "cpe":
				// These values identify things, they do not convey field disclosures.
			case "metadata", "component", "components", "dependencies", "dependsOn", "provides":
				if !inventoryWithoutNotes(child) {
					return false
				}
			default:
				return false
			}
		}
	case []any:
		for _, child := range node {
			if !inventoryWithoutNotes(child) {
				return false
			}
		}
	}
	return true
}

func assessCycloneDXLicenses(doc *Document) standardRule {
	plainInventory := inventoryWithoutNotes(doc.Raw)
	return scopedComponentRule(doc, "2.7", func(component Object, path string, record func(standardEvidence)) {
		licenses := arr(component["licenses"])
		for i, entry := range licenses {
			choice := obj(entry)
			base := bsiIndex(path+"/licenses", i)
			field, value := "", text(choice, "expression")
			if _, present := choice["expression"]; present {
				field = "/expression"
			}
			if license := obj(choice["license"]); license != nil {
				field = "/license"
				for _, key := range []string{"id", "url", "name"} {
					if v := strings.TrimSpace(text(license, key)); v != "" {
						field, value = "/license/"+key, v
						break
					}
				}
			}
			record(cisaLicenseEntry(value, base+field))
		}
		if len(licenses) != 0 {
			return
		}
		found := false
		for i, ref := range arr(component["externalReferences"]) {
			if r := obj(ref); text(r, "type") == "license" {
				record(cisaLicenseEntry(text(r, "url"), bsiIndex(path+"/externalReferences", i)+"/url"))
				found = true
			}
		}
		if found {
			return
		}
		if len(arr(component["properties"])) > 0 {
			owner := newDeclarationOwner(path, false)
			owner.properties(component)
			if marker := owner.Fields["2.7"]; marker.Marker == disclosureConflict {
				record(standardEvidence{Status: ruleFailed, Code: disclosureConflict, JSONPointer: marker.MarkerPointer})
				return
			}
		}
		missingPointer := path
		for i, entry := range arr(component["properties"]) {
			property := obj(entry)
			local := cisaLocalPropertyName(text(property, "name"))
			if !licensePropertyName.MatchString(local) {
				continue
			}
			value := strings.TrimSpace(text(property, "value"))
			if value == "" {
				if missingPointer == path {
					missingPointer = bsiIndex(path+"/properties", i) + "/value"
				}
				continue
			}
			item := standardEvidence{Status: ruleUnassessed, Code: "LICENSE_TERMS_NOT_VERIFIED",
				JSONPointer: cisaPointer(bsiIndex(path+"/properties", i) + "/value")}
			if strings.EqualFold(value, "unknown") || unknownLicenseStatement.MatchString(value) {
				item.Status, item.Code, item.Disclosure = rulePassed, "LICENSE_UNKNOWN_DISCLOSED", "UNKNOWN"
			} else if strings.EqualFold(value, "withheld") || withheldLicenseStatement.MatchString(value) {
				item.Disclosure = "WITHHELD"
			}
			record(item)
			found = true
		}
		if !found {
			missing := standardEvidence{Status: ruleFailed, Code: "DECLARATION_MISSING_OR_INVALID", JSONPointer: cisaPointer(missingPointer)}
			if plainInventory {
				missing.Disclosure = "NO_DISCLOSURE"
			}
			record(missing)
		}
	})
}

func cisaLicenseEntry(value, path string) standardEvidence {
	value = strings.TrimSpace(value)
	item := standardEvidence{JSONPointer: cisaPointer(path)}
	switch {
	case value == "":
		item.Status, item.Code = ruleFailed, "DECLARATION_MISSING_OR_INVALID"
	case strings.EqualFold(value, "unknown"):
		item.Status, item.Code = rulePassed, "LICENSE_UNKNOWN_DISCLOSED"
	case cisaUnknown(value):
		item.Status, item.Code = ruleUnassessed, "VALUE_EXPLICITLY_UNKNOWN"
	default:
		item.Status, item.Code, _ = assessLicenseValue(value)
	}
	return item
}
