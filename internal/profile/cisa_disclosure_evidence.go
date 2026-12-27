package profile

import (
	"regexp"
	"strings"
)

const (
	disclosureUnknown   = "UNKNOWN"
	disclosureWithheld  = "WITHHELD"
	disclosureAmbiguous = "AMBIGUOUS_DISCLOSURE"
	disclosureConflict  = "CONFLICTING_DISCLOSURE"
)

type disclosureField struct {
	property *regexp.Regexp
	passive  *regexp.Regexp
	active   *regexp.Regexp
}

func newDisclosureField(property, subject string) disclosureField {
	subject = "(?:" + subject + ")"
	return disclosureField{
		property: regexp.MustCompile("^(?:" + property + ")(?:-status|-disclosure)?$"),
		passive:  regexp.MustCompile(`(?i)^(?:the |this )?` + subject + ` (?:is|are) (?P<disposition>unknown|withheld)(?: to ` + author + `)?$`),
		active:   regexp.MustCompile(`(?i)^` + author + ` (?:deliberately |intentionally )?(?P<verb>withholds|is withholding|does not know|is unaware of) (?:the |this )?` + subject + `$`),
	}
}

var (
	authorDisclosure    = newDisclosureField("sbom-author|author", `(?:sbom )?author(?: identity)?|identity of the (?:author|operator|person|organi[sz]ation) who (?:created|generated|amended) (?:this|the) sbom`)
	toolDisclosure      = newDisclosureField("(?:sbom-)?(?:generator|tool)(?:-name)?", `(?:(?:sbom )?(?:generator|tool)|generator tool) name|name of the (?:generator|tool)`)
	timestampDisclosure = newDisclosureField("sbom-timestamp|timestamp", `(?:sbom )?timestamp|time of the last (?:change|update) to (?:this|the) sbom`)
	nameDisclosure      = newDisclosureField("component-name|name", `producer[- ]assigned name|component name|name of (?:this|the) component`)
	relationDisclosure  = newDisclosureField("component-dependencies|component-dependency-relationships|dependencies", `(?:operational |direct )?(?:dependencies|dependency relationships)(?: of (?:this|the) component)?`)
	licenseDisclosure   = newDisclosureField("(?:component-)?licen[cs]e", licenseSubject+`|licen[cs]e(?: information)?`)
	redactionMarker     = regexp.MustCompile(`(?i)^(?:withheld|redacted) is a redaction marker$`)
)

func (field disclosureField) disposition(value string) string {
	value = strings.TrimSuffix(strings.TrimSpace(value), ".")
	switch strings.ToLower(value) {
	case "unknown":
		return disclosureUnknown
	case "withheld":
		return disclosureWithheld
	case "n/a", "not applicable":
		return disclosureAmbiguous
	}
	if len(value) > 512 {
		return ""
	}
	if statement, note, ok := strings.Cut(value, ". "); ok && redactionMarker.MatchString(note) {
		value = statement
	}
	if match := field.passive.FindStringSubmatch(value); match != nil {
		return strings.ToUpper(match[field.passive.SubexpIndex("disposition")])
	}
	if match := field.active.FindStringSubmatch(value); match != nil {
		switch strings.ToLower(match[field.active.SubexpIndex("verb")]) {
		case "withholds", "is withholding":
			return disclosureWithheld
		default:
			return disclosureUnknown
		}
	}
	return ""
}

func concreteCisaValue(value string) bool {
	return strings.TrimSpace(value) != "" && !cisaUnknown(value)
}

func namedCisaEntity(entries []any) bool {
	for _, entry := range entries {
		if concreteCisaValue(text(obj(entry), "name")) {
			return true
		}
	}
	return false
}

func declaredCisaLicense(c Object) bool {
	for _, entry := range arr(c["licenses"]) {
		choice := obj(entry)
		license := obj(choice["license"])
		for _, value := range []string{text(choice, "expression"), text(license, "id"), text(license, "name"), text(license, "url")} {
			if concreteCisaValue(value) {
				return true
			}
		}
	}
	for _, ref := range arr(c["externalReferences"]) {
		reference := obj(ref)
		if text(reference, "type") == "license" && concreteCisaValue(text(reference, "url")) {
			return true
		}
	}
	return false
}

func (result *standardValidation) collectDeclarations(doc *Document) {
	var review, disclosed []standardEvidence
	result.Declarations.Owners = []declarationOwner{}
	record := func(owner declarationOwner, component string) {
		result.Declarations.Total++
		if len(result.Declarations.Owners) < 32 && len(owner.Owner) <= 512 {
			result.Declarations.Owners = append(result.Declarations.Owners, owner)
		}
		for _, field := range declarationOrder {
			entry, exists := owner.Fields[field]
			if !exists || entry.Marker == "" || entry.Marker == "NOT_ASSESSED" || entry.MarkerPointer == "" {
				continue
			}
			item := standardEvidence{Field: field, Code: entry.Marker, Status: rulePassed, Component: cisaBounded(component),
				JSONPointer: entry.MarkerPointer, Provider: "embedharbor"}
			if item.Code == disclosureUnknown || item.Code == disclosureWithheld {
				if len(disclosed) < 100 {
					disclosed = append(disclosed, item)
				}
			} else if len(review) < 100 {
				item.Status = ruleFailed
				review = append(review, item)
			}
		}
	}
	switch {
	case doc.Format == "CycloneDX":
		cycloneDeclarations(doc, record)
	case doc.Encoding == "JSON-LD":
		spdxGraphDeclarations(doc, record)
	default:
		spdxPackageDeclarations(doc, record)
	}
	result.Disclosures = append(review, disclosed[:min(100-len(review), len(disclosed))]...)
}
