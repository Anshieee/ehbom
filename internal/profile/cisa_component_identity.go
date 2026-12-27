package profile

import (
	"regexp"
	"strings"

	purl "github.com/package-url/packageurl-go"
)

var identifierPropertyNames = []string{"component-id", "component-identifier", "component-uuid", "issued-component-id", "issuer-component-id", "producer-component-id", "software-identifier", "component-software-identifiers"}

var producerPropertyNames = []string{"producer", "component-producer", "component-creator", "provenance", "component-provenance"}

const inventoryIndex = `((database|inventory|table) )?(row (number|index|id)|index)`

var declaredIndex = regexp.MustCompile(`(?i)^([a-z0-9_.-]+) is (only |just )?(a |an |the )?` + inventoryIndex + `$`)
var nameUsesIndex = regexp.MustCompile(`(?i)^(the )?(component )?name( field)? (contains|uses|is|records) (that |the |this )?` + inventoryIndex + `$`)

func cisaComponentName(component Object, path string) standardEvidence {
	name := strings.TrimSpace(text(component, "name"))
	item := standardEvidence{Status: rulePassed, Code: "COMPONENT_NAME_DECLARED", JSONPointer: cisaPointer(path + "/name")}
	if name == "" || cisaUnknown(name) {
		item.Status, item.Code = ruleFailed, "DECLARATION_MISSING_OR_INVALID"
		if _, exists := component["name"]; !exists {
			item.JSONPointer = cisaPointer(path)
		}
		return item
	}
	for _, p := range cisaProperties(component, path, "component-name", "name", "database-index", "inventory-index", "row-number", "row-index") {
		parts := strings.Split(strings.TrimSuffix(p.value, "."), ". ")
		if len(parts) != 2 {
			continue
		}
		index := declaredIndex.FindStringSubmatch(parts[0])
		if len(index) > 1 && index[1] == name && nameUsesIndex.MatchString(parts[1]) {
			item.Status, item.Code = ruleFailed, "NAME_IS_INVENTORY_INDEX"
			return item
		}
	}
	return item
}

var unknownProvenance = regexp.MustCompile(`(?i)^((this|the) component is (of )?unknown provenance|(the |this )?(component )?(producer|creator|provenance) is unknown( to ` + author + `)?)$`)
var producerNotKnown = regexp.MustCompile(`(?i)^` + author + ` (has no information (about|identifying)|cannot identify|does not know) (its |the |this component[’']s )?(original )?(producer|creator|maintainer|upstream project)(,? (or |and )?(producer|creator|maintainer|upstream project))*$`)

// Several contributors can legitimately share a role. An inconsistency is
// provable only for exclusive claims about this component and distinct parties.
var soleProducer = regexp.MustCompile(`(?i)^(?:the )?(?:sole|only|exclusive) (?:producer|creator|manufacturer)(?: of (?:the|this)(?: same)? component)?(?: is |: *)([\pL\pN][\pL\pN .,‘’'&()-]{0,160})$`)
var distinctParties = regexp.MustCompile(`(?i)\. (?:these|the two|both) (?:organi[sz]ations|companies|entities|producers|parties) are (?:distinct|different|separate)\.?$`)
var conditionalParty = regexp.MustCompile(`(?i)\b(if|unless|possibly|perhaps|may|might|or|except)\b`)

func conflictingProducers(properties []cisaProperty) (standardEvidence, bool) {
	var first, second string
	explicitlyDistinct := false
	for _, property := range properties {
		statement := distinctParties.ReplaceAllString(property.value, "")
		name := soleProducer.FindStringSubmatch(strings.TrimRight(statement, ". "))
		if len(name) == 0 || conditionalParty.MatchString(name[1]) {
			continue
		}
		explicitlyDistinct = explicitlyDistinct || statement != property.value
		normalized := strings.ToLower(strings.Join(strings.Fields(name[1]), " "))
		if first == "" {
			first = normalized
		} else if normalized != first {
			second = property.pointer
		}
	}
	if explicitlyDistinct && second != "" {
		return standardEvidence{Status: ruleFailed, Code: "CONFLICTING_EXCLUSIVE_PRODUCERS", JSONPointer: second}, true
	}
	return standardEvidence{}, false
}

var distributorOnly = regexp.MustCompile(`(?i)^[\pL\pN][\pL\pN .‘’'&()-]{0,160} (?:merely|only|solely) (?:supplies|distributes|redistributes) (?:the|this) (?:artifact|component|package|software) and (?:did not|does not) (?:create|develop|produce|author) (?:it|this (?:component|package|software))\.?$`)

func cisaProducer(component Object, path string) standardEvidence {
	properties := cisaProperties(component, path, producerPropertyNames...)
	if item, conflict := conflictingProducers(properties); conflict {
		return item
	}
	var incomplete *standardEvidence
	for _, key := range []string{"manufacturer", "author", "authors"} {
		base := path + "/" + key
		var names []standardEvidence
		add := func(name, pointer string) {
			if strings.TrimSpace(name) != "" {
				status, code := rulePassed, "COMPONENT_PRODUCER_DECLARED"
				if cisaUnknown(name) {
					status, code = ruleUnassessed, "VALUE_EXPLICITLY_UNKNOWN"
				}
				names = append(names, standardEvidence{Status: status, Code: code, JSONPointer: cisaPointer(pointer)})
			}
		}
		switch key {
		case "manufacturer":
			add(text(obj(component[key]), "name"), base+"/name")
		case "author":
			add(text(component, key), base)
		case "authors":
			for i, entity := range arr(component[key]) {
				add(text(obj(entity), "name"), bsiIndex(base, i)+"/name")
			}
		}
		for _, item := range names {
			if item.Status == rulePassed {
				if key != "manufacturer" {
					return standardEvidence{Status: ruleUnassessed, Code: "AUTHOR_ROLE_UNCONFIRMED", JSONPointer: cisaPointer(base)}
				}
				return item
			}
		}
		if len(names) > 0 && incomplete == nil {
			incomplete = &names[0]
		}
		if key == "manufacturer" && len(obj(component[key])) > 0 && incomplete == nil {
			incomplete = &standardEvidence{Status: ruleUnassessed, Code: "COMPONENT_DECLARATION_NEEDS_REVIEW", JSONPointer: cisaPointer(base)}
		}
	}
	if incomplete != nil {
		return *incomplete
	}
	if len(properties) > 0 {
		p := properties[0]
		parts := strings.Split(strings.TrimSuffix(p.value, "."), ". ")
		item := standardEvidence{Status: ruleUnassessed, Code: "COMPONENT_DECLARATION_NEEDS_REVIEW", JSONPointer: p.pointer}
		unknown := strings.EqualFold(parts[0], "unknown") || unknownProvenance.MatchString(parts[0])
		if len(properties) == 1 && unknown && (len(parts) == 1 || len(parts) == 2 && producerNotKnown.MatchString(parts[1])) {
			item.Status, item.Code = rulePassed, "UNKNOWN_PROVENANCE_DISCLOSED"
		}
		return item
	}
	for _, declaration := range cisaProperties(component, path, "distributor", "component-distributor", "supplier", "component-supplier") {
		if distributorOnly.MatchString(declaration.value) && !conditionalParty.MatchString(declaration.value) {
			return standardEvidence{Status: ruleFailed, Code: "SUPPLIER_DOES_NOT_IDENTIFY_PRODUCER", JSONPointer: declaration.pointer}
		}
	}
	return standardEvidence{Status: ruleFailed, Code: "DECLARATION_MISSING_OR_INVALID", JSONPointer: cisaPointer(path)}
}

const uuidText = `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`

var identifierIsInventoryPosition = regexp.MustCompile(`(?i)^(the )?(reported |current )?(component |software )?(id|identifier) (is|records|contains) (its |the )?(consecutive )?(position|row number|index)( (in|of) (this|the) (sbom|table|inventory))?(,? [0-9]+)?\.?$`)
var uuidValue = regexp.MustCompile(`(?i)^(urn:uuid:)?` + uuidText + `$`)
var uuidStatement = regexp.MustCompile(`(?i)^(the )?((producer|vendor|issuer|organization)[ -](issued|assigned) )?(component |software )?(lookup key|identifier|id|uuid)( for (this|the target) [a-z][a-z -]{0,40})? is (?P<identifier>(urn:uuid:)?` + uuidText + `)\. (it|this identifier) identifies (this|the target) (component|software)\.?$`)

func cisaComponentIdentifier(c Object, path string) standardEvidence {
	item := standardEvidence{Status: rulePassed, Code: "COMPONENT_IDENTIFIER_DECLARED"}
	for _, key := range []string{"purl", "cpe"} {
		if value := text(c, key); value != "" {
			item.JSONPointer = cisaPointer(path + "/" + key)
			if key == "purl" {
				if parsed, err := purl.FromString(value); err != nil {
					item.Status, item.Code = ruleFailed, "INVALID_PURL"
				} else if !plausiblePackageOwner(c, parsed) {
					item.Status, item.Code = ruleUnassessed, "IDENTIFIER_OWNER_UNCONFIRMED"
				}
			} else if !validCPE(value) {
				item.Status, item.Code = ruleFailed, "INVALID_CPE"
			}
			return item
		}
	}
	for _, key := range []string{"swhid", "omniborId"} {
		for i, v := range arr(c[key]) {
			if cisaIntrinsicID.MatchString(str(v)) {
				item.JSONPointer = cisaPointer(bsiIndex(path+"/"+key, i))
				return item
			}
		}
	}
	if tag := text(obj(c["swid"]), "tagId"); tag != "" {
		item.JSONPointer = cisaPointer(path + "/swid/tagId")
		if !concreteCisaValue(tag) || !strings.EqualFold(strings.TrimSpace(text(obj(c["swid"]), "name")), strings.TrimSpace(text(c, "name"))) {
			item.Status, item.Code = ruleUnassessed, "IDENTIFIER_OWNER_UNCONFIRMED"
		}
		return item
	}
	properties := cisaProperties(c, path, identifierPropertyNames...)
	for _, p := range properties {
		value := p.value
		if identifierIsInventoryPosition.MatchString(value) {
			return standardEvidence{Status: ruleFailed, Code: "IDENTIFIER_IS_INVENTORY_INDEX", JSONPointer: p.pointer}
		}
		if groups := uuidStatement.FindStringSubmatch(value); groups != nil {
			value = groups[uuidStatement.SubexpIndex("identifier")]
		}
		if uuidValue.MatchString(value) && strings.TrimPrefix(strings.ToLower(value), "urn:uuid:") != "00000000-0000-0000-0000-000000000000" {
			item.JSONPointer = p.pointer
			return item
		}
	}
	if len(properties) > 0 {
		return standardEvidence{Status: ruleUnassessed, Code: "IDENTIFIER_SCHEME_NOT_VERIFIED", JSONPointer: properties[0].pointer}
	}
	return standardEvidence{Status: ruleFailed, Code: "DECLARATION_MISSING_OR_INVALID", JSONPointer: cisaPointer(path)}
}

func plausiblePackageOwner(component Object, coordinate purl.PackageURL) bool {
	name := strings.TrimSpace(text(component, "name"))
	if coordinate.Type != "generic" || !concreteCisaValue(name) || strings.EqualFold(name, coordinate.Name) {
		return true
	}
	return coordinate.Namespace != "" && strings.EqualFold(name, coordinate.Namespace+"/"+coordinate.Name)
}

// These fields have distinct source owners. A provider display name can collide
// across components; use the original component for both the rule and its evidence.
func assessCycloneDXIdentity(doc *Document, id string, assess func(Object, string) standardEvidence) standardRule {
	return scopedComponentRule(doc, id, func(c Object, path string, record func(standardEvidence)) {
		record(assess(c, path))
	})
}
