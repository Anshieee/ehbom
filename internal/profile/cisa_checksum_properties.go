package profile

import (
	"regexp"
	"strings"
)

// These properties describe the executable itself. Keep the namespace and field
// family together so a digest is never paired with another producer's algorithm.
type checksumFields struct {
	value, algorithm, encoding cisaProperty
	ambiguous                  bool
}

var hexDeclaration = regexp.MustCompile(`(?i)^(?:(?:lowercase |uppercase )?hex(?:adecimal)?(?: ascii)?|(?:the |this |the following )?(?:checksum|digest) (?:is|uses) (?:lowercase |uppercase )?hexadecimal(?: ascii)? (?:over|for) (?:the |this )?(?:target )?executable(?: component| artifact| file)?|(?:the following |this )?(?:lowercase |uppercase )?hexadecimal (?:checksum|digest) (?:was |is )?(?:computed|calculated) (?:over|for) (?:the |this )?(?:target )?executable(?: component| artifact| file)?)\.?$`)

func executableChecksumProperties(component Object, path string) []checksumFields {
	var groups []checksumFields
	byFamily := map[string]int{}
	for i, raw := range arr(component["properties"]) {
		property := obj(raw)
		name := text(property, "name")
		local := cisaLocalPropertyName(name)
		separator := strings.LastIndexByte(local, '-')
		if separator < 0 {
			continue
		}
		prefix, field := local[:separator], local[separator+1:]
		if prefix != "executable-checksum" && prefix != "executable-hash" && prefix != "executable-digest" {
			continue
		}
		if field != "value" && field != "algorithm" && field != "encoding" {
			continue
		}
		family := name[:strings.LastIndexByte(name, ':')+1] + prefix
		index, ok := byFamily[family]
		if !ok {
			index = len(groups)
			byFamily[family] = index
			groups = append(groups, checksumFields{})
		}
		group := &groups[index]
		target := &group.value
		switch field {
		case "algorithm":
			target = &group.algorithm
		case "encoding":
			target = &group.encoding
		}
		if target.pointer != "" {
			group.ambiguous = true
		} else {
			*target = cisaProperty{strings.TrimSpace(text(property, "value")), cisaPointer(bsiIndex(path+"/properties", i) + "/value")}
		}
	}
	// A second family containing only metadata may describe the same digest.
	// Without a binding it can neither supply its algorithm nor prove an omission.
	for _, group := range groups {
		if group.value.pointer == "" && group.algorithm.pointer != "" {
			for i := range groups {
				if groups[i].algorithm.pointer == "" {
					groups[i].ambiguous = true
				}
			}
			break
		}
	}
	return groups
}

func (fields checksumFields) observation(id string) (standardEvidence, bool) {
	if fields.value.pointer == "" {
		return standardEvidence{}, false
	}
	item := standardEvidence{JSONPointer: fields.value.pointer}
	if fields.ambiguous {
		item.Status, item.Code = ruleUnassessed, "COMPONENT_DECLARATION_NEEDS_REVIEW"
		return item, true
	}
	if id == "2.6" {
		alg := fields.algorithm.value
		if fields.algorithm.pointer != "" {
			item.JSONPointer = fields.algorithm.pointer
		}
		item.Actual = cisaBounded(alg)
		switch strings.ToLower(alg) {
		case "", "base64", "base64url", "base32", "base16", "hex", "hexadecimal", "utf-8":
			item.Status, item.Code = ruleFailed, "HASH_ALGORITHM_MISSING_OR_INVALID"
		default:
			item = cisaHashDeclaration(id, Object{"alg": alg}, "")
			if fields.algorithm.pointer != "" {
				item.JSONPointer = fields.algorithm.pointer
			}
		}
		return item, true
	}
	if fields.value.value == "" {
		item.Status, item.Code = ruleFailed, "DECLARATION_MISSING_OR_INVALID"
	} else if !hexDeclaration.MatchString(fields.encoding.value) {
		item.Status, item.Code = ruleUnassessed, "HASH_ENCODING_NOT_VERIFIED"
	} else {
		item = cisaHashDeclaration(id, Object{"content": fields.value.value, "alg": fields.algorithm.value}, "")
		item.JSONPointer = fields.value.pointer
	}
	return item, true
}
