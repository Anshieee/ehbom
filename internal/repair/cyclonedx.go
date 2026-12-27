package repair

import (
	"encoding/hex"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	disclosurePath = regexp.MustCompile("^/(metadata/)?properties/[0-9]+/value$")
	edgePath       = regexp.MustCompile("^/dependencies/[0-9]+/dependsOn/[0-9]+$")
	referencePath  = regexp.MustCompile("^/externalReferences/[0-9]+/(url|hashes)$")
)

func (e *editor) cycloneDX(value any) error {
	s := str(value)
	switch {
	case edgePath.MatchString(e.path):
		return e.reconnect(s)
	case e.path == "/dependencies":
		return e.dependencies(obj(value))
	case e.path == "/compositions":
		return e.coverage(obj(value))
	case disclosurePath.MatchString(e.field) && (e.base != "" || strings.HasPrefix(e.path, "/metadata/")):
		return e.disclosure(s)
	case e.base == "":
		return errTarget
	case e.field == "/licenses":
		return e.addLicense(s)
	case licenseToken.MatchString(e.field) && e.facts["method"] == "FIX_LICENSE_EXCEPTION":
		v := obj(value)
		if !keys(v, "license", "exception") || !idPattern.MatchString(str(v["license"])) || !idPattern.MatchString(str(v["exception"])) || !license(str(v["license"])) {
			return errFacts
		}
		term, ex := str(v["license"]), str(v["exception"])
		old, _ := get(e.doc, e.path)
		joined := term + " WITH " + ex
		if old != term+" AND "+ex || license(str(old)) || !license(joined) {
			return errTarget
		}
		e.aliases = []string{e.base + "/licenses"}
		return e.scalar("FIX_LICENSE_EXCEPTION", joined, "cisa:2.7", "bsi:distribution-license")
	case e.field == "/properties" && e.facts["method"] == "ENTER_EFFECTIVE_LICENSE":
		if !license(s) || e.doc["specVersion"] != "1.6" {
			return errFacts
		}
		for _, v := range arr(e.owner["properties"]) {
			n := obj(v)["name"]
			if n == "bsi:component:effectiveLicense" || n == "bsi:component:effectiveLicence" {
				return errTarget
			}
		}
		e.choose("ENTER_EFFECTIVE_LICENSE", "bsi:effective-license")
		return e.appendTo(e.path, object{"name": "bsi:component:effectiveLicense", "value": s})
	case e.field == "/properties" && e.facts["method"] == "ENTER_FILE_FACTS":
		return e.fileFacts(obj(value))
	case e.field == "" && e.facts["method"] == "REMOVE_REDUNDANT_FIELDS":
		return e.removeLinked(obj(value))
	case e.field == "/hashes":
		return e.addDigest(s)
	case digestField.MatchString(e.field):
		return e.correctHash(obj(value))
	case referencePath.MatchString(e.field):
		p, k := parent(e.path)
		item, _ := get(e.doc, p)
		kind := str(obj(item)["type"])
		if k == "hashes" {
			if kind != "source-distribution" || !webURL(str(obj(item)["url"])) || occurrences(e.owner, str(obj(item)["url"])) != 1 || !validDigest(s, 64) {
				return errTarget
			}
			e.choose("ENTER_SOURCE_DIGEST", "bsi:source-hash")
			for _, item := range arr(obj(item)["hashes"]) {
				if obj(item)["alg"] == "SHA-512" {
					return errTarget
				}
			}
			return e.appendTo(e.path, object{"alg": "SHA-512", "content": s})
		}
		if !webURL(s) || webURL(str(obj(item)["url"])) || occurrences(e.owner, s) != 0 || len(arr(obj(item)["hashes"])) > 0 {
			return errFacts
		}
		e.aliases = []string{e.base + "/externalReferences"}
		switch kind {
		case "source-distribution":
			return e.scalar("ENTER_SOURCE_URL", s, "bsi:source-uri")
		case "distribution":
			return e.scalar("ENTER_DISTRIBUTION_URL", s, "bsi:deployable-uri")
		case "rfc-9116":
			return e.scalar("ENTER_SECURITY_URL", s, "bsi:security-txt")
		case "bom":
			return e.scalar("ENTER_BOM_URL", s, "bsi:linked-sboms")
		}
	}
	return errTarget
}

// Keep the role of every existing term. CycloneDX 1.6 can represent a
// single expression OR individual licenses, never both. Only a bare ID can
// be losslessly moved from the expression representation into the latter.
func (e *editor) addLicense(s string) error {
	if !license(s) {
		return errFacts
	}
	role := "declared"
	if e.facts["method"] == "ENTER_CONCLUDED_LICENSE" {
		e.choose("ENTER_CONCLUDED_LICENSE", "bsi:distribution-license")
		role = "concluded"
	} else {
		e.choose("ENTER_DECLARED_LICENSE", "cisa:2.7", "bsi:original-license")
	}
	field, exists := e.owner["licenses"]
	previous, ok := field.([]any)
	if exists && !ok {
		return errTarget
	}
	modern := e.doc["specVersion"] == "1.6" || e.doc["specVersion"] == "1.7"
	if !modern && (role != "declared" || len(previous) > 0) {
		return errTarget
	}
	if len(previous) == 0 {
		entry := object{"expression": s}
		if modern {
			entry["acknowledgement"] = role
		}
		return e.set(e.path, []any{entry})
	}
	if !idPattern.MatchString(s) {
		return errTarget
	}
	next := slices.Clone(previous)
	for i, item := range previous {
		entry := obj(item)
		if details := obj(entry["license"]); details != nil {
			if details["acknowledgement"] == role || (role == "declared" && details["acknowledgement"] == nil) {
				return errTarget
			}
			continue
		}
		id := str(entry["expression"])
		if len(previous) != 1 || !keys(entry, "expression", "acknowledgement") || !idPattern.MatchString(id) || !license(id) ||
			(entry["acknowledgement"] != "concluded" && entry["acknowledgement"] != "declared") || entry["acknowledgement"] == role {
			return errTarget
		}
		next[i] = object{"license": object{"id": id, "acknowledgement": entry["acknowledgement"]}}
	}
	return e.set(e.path, append(next, object{"license": object{"id": s, "acknowledgement": role}}))
}

func (e *editor) disclosure(s string) error {
	p, _ := parent(e.path)
	list, idx := parent(p)
	base, _ := parent(list)
	owner, _ := get(e.doc, base)
	a := arr(obj(owner)["properties"])
	index, err := strconv.Atoi(idx)
	if err != nil || index >= len(a) || !indexPattern.MatchString(idx) {
		return errTarget
	}
	item := obj(a[index])
	k := str(item["name"])
	if !strings.HasPrefix(k, "sbom:disclosure:") {
		return errTarget
	}
	for j, raw := range a {
		if j != index && obj(raw)["name"] == k {
			return errTarget
		}
	}
	e.choose("CORRECT_DISCLOSURE", "cisa:P4")
	if s == "UNKNOWN" || s == "WITHHELD" {
		return e.set(e.path, s)
	}
	if k != "sbom:disclosure:version" || !keys(item, "name", "value") || s != "CONFIRM_VERSION:"+str(obj(owner)["version"]) || !version(str(obj(owner)["version"])) {
		return errFacts
	}
	return e.set(list, slices.Delete(slices.Clone(a), index, index+1))
}

// A BOM link is not evidence that all reachable fields are redundant. Remove
// only explicitly confirmed simple declarations, keeping the external link.
func (e *editor) removeLinked(v object) error {
	if e.doc["specVersion"] != "1.6" || !keys(v, "confirmedRedundant", "fields") || v["confirmedRedundant"] != true || len(arr(v["fields"])) == 0 {
		return errFacts
	}
	found := false
	for _, ref := range arr(e.owner["externalReferences"]) {
		if obj(ref)["type"] == "bom" && webURL(str(obj(ref)["url"])) {
			found = true
		}
	}
	if !found {
		return errTarget
	}
	e.choose("REMOVE_REDUNDANT_FIELDS", "bsi:linked-sbom-fields")
	for _, raw := range arr(v["fields"]) {
		k := str(raw)
		switch k {
		case "purl":
			if !validText(e.owner[k], 512) {
				return errTarget
			}
		case "licenses":
			if len(arr(e.owner[k])) == 0 {
				return errTarget
			}
			for _, rawEntry := range arr(e.owner[k]) {
				entry := obj(rawEntry)
				if keys(entry, "expression") && idPattern.MatchString(str(entry["expression"])) {
					continue
				}
				if keys(entry, "license") && keys(obj(entry["license"]), "id") {
					continue
				}
				return errTarget
			}
		default:
			return errTarget
		}
		if err := e.set(e.base+"/"+k, nil); err != nil {
			return err
		}
	}
	return nil
}

func validDigest(s string, bytes int) bool {
	if len(s) != 2*bytes {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
func (e *editor) addDigest(s string) error {
	if !validDigest(s, 32) || len(arr(e.owner["hashes"])) != 0 {
		return errFacts
	}
	if !executableComponent(e.owner) {
		return errTarget
	}
	e.choose("ENTER_DIGEST", "cisa:2.5", "cisa:2.6")
	return e.appendTo(e.path, object{"alg": "SHA-256", "content": s})
}

// Bind all facts to one delivered file. Never change a known declaration
// when filling a gap, or reuse a hash on a different distribution URL.
func (e *editor) fileFacts(v object) error {
	if e.doc["specVersion"] != "1.6" || !keys(v, "delivered", "filename", "executable", "archive", "structured", "url", "sha512") || v["delivered"] != true ||
		!validText(v["filename"], 255) || strings.ContainsAny(str(v["filename"]), "/\\") || v["filename"] == "." || v["filename"] == ".." ||
		!webURL(str(v["url"])) || !validDigest(str(v["sha512"]), 64) {
		return errFacts
	}
	for k, choices := range fileChoices {
		if !slices.Contains(choices, str(v[k])) {
			return errFacts
		}
	}
	props, ok := e.owner["properties"].([]any)
	if _, exists := e.owner["properties"]; exists && !ok {
		return errTarget
	}
	next := slices.Clone(props)
	for _, k := range []string{"filename", "executable", "archive", "structured"} {
		name := "bsi:component:" + k
		present := false
		for _, item := range props {
			if obj(item)["name"] == name {
				if present || obj(item)["value"] != v[k] {
					return errTarget
				}
				present = true
			}
		}
		if !present {
			next = append(next, object{"name": name, "value": v[k]})
		}
	}
	e.choose("ENTER_FILE_FACTS", "bsi:filename", "bsi:executable", "bsi:archive", "bsi:structured", "bsi:deployable-hash")
	e.aliases = []string{e.base + "/externalReferences"}
	if len(next) > len(props) {
		if err := e.set(e.path, next); err != nil {
			return err
		}
	}
	refPath := e.base + "/externalReferences"
	distribution := -1
	for i, raw := range arr(e.owner["externalReferences"]) {
		ref := obj(raw)
		if ref["type"] == "bom" {
			return errTarget
		}
		if ref["type"] == "distribution" {
			if distribution != -1 || ref["url"] != v["url"] {
				return errTarget
			}
			distribution = i
		}
	}
	hash := object{"alg": "SHA-512", "content": v["sha512"]}
	if distribution == -1 {
		return e.appendTo(refPath, object{"type": "distribution", "url": v["url"], "hashes": []any{hash}})
	}
	path := refPath + "/" + strconv.Itoa(distribution) + "/hashes"
	e.aliases = append(e.aliases, path)
	prev, _ := get(e.doc, path)
	for _, raw := range arr(prev) {
		if obj(raw)["alg"] == "SHA-512" {
			if obj(raw)["content"] != v["sha512"] {
				return errTarget
			}
			return nil
		}
	}
	return e.appendTo(path, hash)
}
