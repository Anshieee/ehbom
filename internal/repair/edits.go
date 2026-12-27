package repair

import (
	"regexp"
	"slices"
	"strings"
)

var (
	affectedRef  = regexp.MustCompile("^/vulnerabilities/[0-9]+/affects/[0-9]+/ref$")
	licenseURL   = regexp.MustCompile("^/licenses/[0-9]+/license/url$")
	licenseToken = regexp.MustCompile("^/licenses/[0-9]+/expression$")
	digestList   = regexp.MustCompile("^/externalReferences/[0-9]+/hashes$")
)

// These actions are initiated by the issuer. They have no assessment credit,
// even if the new declarations also happen to improve some rule statuses.
func editMethods() []string {
	return []string{"EDIT_GENERATOR", "EDIT_TIMESTAMP", "EDIT_COMPONENT_NAME", "EDIT_RELEASE_VERSION",
		"EDIT_EXTERNAL_URL", "EDIT_AFFECTED_REFERENCE", "EDIT_TERMS_URL", "EDIT_LICENSE_TOKEN",
		"EDIT_FILE_PROPERTY", "MOVE_DIGEST_BINDING", "ADD_COMPONENT", "ADD_EDGE", "REVERSE_EDGE",
		"EDIT_CONTAINMENT", "ASSIGN_PRODUCT_REFERENCE", "ENTER_EFFECTIVE_LICENSE", "ENTER_SOURCE_DIGEST", "NAME_PROPRIETARY_LICENSE"}
}

func (e *editor) edit(method string, v object) error {
	e.choose(method)
	if method == "EDIT_GENERATOR" && toolField.MatchString(e.path) {
		return e.editGenerator(v)
	}
	if v["confirmedEdit"] != true {
		return errFacts
	}
	switch method {
	case "ADD_COMPONENT", "ADD_EDGE", "REVERSE_EDGE", "EDIT_CONTAINMENT", "ASSIGN_PRODUCT_REFERENCE":
		return e.editRelationships(method, v)
	case "MOVE_DIGEST_BINDING":
		return e.moveDigest(v)
	case "NAME_PROPRIETARY_LICENSE":
		if e.base == "" || e.field != "/licenses" || !keys(v, "confirmedEdit", "name") || !name(str(v["name"])) || license(str(v["name"])) || len(arr(e.owner["licenses"])) > 0 {
			return errTarget
		}
		item := object{"name": v["name"]}
		if e.doc["specVersion"] == "1.6" || e.doc["specVersion"] == "1.7" {
			item["acknowledgement"] = "declared"
		}
		return e.appendTo(e.path, object{"license": item})
	case "ENTER_EFFECTIVE_LICENSE", "ENTER_SOURCE_DIGEST":
		if !keys(v, "confirmedEdit", "declaration") || e.base == "" ||
			method == "ENTER_EFFECTIVE_LICENSE" && e.field != "/properties" ||
			method == "ENTER_SOURCE_DIGEST" && !digestList.MatchString(e.field) {
			return errFacts
		}
		return e.cycloneDX(v["declaration"])
	}
	raw, present := get(e.doc, e.path)
	if !keys(v, "previous", "replacement", "confirmedEdit") || !validText(v["replacement"], 512) ||
		(present && (!validText(v["previous"], 512) || raw != v["previous"])) ||
		(!present && (method != "EDIT_TERMS_URL" || v["previous"] != nil)) {
		return errFacts
	}
	s := str(v["replacement"])
	p, _ := parent(e.path)
	item, _ := get(e.doc, p)
	row := obj(item)
	switch method {
	case "EDIT_TIMESTAMP":
		if e.path != "/metadata/timestamp" || !instant(str(raw)) || !instant(s) {
			return errTarget
		}
	case "EDIT_COMPONENT_NAME":
		if e.base == "" || e.field != "/name" || !name(str(raw)) || !name(s) || e.owner["purl"] != nil || e.owner["cpe"] != nil {
			return errTarget
		}
	case "EDIT_RELEASE_VERSION":
		if e.path != "/metadata/component/version" || !version(str(raw)) || !version(s) || e.owner["purl"] != nil || e.owner["cpe"] != nil || len(arr(e.owner["hashes"])) != 0 ||
			len(arr(e.owner["externalReferences"])) != 0 {
			return errTarget
		}
	case "EDIT_EXTERNAL_URL":
		if !referencePath.MatchString(e.field) || !strings.HasSuffix(e.path, "/url") || !webURL(str(raw)) || !webURL(s) || len(arr(row["hashes"])) > 0 ||
			!slices.Contains([]string{"bom", "source-distribution", "distribution", "rfc-9116", "security-contact"}, str(row["type"])) {
			return errTarget
		}
		owner := e.owner
		if e.base == "" {
			owner = e.doc
		}
		if occurrences(owner, str(raw)) != 1 || occurrences(owner, s) != 0 {
			return errTarget
		}
	case "EDIT_AFFECTED_REFERENCE":
		if !affectedRef.MatchString(e.path) || e.componentRef(s) == "" || e.componentRef(str(raw)) == "" || !keys(row, "ref") {
			return errTarget
		}
		list, _ := parent(p)
		a, _ := get(e.doc, list)
		count := 0
		for _, entry := range arr(a) {
			if obj(entry)["ref"] == s {
				return errTarget
			}
			if obj(entry)["ref"] == raw {
				count++
			}
		}
		if count != 1 {
			return errTarget
		}
	case "EDIT_TERMS_URL":
		if e.base == "" || !licenseURL.MatchString(e.field) || !name(str(row["name"])) || row["id"] != nil || !webURL(s) || present && !webURL(str(raw)) {
			return errTarget
		}
	case "EDIT_LICENSE_TOKEN":
		if e.base == "" || !licenseToken.MatchString(e.field) || !strings.HasPrefix(str(raw), "LicenseRef-") ||
			!idPattern.MatchString(str(raw)) || !idPattern.MatchString(s) || !license(s) || row["acknowledgement"] != "concluded" {
			return errTarget
		}
	case "EDIT_FILE_PROPERTY":
		prop := str(row["name"])
		if e.base == "" || !disclosurePath.MatchString(e.field) || !strings.HasPrefix(e.field, "/properties/") || !keys(row, "name", "value") ||
			!slices.Contains(fileChoices[strings.TrimPrefix(prop, "bsi:component:")], s) || !strings.HasPrefix(prop, "bsi:component:") {
			return errTarget
		}
		count := 0
		for _, entry := range arr(e.owner["properties"]) {
			if obj(entry)["name"] == prop {
				count++
			}
		}
		if count != 1 {
			return errTarget
		}
	default:
		return errTarget
	}
	return e.set(e.path, s)
}

func (e *editor) moveDigest(v object) error {
	if e.base == "" || !digestList.MatchString(e.field) || !keys(v, "confirmedEdit", "fromURL", "toURL", "sha512") ||
		!validDigest(str(v["sha512"]), 64) || !webURL(str(v["fromURL"])) || !webURL(str(v["toURL"])) || v["fromURL"] == v["toURL"] ||
		occurrences(e.owner, str(v["fromURL"])) != 1 || occurrences(e.owner, str(v["toURL"])) != 1 {
		return errFacts
	}
	p, _ := parent(e.path)
	item, _ := get(e.doc, p)
	from := obj(item)
	hashes := arr(from["hashes"])
	if from["type"] != "distribution" || from["url"] != v["fromURL"] || len(hashes) != 1 || !keys(obj(hashes[0]), "alg", "content") ||
		obj(hashes[0])["alg"] != "SHA-512" || obj(hashes[0])["content"] != v["sha512"] {
		return errTarget
	}
	for i, entry := range arr(e.owner["externalReferences"]) {
		to := obj(entry)
		if to["url"] == v["toURL"] && to["type"] == "distribution" && len(arr(to["hashes"])) == 0 {
			if err := e.set(e.path, nil); err != nil {
				return err
			}
			return e.set(e.base+"/externalReferences/"+index(i)+"/hashes", hashes)
		}
	}
	return errTarget
}
