package format

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/github/go-spdx/v2/spdxexp"
	spdx "github.com/spdx/tools-golang/spdx/v2/v2_3"
)

var (
	elementID         = regexp.MustCompile(`^SPDXRef-[a-zA-Z0-9.-]+$`)
	licenseID         = regexp.MustCompile(`(?:DocumentRef-[a-zA-Z0-9.-]+:)?LicenseRef-[a-zA-Z0-9.-]+`)
	verificationValue = regexp.MustCompile(`^[0-9a-f]{40}$`)
	hashLengths       = map[string]int{
		"MD2": 32, "MD4": 32, "MD5": 32, "SHA1": 40, "SHA224": 56, "SHA256": 64, "SHA384": 96, "SHA512": 128,
		"SHA3-256": 64, "SHA3-384": 96, "SHA3-512": 128, "BLAKE2b-256": 64, "BLAKE2b-384": 96, "BLAKE2b-512": 128, "ADLER32": 8,
	}
)

func checksumValid(c object) bool {
	digest := text(c["checksumValue"])
	size := hashLengths[text(c["algorithm"])]
	if digest == "" || size != 0 && len(digest) != size {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}
func validOriginator(s string) bool {
	if s == "NOASSERTION" {
		return true
	}
	role, name, ok := strings.Cut(s, ":")
	return ok && (role == "Person" || role == "Organization") && strings.TrimSpace(name) != "" && !strings.ContainsAny(s, "\r\n")
}

func validExpression(s string) bool {
	// Check delimiters before entering the license parser. In particular an
	// incomplete final "(" must be a document finding, not a provider fault.
	depth := 0
	for _, ch := range s {
		switch ch {
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return false
			}
		}
	}
	if depth != 0 || strings.TrimSpace(s) == "" {
		return false
	}
	valid, _ := spdxexp.ValidateLicenses([]string{s})
	return valid
}

// Read raw declarations in addition to importing the model. The Go library
// normalizes identifiers and folds documentDescribes / hasFiles into edges.
func (r *report) spdx2() {
	root := asObject(r.root)
	namespace := text(root["documentNamespace"])
	if strings.TrimSpace(namespace) == "" {
		p := ""
		if has(root, "documentNamespace") {
			p = "/documentNamespace"
		}
		r.add("MODEL_VERIFICATION", "ERROR", "SPDX_DOCUMENT_NAMESPACE_REQUIRED", "SPDX 2.3 section 6.5 requires a document namespace.", "EMBEDHARBOR", location(p, "documentNamespace"))
		return
	}
	if root["SPDXID"] != "SPDXRef-DOCUMENT" {
		r.add("MODEL_VERIFICATION", "ERROR", "SPDX_DOCUMENT_ID_INVALID", "The SPDX document identifier must be SPDXRef-DOCUMENT.", "EMBEDHARBOR", location("/SPDXID", "SPDXID"))
		return
	}
	reject := func(message string) {
		r.add("MODEL_PARSING", "ERROR", "SPDX_MODEL_IMPORT_REJECTED", message, "SPDX_TOOLS_GOLANG", nil)
	}
	members := map[string]bool{"SPDXRef-DOCUMENT": true}
	externals, licenses := map[string]bool{}, map[string]bool{}
	for _, v := range list(root["externalDocumentRefs"]) {
		externals[text(asObject(v)["externalDocumentId"])] = true
	}
	for _, v := range list(root["hasExtractedLicensingInfos"]) {
		id := text(asObject(v)["licenseId"])
		if licenses[id] {
			reject("Duplicate SPDX license identifier.")
			return
		}
		licenses[id] = true
	}
	var elements []object
	for _, category := range []string{"packages", "files", "snippets"} {
		for _, v := range list(root[category]) {
			item := asObject(v)
			id := text(item["SPDXID"])
			if id == "" || members[id] {
				reject("Missing or duplicate SPDX element identifier.")
				return
			}
			members[id] = true
			elements = append(elements, item)
		}
	}
	known := func(id string) bool {
		if document, id, external := strings.Cut(id, ":"); external {
			return externals[document] && elementID.MatchString(id)
		}
		return members[id]
	}
	for _, v := range list(root["documentDescribes"]) {
		if !known(text(v)) {
			reject("Unknown SPDX element in documentDescribes.")
			return
		}
	}
	for _, v := range list(root["relationships"]) {
		rel := asObject(v)
		target := text(rel["relatedSpdxElement"])
		if !known(text(rel["spdxElementId"])) || !(known(target) || target == "NONE" || target == "NOASSERTION") {
			reject("Unknown SPDX element in relationship.")
			return
		}
	}
	for _, el := range elements {
		for _, v := range list(el["hasFiles"]) {
			if !known(text(v)) {
				reject("Unknown SPDX element in hasFiles.")
				return
			}
		}
		if has(el, "snippetFromFile") && !known(text(el["snippetFromFile"])) {
			reject("Unknown SPDX file in snippet.")
			return
		}
		for _, key := range []string{"licenseConcluded", "licenseDeclared", "licenseInfoFromFiles", "licenseInfoInFiles", "licenseInfoInSnippets"} {
			values := list(el[key])
			if has(el, key) && values == nil {
				values = []any{el[key]}
			}
			for _, v := range values {
				exp := text(v)
				if exp == "NOASSERTION" || exp == "NONE" {
					continue
				}
				if len(exp) > 8192 || strings.Count(exp, "(") > 128 {
					r.add("MODEL_PARSING", "WARNING", "INPUT_RESOURCE_LIMIT", "The license expression exceeds the model limit.", "EMBEDHARBOR", nil)
					return
				}
				if !validExpression(exp) {
					reject("Invalid SPDX license expression.")
					return
				}
				for _, id := range licenseID.FindAllString(exp, -1) {
					doc, _, external := strings.Cut(id, ":")
					if external && !externals[doc] || !external && !licenses[id] {
						reject("Missing SPDX license reference.")
						return
					}
				}
			}
		}
	}
	var model spdx.Document
	if err := json.Unmarshal(r.raw, &model); err != nil {
		reject("The SPDX library could not import the document.")
		return
	}
	r.checks["modelParsing"] = passed
	r.checks["modelVerification"] = passed
	finding := func(msg string) {
		r.add("MODEL_VERIFICATION", "ERROR", "SPDX_MODEL_FINDING", msg, "SPDX_TOOLS_GOLANG", nil)
	}
	if u, err := url.Parse(namespace); err != nil || !u.IsAbs() || strings.ContainsAny(namespace, "# \t\n\r") {
		finding("Invalid SPDX document namespace URI.")
	}
	if model.DataLicense != spdx.DataLicense {
		finding("Invalid data license.")
	}
	if strings.TrimSpace(model.DocumentName) == "" {
		finding("Missing document name.")
	}
	connected := false
	for _, v := range model.Relationships {
		if v.RefA.ElementRefID == model.SPDXIdentifier || v.RefB.ElementRefID == model.SPDXIdentifier {
			connected = true
			break
		}
	}
	// A single top-level package permits an implicit document relationship.
	if !connected && len(model.Packages) != 1 {
		finding("Document must have at least one relationship.")
	}
	ci := asObject(root["creationInfo"])
	if len(list(ci["creators"])) == 0 {
		finding("Missing required creation agent.")
	}
	if !utcDate(text(ci["created"])) {
		r.add("MODEL_VERIFICATION", "ERROR", "SPDX_CREATION_TIME_INVALID", "The SPDX document creation timestamp is invalid.", "SPDX_TOOLS_GOLANG", location("/creationInfo/created", "created"))
	}
	for i, v := range list(root["packages"]) {
		pkg := asObject(v)
		if code := asObject(pkg["packageVerificationCode"]); code != nil {
			if !verificationValue.MatchString(text(code["packageVerificationCodeValue"])) {
				finding("Invalid SPDX package verification code characters or length.")
			}
		}
		if has(pkg, "originator") && !validOriginator(text(pkg["originator"])) {
			r.add("MODEL_VERIFICATION", "ERROR", "SPDX_INVALID_ORIGINATOR", "Declare NOASSERTION or a named Person: or Organization: on one line.", "EMBEDHARBOR", location(fmt.Sprintf("/packages/%d/originator", i), "originator"))
		}
	}
	for _, el := range elements {
		if !elementID.MatchString(text(el["SPDXID"])) {
			finding("Invalid SPDX element identifier.")
		}
		for _, hash := range list(el["checksums"]) {
			if !checksumValid(asObject(hash)) {
				finding("Invalid SPDX checksum characters or length.")
			}
		}
	}
	for _, ref := range list(root["externalDocumentRefs"]) {
		if !checksumValid(asObject(asObject(ref)["checksum"])) {
			finding("Invalid external document checksum.")
		}
	}
	r.spdxFileSemantics(root)
}

// SPDX 2.3.1 permits the lexical UTC leap second 23:59:60. Check calendar
// validity independently, without claiming to verify an actual leap event.
func utcDate(s string) bool {
	if len(s) != 20 {
		return false
	}
	if strings.HasSuffix(s, "T23:59:60Z") {
		s = s[:10] + "T23:59:59Z"
	}
	_, err := time.Parse("2006-01-02T15:04:05Z", s)
	return err == nil
}

// SPDX 2.3.1 “7.8–9, 7.14, 7.25–27, 8.4, 9.2–4. Evidence is local to
// this serialization. No file bytes or external namespace are dereferenced.
func (r *report) spdxFileSemantics(root object) {
	fileIDs := map[string]bool{}
	unanalyzed := map[string]bool{}
	for i, value := range list(root["files"]) {
		if r.truncated {
			return
		}
		file := asObject(value)
		fileIDs[text(file["SPDXID"])] = true
		sha1 := 0
		for _, c := range list(file["checksums"]) {
			if asObject(c)["algorithm"] == "SHA1" {
				sha1++
			}
		}
		if sha1 != 1 {
			r.semantic("SPDX_FILE_SHA1_CARDINALITY", "Each SPDX file requires exactly one SHA1 checksum.", fmt.Sprintf("/files/%d/checksums", i))
		}
	}
	for i, value := range list(root["packages"]) {
		if r.truncated {
			return
		}
		p := asObject(value)
		path := fmt.Sprintf("/packages/%d/", i)
		for _, key := range []string{"releaseDate", "builtDate", "validUntilDate"} {
			if has(p, key) && !utcDate(text(p[key])) {
				r.semantic("SPDX_PACKAGE_DATE_INVALID", "The package timestamp is not a valid UTC calendar date.", path+key)
			}
		}
		if p["filesAnalyzed"] != false {
			continue
		}
		unanalyzed[text(p["SPDXID"])] = true
		for _, key := range []string{"packageVerificationCode", "licenseInfoFromFiles"} {
			if has(p, key) {
				r.semantic("SPDX_FILES_NOT_ANALYZED", "An unanalyzed package may not declare a verification code or file-derived licenses.", path+key)
			}
		}
		if len(list(p["hasFiles"])) != 0 {
			r.semantic("SPDX_FILES_NOT_ANALYZED", "An unanalyzed package may not declare contained files.", path+"hasFiles")
		}
	}
	for i, value := range list(root["relationships"]) {
		if r.truncated {
			return
		}
		rel := asObject(value)
		a, b := text(rel["spdxElementId"]), text(rel["relatedSpdxElement"])
		switch rel["relationshipType"] {
		case "CONTAINS":
		case "CONTAINED_BY":
			a, b = b, a
		default:
			continue
		}
		if unanalyzed[a] && fileIDs[b] {
			r.semantic("SPDX_FILES_NOT_ANALYZED", "An unanalyzed package may not contain a file.", fmt.Sprintf("/relationships/%d/relationshipType", i))
		}
	}
	for i, value := range list(root["snippets"]) {
		if r.truncated {
			return
		}
		snippet := asObject(value)
		src := text(snippet["snippetFromFile"])
		path := fmt.Sprintf("/snippets/%d/", i)
		if !fileIDs[src] && !strings.Contains(src, ":") {
			r.semantic("SPDX_SNIPPET_SOURCE", "The snippet source must identify a file.", path+"snippetFromFile")
			continue
		}
		byteCount, lineCount := 0, 0
		for j, v := range list(snippet["ranges"]) {
			if r.truncated {
				return
			}
			start, end := asObject(asObject(v)["startPointer"]), asObject(asObject(v)["endPointer"])
			for _, field := range []string{"offset", "lineNumber"} {
				if !has(start, field) && !has(end, field) {
					continue
				}
				if field == "offset" {
					byteCount++
				} else {
					lineCount++
				}
				if !orderedRange(start[field], end[field]) {
					r.semantic("SPDX_SNIPPET_RANGE_ORDER", "An inclusive range requires two ordered, positive coordinates.", path+fmt.Sprintf("ranges/%d", j))
				}
			}
			for _, name := range []string{"startPointer", "endPointer"} {
				ref := text(asObject(asObject(v)[name])["reference"])
				if ref != src {
					r.semantic("SPDX_SNIPPET_RANGE_SOURCE", "Each range pointer must refer to the snippet source file.", path+fmt.Sprintf("ranges/%d/%s/reference", j, name))
				}
			}
		}
		if byteCount != 1 || lineCount > 1 {
			r.semantic("SPDX_SNIPPET_RANGE_COUNT", "A snippet requires one byte interval and at most one line interval.", path+"ranges")
		}
	}
}

func orderedRange(a, b any) bool {
	x, ok1 := a.(json.Number)
	y, ok2 := b.(json.Number)
	if !ok1 || !ok2 {
		return false
	}
	start, ok1 := new(big.Rat).SetString(x.String())
	end, ok2 := new(big.Rat).SetString(y.String())
	return ok1 && ok2 && start.IsInt() && end.IsInt() && start.Sign() > 0 && start.Cmp(end) <= 0
}
