package format

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
)

func (r *report) cycloneDX() {
	var model cdx.BOM
	if err := json.Unmarshal(r.raw, &model); err != nil {
		r.add("MODEL_PARSING", "WARNING", "CDX_MODEL_UNCONFIRMED", "The library could not map the schema-valid original to its BOM model.", "CYCLONEDX_GO", nil)
		return
	}
	r.checks["modelParsing"] = passed
	r.checks["modelVerification"] = "NOT_APPLICABLE"
	r.cdxSemantics()
}

// Only constraints that the pinned schema leaves undecided are checked here.
// In particular a matching width does not verify any content digest.
func (r *report) cdxSemantics() {
	root := asObject(r.root)
	if r.version == "1.7" {
		if asObject(asObject(root["metadata"])["component"])["isExternal"] == true {
			r.semantic("CDX_SUBJECT_EXTERNAL", "A metadata component cannot be external.", "/metadata/component/isExternal")
		}
		for i, v := range list(root["citations"]) {
			for j, p := range list(asObject(v)["pointers"]) {
				if !pointerSyntax(text(p)) {
					r.semantic("CDX_CITATION_POINTER_INVALID", "The citation requires an RFC 6901 JSON Pointer.", fmt.Sprintf("/citations/%d/pointers/%d", i, j))
				}
			}
			for j, e := range list(asObject(v)["expressions"]) {
				if !strings.HasPrefix(text(e), "$") {
					r.semantic("CDX_CITATION_EXPRESSION_INVALID", "A JSONPath query starts with the root identifier $.", fmt.Sprintf("/citations/%d/expressions/%d", i, j))
				}
			}
		}
	}
	checkHash := func(hash object, path string) {
		alg := text(hash["alg"])
		width := hashLengths[alg]
		switch alg {
		case "SHA-1", "SHA-256", "SHA-384", "SHA-512":
			width = hashLengths[strings.Replace(alg, "-", "", 1)]
		case "Streebog-256":
			width = 64
		case "Streebog-512":
			width = 128
		}
		if width > 0 && len(text(hash["content"])) != width {
			// A distribution/source locator is separate evidence about a
			// referenced file. Preserve the mismatch for the BSI and CISA
			// profiles, which own its mapping to the deployable artifact.
			if strings.Contains(path, "/externalReferences/") {
				r.add("MODEL_VERIFICATION", "WARNING", "CDX_EXTERNAL_REFERENCE_HASH_LENGTH",
					"The referenced artifact digest length differs from the named algorithm. Check distribution and source evidence.",
					"EMBEDHARBOR", location(path+"/content", ""))
				return
			}
			r.semantic("CDX_HASH_LENGTH_INVALID", "The hexadecimal digest length does not match the selected algorithm.", path+"/content")
		}
	}
	// The schema restricts each typed hashes collection to hash objects.
	// Traverse original JSON so that paths also cover nested components and
	// external references without reserializing the library model.
	var visit func(any, string)
	visit = func(v any, path string) {
		if r.truncated {
			return
		}
		switch x := v.(type) {
		case object:
			for _, k := range sortedKeys(x) {
				child := path + "/" + escape(k)
				if k == "hashes" {
					for i, h := range list(x[k]) {
						if r.truncated {
							return
						}
						checkHash(asObject(h), child+"/"+strconv.Itoa(i))
					}
				} else if k == "fingerprint" && r.version == "1.7" && strings.Contains(path, "/cryptoProperties/") {
					checkHash(asObject(x[k]), child)
				} else {
					visit(x[k], child)
				}
			}
		case []any:
			for i, item := range x {
				visit(item, path+"/"+strconv.Itoa(i))
			}
		}
	}
	visit(root, "")
}

func pointerSyntax(s string) bool {
	if s != "" && s[0] != '/' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '~' {
			i++
			if i >= len(s) || s[i] != '0' && s[i] != '1' {
				return false
			}
		}
	}
	return true
}
