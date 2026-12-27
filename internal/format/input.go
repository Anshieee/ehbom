// Package format validates original SBOM bytes with a pinned, offline schema and model.
package format

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

type object = map[string]any

func asObject(v any) object       { x, _ := v.(object); return x }
func list(v any) []any            { x, _ := v.([]any); return x }
func text(v any) string           { x, _ := v.(string); return x }
func has(m object, k string) bool { _, ok := m[k]; return ok }
func optional(s string) any {
	if s == "" {
		return nil
	}
	return s
}
func escape(k string) string { return strings.ReplaceAll(strings.ReplaceAll(k, "~", "~0"), "/", "~1") }
func units(s string) int {
	n := 0
	for _, r := range s {
		n++
		if r > 0xffff {
			n++
		}
	}
	return n
}

const MaxBytes = 20_000_000

var (
	bom            = []byte{0xef, 0xbb, 0xbf}
	xmlPrefix      = regexp.MustCompile(`^\s*<(?:\?xml\s|(?:[A-Za-z_][\w.-]*:)?bom\s|[Rr][Dd][Ff]:RDF\s)`)
	versionPattern = regexp.MustCompile(`^[0-9]{1,6}\.[0-9]{1,6}(?:\.[0-9]{1,6})?$`)
	contextPattern = regexp.MustCompile(`^https://spdx[.]org/rdf/([0-9]{1,6}[.][0-9]{1,6}[.][0-9]{1,6})/spdx-context[.]jsonld$`)
)

type inputError struct {
	stage, code, message string
	offset               int
}

func (e *inputError) Error() string      { return e.code }
func input(code, msg string) *inputError { return &inputError{"INPUT", code, msg, -1} }
func invalidJSON(offset int) *inputError {
	return &inputError{"JSON_SYNTAX", "INVALID_JSON", "Expected a single JSON value with unique property names.", offset}
}
func limit(code string) *inputError { return input(code, "The JSON exceeds a parser resource limit.") }

type scan struct {
	d                                *json.Decoder
	raw                              []byte
	tokens, components, dependencies int
}

// Parse applies the same strict admission and resource limits to native files,
// user facts, and repair documents, retaining numbers exactly for patching.
func Parse(raw []byte) (object, error) {
	v, _, e := decode(raw)
	if e != nil {
		return nil, e
	}
	o, ok := v.(object)
	if !ok {
		return nil, errors.New("INVALID_ROOT")
	}
	return o, nil
}
func decode(raw []byte) (any, int, *inputError) {
	if len(raw) == 0 {
		return nil, 0, input("EMPTY_INPUT", "The uploaded JSON file is empty.")
	}
	if len(raw) > MaxBytes {
		return nil, 0, input("INPUT_TOO_LARGE", "The document exceeds 20 MB.")
	}
	if raw[0] == 0 || len(raw) > 1 && raw[1] == 0 || !utf8.Valid(raw) {
		return nil, 0, input("INVALID_ENCODING", "Upload a UTF-8 JSON document.")
	}
	raw = bytes.TrimPrefix(raw, bom)
	if xmlPrefix.Match(raw[:min(len(raw), 256)]) {
		return nil, 0, &inputError{"FORMAT_DETECTION", "UNSUPPORTED_SERIALIZATION", "XML is not supported. Upload CycloneDX JSON, SPDX 2.3 JSON or SPDX 3.0.1 JSON-LD.", -1}
	}
	s := scan{raw: raw, d: json.NewDecoder(bytes.NewReader(raw))}
	s.d.UseNumber()
	if len(bytes.Trim(raw, " \r\n\t")) == 0 {
		return nil, 0, input("EMPTY_INPUT", "The uploaded JSON file is empty.")
	}
	v, e := s.value("", 0)
	if e == nil {
		off := s.start()
		if _, err := s.d.Token(); err != io.EOF {
			e = invalidJSON(off)
		}
	}
	return v, s.tokens, e
}
func (s *scan) start() int {
	i := int(s.d.InputOffset())
	for i < len(s.raw) && strings.IndexByte(" \r\n\t,:", s.raw[i]) >= 0 {
		i++
	}
	return i
}
func (s *scan) token() (any, *inputError) {
	s.tokens++
	if s.tokens > 700000 {
		return nil, limit("TOKEN_LIMIT")
	}
	off := s.start()
	v, err := s.d.Token()
	if err != nil {
		return nil, invalidJSON(off)
	}
	switch x := v.(type) {
	case string:
		if len(x) > 1000000 && units(x) > 1000000 {
			return nil, limit("INPUT_RESOURCE_LIMIT")
		}
		if strings.ContainsRune(x, utf8.RuneError) && !validEscapes(s.raw[off:s.d.InputOffset()]) {
			return nil, invalidJSON(off)
		}
	case json.Number:
		if len(x) > 256 {
			return nil, limit("INPUT_RESOURCE_LIMIT")
		}
		// Avoid allocating an unbounded rational when checking a numeric constraint.
		if i := strings.IndexAny(x.String(), "Ee"); i >= 0 {
			exp, err := strconv.ParseInt(x.String()[i+1:], 10, 32)
			if err != nil || exp > 4096 || exp < -4096 {
				return nil, limit("INPUT_RESOURCE_LIMIT")
			}
		}
	}
	return v, nil
}

// encoding/json replaces isolated surrogate escapes with U+FFFD. Do not
// silently change a user's input when creating a reviewed working copy.
func validEscapes(b []byte) bool {
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' {
			continue
		}
		i++
		if i >= len(b) || b[i] != 'u' {
			continue
		}
		if i+5 > len(b) {
			return false
		}
		u, _ := strconv.ParseUint(string(b[i+1:i+5]), 16, 16)
		i += 4
		if u < 0xd800 || u > 0xdfff {
			continue
		}
		if u >= 0xdc00 || i+7 > len(b) || string(b[i+1:i+3]) != "\\u" {
			return false
		}
		lo, _ := strconv.ParseUint(string(b[i+3:i+7]), 16, 16)
		if lo < 0xdc00 || lo > 0xdfff {
			return false
		}
		i += 6
	}
	return true
}
func (s *scan) value(field string, depth int) (any, *inputError) {
	v, e := s.token()
	if e != nil {
		return nil, e
	}
	token, opened := v.(json.Delim)
	if !opened {
		return v, nil
	}
	if depth >= 100 {
		return nil, limit("INPUT_RESOURCE_LIMIT")
	}
	switch token {
	case '{':
		o := object{}
		for s.d.More() {
			key, e := s.token()
			if e != nil {
				return nil, e
			}
			k, ok := key.(string)
			if !ok || has(o, k) {
				return nil, invalidJSON(int(s.d.InputOffset()))
			}
			if len(k) > 1024 && units(k) > 1024 {
				return nil, limit("INPUT_RESOURCE_LIMIT")
			}
			child, e := s.value(k, depth+1)
			if e != nil {
				return nil, e
			}
			o[k] = child
		}
		v = o
	case '[':
		a := []any{}
		for s.d.More() {
			if field == "components" || field == "packages" {
				s.components++
				if s.components > 20000 {
					return nil, limit("COMPONENT_LIMIT")
				}
			}
			if len(a) >= 20000 {
				return nil, limit("ARRAY_LIMIT")
			}
			switch field {
			case "dependencies", "dependsOn", "provides", "relationships":
				s.dependencies++
				if s.dependencies > 100000 {
					return nil, limit("DEPENDENCY_LIMIT")
				}
			}
			child, e := s.value("", depth+1)
			if e != nil {
				return nil, e
			}
			a = append(a, child)
		}
		v = a
	default:
		return nil, invalidJSON(int(s.d.InputOffset()))
	}
	_, e = s.token()
	return v, e
}

func (r *report) detect() bool {
	d := asObject(r.root)
	if d == nil {
		return r.reject("FORMAT_DETECTION", "INVALID_ROOT", "An SBOM JSON document must have an object root.", "", "")
	}
	cdx := d["bomFormat"] == "CycloneDX"
	spdx := has(d, "spdxVersion") || d["SPDXID"] == "SPDXRef-DOCUMENT" || has(d, "SPDXID") && has(d, "documentNamespace")
	ld := contextPattern.FindStringSubmatch(text(d["@context"]))
	if cdx && (spdx || ld != nil) || spdx && ld != nil {
		return r.reject("FORMAT_DETECTION", "AMBIGUOUS_FORMAT", "Conflicting SBOM format declarations are present.", "", "")
	}
	if !cdx && !spdx && ld == nil {
		key := ""
		if has(d, "specVersion") && (has(d, "components") || has(d, "dependencies") || has(d, "metadata")) {
			key = "bomFormat"
		} else {
			for _, el := range list(d["@graph"]) {
				e := asObject(el)
				if e["type"] == "SpdxDocument" && has(e, "spdxId") {
					key = "@context"
					break
				}
			}
		}
		if key != "" {
			if has(d, key) {
				return r.reject("FORMAT_DETECTION", "INVALID_FORMAT_DECLARATION", "Correct the native SBOM format declaration.", "/"+key, key)
			}
			return r.reject("FORMAT_DETECTION", "MISSING_FORMAT_DECLARATION", "Declare the native SBOM format.", "", key)
		}
		return r.reject("FORMAT_DETECTION", "UNKNOWN_FORMAT", "No supported SBOM format declaration was found.", "", "")
	}
	r.checks["formatDetection"] = passed
	field := "specVersion"
	switch {
	case cdx:
		r.format = "CYCLONEDX"
	case spdx:
		r.format = "SPDX"
		field = "spdxVersion"
	default:
		r.format = "SPDX"
		field = "@context"
	}
	if !has(d, field) {
		return r.reject("VERSION_SUPPORT", "MISSING_SPEC_VERSION", "The SBOM does not declare its specification version.", "", field)
	}
	v := text(d[field])
	if ld != nil {
		v = ld[1]
	} else if spdx {
		v = strings.TrimPrefix(v, "SPDX-")
	}
	if !versionPattern.MatchString(v) || spdx && v == d[field] {
		return r.reject("VERSION_SUPPORT", "INVALID_SPEC_VERSION", "The specification version has an invalid type or syntax.", "/"+field, field)
	}
	r.version = v
	if !(cdx && (v == "1.4" || v == "1.5" || v == "1.6" || v == "1.7") || spdx && v == "2.3" || ld != nil && v == "3.0.1") {
		return r.reject("VERSION_SUPPORT", "UNSUPPORTED_VERSION", "The declared specification version is outside the supported product scope.", "/"+field, field)
	}
	r.checks["versionSupport"] = passed
	return true
}
