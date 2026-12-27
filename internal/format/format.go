package format

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	passed      = "PASSED"
	failed      = "FAILED"
	skipped     = "NOT_EVALUATED"
	maxFindings = 100
)

var step = map[string]string{"JSON_SYNTAX": "jsonSyntax", "FORMAT_DETECTION": "formatDetection", "VERSION_SUPPORT": "versionSupport", "SCHEMA_VALIDATION": "schemaValidation", "MODEL_PARSING": "modelParsing", "MODEL_VERIFICATION": "modelVerification"}

type report struct {
	raw                     []byte
	root                    any
	tokens                  int
	status, format, version string
	engine, checks          object
	findings                []object
	gaps                    []string
	truncated               bool
}

// Validate operates on the submitted bytes. Model parsing is never inferred
// from JSON or schema success. The result matches FormatValidationResult v1.
func Validate(raw []byte) (result map[string]any) {
	start := time.Now()
	r := report{checks: object{}, findings: []object{}, gaps: []string{}, raw: bytes.TrimPrefix(raw, bom)}
	for _, key := range step {
		r.checks[key] = skipped
	}
	stage := "JSON_SYNTAX"
	defer func() {
		if recover() != nil {
			// A failed provider must not turn into an input failure or a passing check.
			r.engineFailure(stage)
			result = r.output(start)
		}
	}()
	var fault *inputError
	r.root, r.tokens, fault = decode(raw)
	if fault != nil {
		r.reject(fault.stage, fault.code, fault.message, "", "")
		if fault.offset >= 0 {
			line, col := position(r.raw[:min(fault.offset, len(r.raw))])
			r.findings[0]["location"] = object{"line": line, "column": col, "jsonPointer": nil, "property": nil, "bomRef": nil, "spdxId": nil}
		}
		return r.output(start)
	}
	r.checks["jsonSyntax"] = passed
	stage = "FORMAT_DETECTION"
	if !r.detect() {
		return r.output(start)
	}
	stage = "SCHEMA_VALIDATION"
	r.engine = object{"name": "ehbom-go-format", "version": Identity()}
	if r.format == "CYCLONEDX" {
		r.gaps = []string{"CYCLONEDX_MODEL_VERIFICATION_UNAVAILABLE", "CYCLONEDX_REFERENCE_INTEGRITY_NOT_EVALUATED", "CYCLONEDX_CROSS_OBJECT_UNIQUENESS_NOT_EVALUATED"}
	} else if r.version == "2.3" {
		r.gaps = []string{"SPDX_EXTERNAL_DOCUMENT_CONTENT_NOT_EVALUATED", "SPDX_MODEL_DIAGNOSTICS_HAVE_NO_SOURCE_POINTER", "SPDX_GO_MODEL_VERIFICATION_PARTIAL"}
	} else {
		r.gaps = []string{"SPDX_EXTERNAL_DOCUMENT_CONTENT_NOT_EVALUATED", "SPDX_SHACL_DIAGNOSTICS_HAVE_NO_SOURCE_POINTER", "SPDX_JSONLD_GO_NO_JAVA_STORE_IMPORT"}
	}
	if !r.schema() {
		return r.output(start)
	}
	r.checks["schemaValidation"] = passed
	stage = "MODEL_PARSING"
	switch r.version {
	case "2.3":
		r.spdx2()
	case "3.0.1":
		r.spdx3()
	default:
		r.cycloneDX()
	}
	if r.status == "" {
		m := r.checks["modelVerification"]
		if r.checks["modelParsing"] == passed && (m == passed || m == "NOT_APPLICABLE") {
			r.status = "VALID"
		} else {
			r.status = "INCOMPLETE"
		}
	}
	return r.output(start)
}
func (r *report) output(start time.Time) object {
	counts := object{"errors": 0, "warnings": 0, "information": 0, "findingsTruncated": r.truncated}
	for i, f := range r.findings {
		f["id"] = fmt.Sprintf("finding-%03d", i+1)
		key := "errors"
		switch f["severity"] {
		case "WARNING":
			key = "warnings"
		case "INFO":
			key = "information"
		}
		counts[key] = counts[key].(int) + 1
	}
	r.locate()
	out := object{"contractVersion": 1, "assessmentType": "FORMAT_SPECIFICATION", "format": optional(r.format), "specificationVersion": optional(r.version), "status": r.status, "engine": r.engine, "checks": r.checks, "findings": r.findings, "summary": counts, "coverageGaps": r.gaps, "durationMs": time.Since(start).Milliseconds()}
	bytes, _ := json.Marshal(out)
	var normalized object
	if err := json.Unmarshal(bytes, &normalized); err != nil {
		panic(err)
	}
	return normalized
}
func (r *report) add(stage, severity, code, message, source string, location object) object {
	f := object{"stage": stage, "severity": severity, "code": code, "message": message, "source": source, "nativeCode": nil, "nativeMessage": nil, "schemaKeyword": nil, "expected": nil, "actual": nil, "location": location}
	if len(r.findings) < maxFindings {
		r.findings = append(r.findings, f)
	} else {
		r.truncated = true
	}
	if severity == "ERROR" && r.status != "ENGINE_ERROR" {
		r.status = "INVALID"
		if name, ok := step[stage]; ok {
			r.checks[name] = failed
		}
	}
	return f
}
func (r *report) engineFailure(stage string) {
	r.add(stage, "ERROR", "ENGINE_ERROR", "The format provider could not complete this check.", "EMBEDHARBOR", nil)
	r.status = "ENGINE_ERROR"
	r.checks[step[stage]] = "ERROR"
}
func location(pointer, property string) object {
	if units(pointer) > 1024 {
		return nil
	}
	return object{"jsonPointer": pointer, "property": optional(property), "line": nil, "column": nil, "bomRef": nil, "spdxId": nil}
}
func (r *report) reject(stage, code, msg, pointer, property string) bool {
	var where object
	if (stage == "FORMAT_DETECTION" || stage == "VERSION_SUPPORT") && code != "UNSUPPORTED_SERIALIZATION" {
		where = location(pointer, property)
	}
	r.add(stage, "ERROR", code, msg, "EMBEDHARBOR", where)
	switch code {
	case "UNKNOWN_FORMAT", "UNSUPPORTED_VERSION", "UNSUPPORTED_SERIALIZATION":
		r.status = "UNSUPPORTED"
	case "INPUT_RESOURCE_LIMIT", "ARRAY_LIMIT", "COMPONENT_LIMIT", "DEPENDENCY_LIMIT", "TOKEN_LIMIT":
		r.status = "INCOMPLETE"
	}
	return false
}

func position(b []byte) (int, int) {
	line, column := 1, 1
	advance(b, &line, &column)
	return line, column
}
func advance(b []byte, line, col *int) {
	for i := 0; i < len(b); {
		r, n := utf8.DecodeRune(b[i:])
		i += n
		switch r {
		case '\n', '\r':
			if r == '\r' && i < len(b) && b[i] == '\n' {
				i++
			}
			*line++
			*col = 1
		default:
			*col++
			if r > 0xffff {
				*col++
			}
		}
	}
}

// Collect positions for retained findings only. In particular, do not keep
// a path for every item in a deeply nested or very large array.
type wanted struct {
	children map[string]*wanted
	here     []object
}

func (r *report) locate() {
	w := &wanted{}
	pending := 0
	for _, f := range r.findings {
		loc := asObject(f["location"])
		ptr, ok := loc["jsonPointer"].(string)
		if !ok || loc["line"] != nil {
			continue
		}
		cursor := w
		if ptr != "" {
			for _, p := range strings.Split(ptr[1:], "/") {
				if cursor.children == nil {
					cursor.children = map[string]*wanted{}
				}
				if cursor.children[p] == nil {
					cursor.children[p] = &wanted{}
				}
				cursor = cursor.children[p]
			}
		}
		cursor.here = append(cursor.here, loc)
		pending++
	}
	if pending == 0 {
		return
	}
	s := scan{d: json.NewDecoder(bytes.NewReader(r.raw)), raw: r.raw}
	s.d.UseNumber()
	line, col, last := 1, 1, 0
	var visit func(*wanted, any, string, string)
	visit = func(w *wanted, val any, ref, id string) {
		off := s.start()
		tok, err := s.d.Token()
		if err != nil {
			return
		}
		if w != nil {
			doc := asObject(val)
			if r := text(doc["bom-ref"]); r != "" && units(r) <= 180 {
				ref = r
			}
			for _, name := range []string{"SPDXID", "spdxId"} {
				if v := text(doc[name]); v != "" && units(v) <= 180 {
					id = v
					break
				}
			}
			if len(w.here) > 0 {
				advance(r.raw[last:off], &line, &col)
				last = off
				for _, loc := range w.here {
					loc["line"] = line
					loc["column"] = col
					loc["bomRef"] = optional(ref)
					loc["spdxId"] = optional(id)
					pending--
				}
			}
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return
		}
		for i := 0; pending > 0 && s.d.More(); i++ {
			var child *wanted
			var value any
			if delim == '{' {
				key, _ := s.d.Token()
				if w != nil {
					child = w.children[escape(text(key))]
					value = asObject(val)[text(key)]
				}
			} else if w != nil {
				child = w.children[strconv.Itoa(i)]
				if a := list(val); i < len(a) {
					value = a[i]
				}
			}
			visit(child, value, ref, id)
		}
		if pending > 0 {
			s.d.Token()
		}
	}
	visit(w, r.root, "", "")
}

// semantic is reserved for independent normative checks. It never attributes
// these findings to a schema engine or to the upstream Go model library.
func (r *report) semantic(code, message, path string) {
	r.add("MODEL_VERIFICATION", "ERROR", code, message, "EMBEDHARBOR", location(path, ""))
}
