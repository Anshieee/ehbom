// Package repair plans deterministic, evidence-bound changes to an SBOM. It
// accepts semantic facts, never a caller-supplied patch or executable policy.
package repair

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/embedharbor/ehbom/internal/format"
)

type object = map[string]any

const (
	maxInteger = 9007199254740991
	context3   = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
)

var (
	errFacts      = errors.New("invalid or incomplete facts")
	errTarget     = errors.New("unsupported, ambiguous or stale repair target")
	errProtected  = errors.New("protected or self-referencing document")
	errDiagnosis  = errors.New("no complete matching diagnostic")
	errUnresolved = errors.New("reassessment did not verify the repair")
	indexPattern  = regexp.MustCompile("^(0|[1-9][0-9]{0,7})$")
	componentPath = regexp.MustCompile("^(/(?:metadata/component|components/[0-9]+)(?:/components/[0-9]+)*|/packages/[0-9]+|/@graph/[0-9]+)(/.*)?$")
)

func obj(v any) object         { m, _ := v.(object); return m }
func arr(v any) []any          { a, _ := v.([]any); return a }
func str(v any) string         { s, _ := v.(string); return s }
func digest(raw []byte) string { d := sha256.Sum256(raw); return hex.EncodeToString(d[:]) }
func validText(v any, size int) bool {
	s := str(v)
	return s != "" && len(s) <= size && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
}
func keys(m object, names ...string) bool {
	if len(m) != len(names) {
		return false
	}
	for _, k := range names {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	return true
}
func integer(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	return i, err == nil && i > 0 && i <= maxInteger
}
func get(doc object, path string) (any, bool) {
	var v any = doc
	if path == "" {
		return v, true
	}
	for _, key := range strings.Split(path[1:], "/") {
		switch part := v.(type) {
		case object:
			var ok bool
			if v, ok = part[key]; !ok {
				return nil, false
			}
		case []any:
			i, err := strconv.Atoi(key)
			if err != nil || !indexPattern.MatchString(key) || i >= len(part) {
				return nil, false
			}
			v = part[i]
		default:
			return nil, false
		}
	}
	return v, true
}
func parent(path string) (string, string) {
	i := strings.LastIndexByte(path, '/')
	if i < 0 {
		return "", ""
	}
	return path[:i], path[i+1:]
}

type editor struct {
	doc, facts, target object
	path, kind, method string
	base, field        string
	owner              object
	refs               map[string]int
	ops                []any
	rules              []string
	// A few checks index an adjacent field, e.g. a dangling edge as the
	// enclosing dependency. These aliases come from the rule, never the caller.
	aliases []string
	// In a batch, an earlier, newly added object can receive an absent
	// sibling field. Preserve the original step's value for the preview.
	previous  int
	snapshots map[string]object
}

func readFacts(raw, facts []byte) (object, error) {
	if len(facts) > 65536 {
		return nil, errFacts
	}
	f, err := format.Parse(facts)
	if err != nil {
		return nil, errFacts
	}
	fields := []string{"kind", "contractVersion", "synthetic", "sourceSha256", "target", "record", "value", "origin"}
	version, ok := integer(f["contractVersion"])
	if !ok || (version != 1 && version != 2) {
		return nil, errFacts
	}
	if version == 2 {
		fields = append(fields, "method")
		if !validText(f["method"], 64) {
			return nil, errFacts
		}
	} else if _, number := integer(f["value"]); !number && !validText(f["value"], 512) {
		return nil, errFacts
	}
	t, r := obj(f["target"]), obj(f["record"])
	_, synthetic := f["synthetic"].(bool)
	pathOK := validText(t["pointer"], 2048) && strings.HasPrefix(str(t["pointer"]), "/") && !strings.ContainsAny(str(t["pointer"]), "~\x00")
	if f["method"] == "REMOVE_TRAILING_COMMA" {
		pathOK = t["pointer"] == "" && t["componentRef"] == nil
	}
	if !keys(f, fields...) || !synthetic || f["kind"] != "facts" || f["origin"] != "USER_SUPPLIED_UNVERIFIED" ||
		f["sourceSha256"] != digest(raw) || !keys(r, "buildId", "reference") || !validText(r["buildId"], 512) ||
		!validText(r["reference"], 512) || !keys(t, "pointer", "componentRef") || !pathOK ||
		(t["componentRef"] != nil && !validText(t["componentRef"], 512)) {
		return nil, errFacts
	}
	return f, nil
}

func (e *editor) bind() error {
	d := e.doc
	var models int
	if d["bomFormat"] != nil || d["specVersion"] != nil || e.path == "/bomFormat" {
		models++
		e.kind = "cdx"
	}
	if d["spdxVersion"] != nil || d["SPDXID"] != nil {
		models++
		e.kind = "spdx"
	}
	if d["@context"] != nil || d["@graph"] != nil {
		models++
		e.kind = "ld"
	}
	if models != 1 {
		return errTarget
	}
	switch e.kind {
	case "cdx":
		if d["bomFormat"] != "CycloneDX" && e.path != "/bomFormat" {
			return errTarget
		}
		switch d["specVersion"] {
		case "1.4", "1.5", "1.6", "1.7":
		default:
			if e.path != "/specVersion" {
				return errTarget
			}
		}
	case "spdx":
		if d["spdxVersion"] != "SPDX-2.3" || d["SPDXID"] != "SPDXRef-DOCUMENT" || !validText(d["documentNamespace"], 2048) {
			return errTarget
		}
	case "ld":
		if d["@context"] != context3 || len(arr(d["@graph"])) == 0 {
			return errTarget
		}
	}
	e.refs = map[string]int{}
	if e.protected(d, true) {
		return errProtected
	}
	e.field = e.path
	if e.facts["method"] == declareProduct {
		if e.path != "/metadata/component" || e.target["componentRef"] != nil || !productMissing(d) {
			return errTarget
		}
		return nil
	}
	if parts := componentPath.FindStringSubmatch(e.path); parts != nil {
		e.base, e.field = parts[1], parts[2]
		node, ok := get(d, e.base)
		e.owner = obj(node)
		if !ok || e.owner == nil {
			return errTarget
		}
		key := "bom-ref"
		switch e.kind {
		case "cdx":
			if !strings.HasPrefix(e.base, "/components/") && !strings.HasPrefix(e.base, "/metadata/component") {
				return errTarget
			}
		case "spdx":
			if !strings.HasPrefix(e.base, "/packages/") {
				return errTarget
			}
			key = "SPDXID"
		case "ld":
			if !strings.HasPrefix(e.base, "/@graph/") || e.owner["type"] != "software_Package" {
				return errTarget
			}
			key = "spdxId"
			if _, ok := e.owner[key]; !ok {
				key = "@id"
			}
		}
		ref, has := e.owner[key]
		if has && (!validText(ref, 512) || e.refs[str(ref)] != 1) || !has && e.kind != "cdx" || ref != e.target["componentRef"] {
			return errTarget
		}
		if e.kind == "cdx" && strings.HasPrefix(strings.ToLower(str(ref)), "urn:cdx:") {
			return errProtected
		}
	} else if e.target["componentRef"] != nil {
		return errTarget
	}
	return nil
}

func (e *editor) protected(v any, root bool) bool {
	switch value := v.(type) {
	case object:
		for key, child := range value {
			switch strings.ToLower(key) {
			case "signature", "signatures", "dsseenvelope", "privatekey", "private_key":
				return true
			}
			if e.kind == "ld" && !root && key == "@context" {
				return true
			}
			if (e.kind == "cdx" && key == "bom-ref" || e.kind == "spdx" && key == "SPDXID" || e.kind == "ld" && (key == "spdxId" || key == "@id")) && str(child) != "" {
				e.refs[strings.TrimSpace(str(child))]++
			}
			if e.protected(child, false) {
				return true
			}
		}
	case []any:
		for _, child := range value {
			if e.protected(child, false) {
				return true
			}
		}
	case string:
		if strings.Contains(value, "PRIVATE KEY-----") {
			return true
		}
		if e.kind == "spdx" && strings.HasPrefix(value, str(e.doc["documentNamespace"])+"#") {
			return true
		}
		if serial := str(e.doc["serialNumber"]); strings.HasPrefix(serial, "urn:uuid:") && strings.HasPrefix(value, "urn:cdx:"+serial[9:]+"/") {
			return true
		}
	}
	return false
}

// set accepts paths constructed by a registered method. Reject overlapping
// writes and capture the actual old JSON value, including null vs. absent.
func (e *editor) set(path string, value any) error {
	for i, op := range e.ops {
		p := str(obj(op)["path"])
		if i < e.previous && strings.HasPrefix(path, p+"/") && value != nil && obj(op)["op"] == "add" && obj(obj(op)["value"]) != nil {
			if _, exists := get(e.doc, path); exists {
				return errConflict
			}
			if _, saved := e.snapshots[p]; !saved {
				b, err := json.Marshal(obj(op)["value"])
				if err != nil {
					return errConflict
				}
				snapshot, err := format.Parse(b)
				if err != nil {
					return errConflict
				}
				e.snapshots[p] = snapshot
			}
			continue
		}
		if p == path || strings.HasPrefix(p, path+"/") || strings.HasPrefix(path, p+"/") {
			return errTarget
		}
	}
	base, k := parent(path)
	node, ok := get(e.doc, base)
	if !ok || k == "" {
		return errTarget
	}
	op := object{"path": path, "value": value}
	var old any
	var present bool
	switch owner := node.(type) {
	case object:
		old, present = owner[k]
		if value == nil {
			if !present {
				return errTarget
			}
			delete(owner, k)
		} else {
			owner[k] = value
		}
	case []any:
		i, err := strconv.Atoi(k)
		if err != nil || !indexPattern.MatchString(k) || i >= len(owner) || value == nil {
			return errTarget
		}
		old, present = owner[i], true
		owner[i] = value
	default:
		return errTarget
	}
	if present {
		if reflect.DeepEqual(old, value) {
			return errTarget
		}
		op["op"], op["oldValue"] = "replace", old
		if value == nil {
			op["op"] = "remove"
			delete(op, "value")
		}
	} else {
		op["op"], op["expected"] = "add", "ABSENT"
	}
	e.ops = append(e.ops, op)
	return nil
}

func (e *editor) revision(source []byte) error {
	switch e.kind {
	case "cdx":
		if e.path == "/version" {
			return nil
		}
		n := int64(1)
		if old, present := e.doc["version"]; present {
			var ok bool
			n, ok = integer(old)
			if !ok || n == maxInteger {
				return errTarget
			}
		}
		return e.set("/version", json.Number(strconv.FormatInt(n+1, 10)))
	case "spdx":
		raw, err := render(source, e.ops)
		if err != nil {
			return errTarget
		}
		return e.set("/documentNamespace", "urn:sha256:"+digest(raw))
	}
	return nil
}

// Propose returns a speculative working copy. A caller must rerun its exact
// original assessment on these bytes and call Verify before releasing a fix.
func Propose(raw, facts []byte, assessment object) ([]byte, object, error) {
	if len(raw) > format.MaxBytes {
		return nil, nil, errTarget
	}
	f, err := readFacts(raw, facts)
	if err != nil {
		return nil, nil, err
	}
	var comma object
	if f["method"] == "REMOVE_TRAILING_COMMA" {
		position, ok := integer(f["value"])
		end := bytes.TrimRight(raw, " \r\n\t")
		if !ok || len(end) < 3 || end[len(end)-1] != '}' {
			return nil, nil, errTarget
		}
		prev := bytes.TrimRight(end[:len(end)-1], " \r\n\t")
		if int64(len(prev)) != position+1 || prev[position] != ',' || bytes.HasSuffix(bytes.TrimRight(prev[:position], " \r\n\t"), []byte("{")) {
			return nil, nil, errTarget
		}
		raw = append(bytes.Clone(raw[:position]), raw[position+1:]...)
		comma = object{"op": "remove-trailing-comma", "path": "", "byteOffset": position, "oldValue": ","}
	}
	doc, err := format.Parse(raw)
	if err != nil {
		return nil, nil, errTarget
	}
	e := editor{doc: doc, facts: f, target: obj(f["target"])}
	e.path = str(e.target["pointer"])
	if err = e.bind(); err != nil {
		return nil, nil, err
	}
	if comma != nil {
		e.choose("REMOVE_TRAILING_COMMA")
	} else if err = e.prepare(); err != nil {
		return nil, nil, err
	}
	if len(e.ops) == 0 && comma == nil {
		return nil, nil, errTarget
	}
	proposal, err := e.describe(assessment)
	if err != nil {
		return nil, nil, err
	}
	return e.finish(raw, proposal, comma)
}

// Both single and grouped fixes require the original diagnostic at this target.
func (e *editor) describe(assessment object) (object, error) {
	f := e.facts
	if e.method == "" || f["method"] != nil && f["method"] != e.method {
		return nil, errTarget
	}
	checks := e.diagnoses(assessment)
	intent := object{"method": e.method, "target": e.target}
	proposal := object{"intent": intent, "checks": checks, "origin": f["origin"], "synthetic": f["synthetic"]}
	if slices.Contains(editMethods(), e.method) {
		if !available(assessment) || obj(assessment["format"])["status"] != "VALID" || f["method"] != e.method || obj(f["value"])["confirmedEdit"] != true {
			return nil, errDiagnosis
		}
		proposal["checks"] = []any{}
		proposal["outcome"] = "EDIT_ONLY"
	} else if len(checks) == 0 {
		return nil, errDiagnosis
	} else {
		intent["ruleId"] = checks[0]
	}
	return proposal, nil
}

// Revision, preservation and protection are document-level checks. Run once
// after staging every field, before any result can leave the planner.
func (e *editor) finish(raw []byte, proposal, comma object) ([]byte, object, error) {
	var err error
	n := len(e.ops)
	if err = e.revision(raw); err != nil {
		return nil, nil, err
	}
	if len(e.ops) > n {
		e.ops = append([]any{e.ops[n]}, e.ops[:n]...)
	}
	candidate, err := render(raw, e.ops)
	if err != nil || len(candidate) > format.MaxBytes {
		return nil, nil, errTarget
	}
	check, err := format.Parse(candidate)
	if err != nil || !reflect.DeepEqual(check, e.doc) {
		return nil, nil, errTarget
	}
	// A new serial or namespace must not silently turn a pre-existing link
	// into a self-reference. Recheck protection after all grouped edits.
	updated := editor{doc: check, kind: e.kind, refs: map[string]int{}}
	if updated.protected(check, true) {
		return nil, nil, errProtected
	}
	if comma != nil {
		e.ops = append([]any{comma}, e.ops...)
	}
	proposal["operations"] = e.ops
	return candidate, proposal, nil
}
