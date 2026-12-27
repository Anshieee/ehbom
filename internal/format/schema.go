package format

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode"

	js "github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
)

//go:embed schemas/*
var resources embed.FS
var resourceID = sync.OnceValue(func() string {
	h := sha256.New()
	files, _ := resources.ReadDir("schemas")
	for _, f := range files {
		raw, _ := resources.ReadFile("schemas/" + f.Name())
		fmt.Fprintf(h, "%s\x00%d\x00", f.Name(), len(raw))
		h.Write(raw)
	}
	return hex.EncodeToString(h.Sum(nil))
})

// Identity binds all bundled schemas, the SPDX ontology and context.
func Identity() string { return resourceID() }

type localOnly struct{}

func (localOnly) Load(string) (any, error) { return nil, errors.New("unregistered schema") }

type identifierPattern struct{}

func (identifierPattern) String() string { return "^(?!_:).+:.+" }
func (identifierPattern) MatchString(value string) bool {
	if strings.HasPrefix(value, "_:") {
		return false
	}
	if i := strings.IndexAny(value, "\n\r\u2028\u2029"); i >= 0 {
		value = value[:i]
	}
	return len(value) >= 3 && strings.Contains(value[1:len(value)-1], ":")
}

// Only the fixed SPDX 3 schema needs this lookahead unsupported by RE2.
func compilePattern(pattern string) (js.Regexp, error) {
	if pattern == (identifierPattern{}).String() {
		return identifierPattern{}, nil
	}
	return regexp.Compile(pattern)
}
func mailbox(value any) error {
	address, ok := value.(string)
	if !ok {
		return nil
	}
	bad := errors.New("invalid mailbox")
	local, domain, found := strings.Cut(address, "@")
	if !found || len(domain) > 253 || len(local) > 64 || domain == "" {
		return bad
	}
	if parsed, e := mail.ParseAddress(local + "@example.org"); e != nil || parsed.Name != "" || strings.ContainsAny(local, "\r\n<>") {
		return bad
	}
	if strings.HasPrefix(domain, "[") && strings.HasSuffix(domain, "]") {
		inner := domain[1 : len(domain)-1]
		v6 := len(inner) > 5 && strings.EqualFold(inner[:5], "IPv6:")
		if v6 {
			inner = inner[5:]
		}
		addr, e := netip.ParseAddr(inner)
		if e != nil || addr.Zone() != "" || addr.Is6() != v6 {
			return bad
		}
		return nil
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return bad
		}
		for _, ch := range label {
			if !unicode.IsLetter(ch) && !unicode.IsDigit(ch) && !unicode.IsMark(ch) && ch != '-' {
				return bad
			}
		}
	}
	return nil
}
func schemaFor(version string) func() (*js.Schema, error) {
	return sync.OnceValues(func() (*js.Schema, error) {
		c := js.NewCompiler()
		c.UseLoader(localOnly{})
		c.AssertFormat()
		c.UseRegexpEngine(compilePattern)
		c.RegisterFormat(&js.Format{Name: "idn-email", Validate: mailbox})
		base := "http://cyclonedx.org/schema/"
		files := []string{"bom-" + version + ".schema.json", "jsf-0.82.schema.json", "spdx.schema.json"}
		switch version {
		case "1.7":
			files = append(files, "cryptography-defs.schema.json")
		case "2.3":
			files = []string{"spdx-2.3.schema.json"}
			base = "https://spdx.org/2.3/"
		case "3.0.1":
			files = []string{"spdx-schema.json"}
			base = "https://spdx.org/3.0.1/"
		}
		for _, filename := range files {
			dataFile := filename
			if filename == "spdx.schema.json" {
				dataFile = "spdx-" + strings.ReplaceAll(version, ".", "") + ".schema.json"
			}
			if filename == "jsf-0.82.schema.json" && version == "1.4" {
				dataFile = "jsf-0.82-14.schema.json"
			}
			data, err := resources.ReadFile("schemas/" + dataFile)
			if err != nil {
				return nil, err
			}
			schema, err := js.UnmarshalJSON(bytes.NewReader(data))
			if err != nil {
				return nil, err
			}
			if err = c.AddResource(base+filename, schema); err != nil {
				return nil, err
			}
		}
		return c.Compile(base + files[0])
	})
}

var schemas = map[string]func() (*js.Schema, error){
	"1.4": schemaFor("1.4"), "1.5": schemaFor("1.5"), "1.6": schemaFor("1.6"), "1.7": schemaFor("1.7"),
	"2.3": schemaFor("2.3"), "3.0.1": schemaFor("3.0.1"),
}

func bounded(value string) string {
	if len(value) <= 512 || units(value) <= 512 {
		return value
	}
	n := 0
	for i, r := range value {
		n++
		if r > 0xffff {
			n++
		}
		if n > 512 {
			return value[:i] + "…"
		}
	}
	return value
}
func (r *report) schema() bool {
	s, e := schemas[r.version]()
	if e != nil {
		r.engineFailure("SCHEMA_VALIDATION")
		return false
	}
	// The pinned 3.0.1 schema constrains @graph items independently. Each
	// invalid item can generate over 70 alternate class errors. Validate bounded
	// groups, retaining absolute source pointers. SHACL still sees one graph.
	const batch = 128
	if graph := list(asObject(r.root)["@graph"]); r.version == "3.0.1" && len(graph) > batch {
		part := object{"@context": asObject(r.root)["@context"]}
		for offset := 0; offset < len(graph); offset += batch {
			end := min(offset+batch, len(graph))
			part["@graph"] = graph[offset:end]
			if offset == 0 {
				// Also validate all original document-level properties.
				first := object{}
				for key, v := range asObject(r.root) {
					first[key] = v
				}
				first["@graph"] = part["@graph"]
				e = s.Validate(first)
			} else {
				e = s.Validate(part)
			}
			if e != nil {
				r.schemaFailure(e, offset)
				if r.truncated || r.status == "ENGINE_ERROR" {
					break
				}
			}
		}
		return r.status == ""
	}
	e = s.Validate(r.root)
	if e == nil {
		return true
	}
	r.schemaFailure(e, 0)
	return false
}

func (r *report) schemaFailure(e error, graphOffset int) {
	var violation *js.ValidationError
	if !errors.As(e, &violation) {
		r.engineFailure("SCHEMA_VALIDATION")
		return
	}
	r.schemaIssues(violation, graphOffset)
	if len(r.findings) == 0 {
		r.engineFailure("SCHEMA_VALIDATION")
		return
	}
	if r.tokens > 50000 {
		r.truncated = true
		r.findings = r.findings[:1]
	}
}
func (r *report) schemaIssues(v *js.ValidationError, graphOffset int) {
	// The Go validator visits map properties in random order. Stable sorting
	// also makes a capped diagnostic set reproducible across machines.
	if len(r.findings) >= maxFindings {
		r.truncated = true
		return
	}
	if len(v.Causes) > 0 {
		switch v.ErrorKind.(type) {
		case *kind.OneOf, *kind.AnyOf:
			// Keep both the failing combination and its concrete diagnostics.
			// A repair cannot infer a required field from a rejected branch.
			r.schemaDiagnostic(v, graphOffset)
		}
		sort.SliceStable(v.Causes, func(i, j int) bool {
			a, b := v.Causes[i], v.Causes[j]
			if cmp := slices.Compare(a.InstanceLocation, b.InstanceLocation); cmp != 0 {
				return cmp < 0
			}
			return a.SchemaURL < b.SchemaURL
		})
		for _, child := range v.Causes {
			r.schemaIssues(child, graphOffset)
			if r.truncated {
				break
			}
		}
		return
	}
	if c, ok := v.ErrorKind.(*kind.Const); ok && r.version == "3.0.1" && strings.HasPrefix(text(c.Want), "Not a ") {
		// Generated SPDX discriminators reject every unrelated class. Keeping
		// these would displace errors from the matching class before the cap.
		return
	}
	r.schemaDiagnostic(v, graphOffset)
}

func (r *report) schemaDiagnostic(v *js.ValidationError, graphOffset int) {
	keyword := "schema"
	if k := v.ErrorKind.KeywordPath(); len(k) > 0 {
		keyword = k[0]
	}
	var ptr strings.Builder
	for i, segment := range v.InstanceLocation {
		if graphOffset != 0 && i == 1 && v.InstanceLocation[0] == "@graph" {
			if idx, err := strconv.Atoi(segment); err == nil {
				segment = strconv.Itoa(idx + graphOffset)
			}
		}
		ptr.WriteByte('/')
		ptr.WriteString(escape(segment))
		if ptr.Len() > 4096 {
			break
		}
	}
	pointer := ptr.String()
	source := "CYCLONEDX_JSON_SCHEMA"
	if r.format == "SPDX" {
		source = "SPDX_OFFICIAL_JSON_SCHEMA"
	}
	add := func(path, key string) object {
		f := r.add("SCHEMA_VALIDATION", "ERROR", "FORMAT_SCHEMA_VIOLATION", "The value violates an official schema constraint.", source, location(path, bounded(key)))
		f["schemaKeyword"] = keyword
		f["nativeCode"] = keyword
		f["nativeMessage"] = "Failed the " + keyword + " schema constraint."
		return f
	}
	switch k := v.ErrorKind.(type) {
	case *kind.Required:
		sort.Strings(k.Missing)
		for _, p := range k.Missing {
			f := add(pointer, p)
			f["nativeMessage"] = fmt.Sprintf("Required property %q was not found.", p)
			if r.version == "2.3" && pointer == "" && p == "documentNamespace" {
				f["code"] = "SPDX_DOCUMENT_NAMESPACE_REQUIRED"
			}
		}
	case *kind.AdditionalProperties:
		sort.Strings(k.Properties)
		for _, p := range k.Properties {
			if len(r.findings) >= maxFindings {
				r.truncated = true
				break
			}
			add(pointer+"/"+escape(p), p)
		}
	case *kind.Type:
		f := add(pointer, "")
		f["expected"] = strings.Join(k.Want, ", ")
		f["actual"] = k.Got
		f["nativeMessage"] = fmt.Sprintf("Expected %s but found %s.", f["expected"], k.Got)
	case *kind.Format:
		// k.Want comes from the pinned schema. The underlying error includes
		// the submitted value and must not be copied to the diagnostic.
		f := add(pointer, "")
		f["expected"] = k.Want
		f["nativeMessage"] = "The value does not match the " + k.Want + " format."
	case *kind.Pattern:
		f := add(pointer, "")
		f["expected"] = bounded(k.Want)
		if r.version == "2.3" && pointer == "/creationInfo/created" {
			f["code"] = "SPDX_CREATION_TIME_INVALID"
		}
	case *kind.Enum:
		f := add(pointer, "")
		allowed := bounded(fmt.Sprint(k.Want))
		f["expected"] = allowed
		f["nativeMessage"] = bounded("Expected one of " + allowed)
	case *kind.MaxItems:
		add(pointer, "")["nativeMessage"] = fmt.Sprintf("Expected at most %d items but found %d", k.Want, k.Got)
	case *kind.Not:
		f := add(pointer, "")
		f["schemaKeyword"], f["nativeCode"] = "not", "not"
		f["nativeMessage"] = "The value matches a prohibited schema."
		if r.format == "CYCLONEDX" {
			if clause := negatedClause(r.version, v.SchemaURL); clause != "" {
				f["nativeMessage"] = "must not be valid to the schema " + clause
			}
		}
	default:
		add(pointer, "")
	}
}

// The Go validator exposes the failed "not" location but no required fields.
// Resolve only the schema fragment in the bundled document, never a remote URL.
func negatedClause(version, schemaURL string) string {
	filename := "bom-" + version + ".schema.json"
	fragment, ok := strings.CutPrefix(schemaURL, "http://cyclonedx.org/schema/"+filename+"#/")
	if !ok {
		return ""
	}
	data, err := resources.ReadFile("schemas/" + filename)
	if err != nil {
		return ""
	}
	var node any
	if json.Unmarshal(data, &node) != nil {
		return ""
	}
	for _, key := range strings.Split(fragment, "/") {
		if items, ok := node.([]any); ok {
			n, err := strconv.Atoi(key)
			if err != nil || n < 0 || n >= len(items) {
				return ""
			}
			node = items[n]
		} else {
			node = asObject(node)[key]
		}
	}
	if clause := asObject(node)["not"]; clause != nil {
		raw, _ := json.Marshal(clause)
		if len(raw) <= 460 {
			return string(raw)
		}
	}
	return ""
}
