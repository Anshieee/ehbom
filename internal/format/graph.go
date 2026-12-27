package format

import (
	"encoding/json"
	"errors"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/piprate/json-gold/ld"
)

const contextIRI = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"

type pinnedContext struct{}

func (pinnedContext) LoadDocument(iri string) (*ld.RemoteDocument, error) {
	if iri != contextIRI {
		return nil, errors.New("unregistered JSON-LD context")
	}
	b, err := resources.ReadFile("schemas/spdx-context.jsonld")
	if err != nil {
		return nil, err
	}
	var ctx object
	if err = json.Unmarshal(b, &ctx); err != nil {
		return nil, err
	}
	return &ld.RemoteDocument{DocumentURL: iri, Document: ctx}, nil
}

type term struct{ value, datatype string }

func (v term) matches(kind string) bool {
	switch kind {
	case "":
		return true
	case "IRI":
		return v.datatype == "" && !strings.HasPrefix(v.value, "_:")
	case "BlankNodeOrIRI":
		return v.datatype == ""
	case "Literal":
		return v.datatype != ""
	}
	return false
}

var decimalPattern = regexp.MustCompile(`^[-+]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)$`)
var integerPattern = regexp.MustCompile(`^\+?[0-9]+$`)

func (v term) validLiteral(expected string) bool {
	if expected == "" {
		return true
	}
	if v.datatype != expected {
		return false
	}
	switch expected {
	case xsd + "dateTimeStamp":
		_, err := time.Parse(time.RFC3339, v.value)
		return err == nil
	case xsd + "string":
		return true
	case xsd + "boolean":
		return v.value == "true" || v.value == "false" || v.value == "0" || v.value == "1"
	case xsd + "nonNegativeInteger":
		return integerPattern.MatchString(v.value)
	case xsd + "positiveInteger":
		return integerPattern.MatchString(v.value) && strings.Trim(v.value, "+0") != ""
	case xsd + "decimal":
		return decimalPattern.MatchString(v.value)
	case xsd + "anyURI":
		_, err := url.Parse(v.value)
		return err == nil
	}
	return false
}

type dataGraph map[string]map[string]map[term]bool

func (g dataGraph) insert(id, predicate string, v term) {
	if g[id] == nil {
		g[id] = make(map[string]map[term]bool)
	}
	if g[id][predicate] == nil {
		g[id][predicate] = map[term]bool{}
	}
	g[id][predicate][v] = true
}
func expand(document any) (dataGraph, error) {
	opts := ld.NewJsonLdOptions("")
	opts.DocumentLoader = pinnedContext{}
	opts.ProcessingMode = ld.JsonLd_1_1
	opts.SafeMode = true
	rdf, err := ld.NewJsonLdProcessor().ToRDF(document, opts)
	if err != nil {
		return nil, err
	}
	dataset, ok := rdf.(*ld.RDFDataset)
	if !ok {
		return nil, errors.New("missing RDF dataset")
	}
	graph := dataGraph{}
	for name, quads := range dataset.Graphs {
		if name != "@default" && len(quads) != 0 {
			return nil, errors.New("unexpected named graph")
		}
		for _, q := range quads {
			if !q.Valid() {
				return nil, errors.New("invalid RDF statement")
			}
			v := term{value: q.Object.GetValue()}
			if literal, ok := q.Object.(ld.Literal); ok {
				v.datatype = literal.Datatype
			}
			graph.insert(q.Subject.GetValue(), q.Predicate.GetValue(), v)
		}
	}
	return graph, nil
}
func (o *ontology) classes(g dataGraph, id string) map[string]bool {
	classes := map[string]bool{}
	var visit func(string)
	visit = func(c string) {
		if !classes[c] {
			classes[c] = true
			for _, parent := range o.parents[c] {
				visit(parent)
			}
		}
	}
	for v := range g[id][rdfType] {
		visit(v.value)
	}
	for _, typ := range o.instances[id] {
		visit(typ)
	}
	return classes
}
func sortedKeys[V any](values map[string]V) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
func (s propertyShape) conforms(v term, types map[string]map[string]bool) bool {
	if !v.matches(s.kind) || !v.validLiteral(s.datatype) {
		return false
	}
	if s.pattern != nil && !s.pattern.MatchString(v.value) {
		return false
	}
	if s.allowed != nil && !s.allowed[v.value] {
		return false
	}
	if s.class != "" && !types[v.value][s.class] {
		return false
	}
	if s.forbidden != "" && s.forbidden == v.value {
		return false
	}
	for _, blocked := range s.excluded {
		if types[v.value][blocked] {
			return false
		}
	}
	return true
}
func (r *report) spdx3() {
	rules, err := spdxShapes()
	if err != nil {
		r.engineFailure("MODEL_PARSING")
		return
	}
	graph, err := expand(r.root)
	if err != nil {
		r.add("MODEL_PARSING", "ERROR", "SPDX_JSONLD_INVALID", "The document could not be expanded using the official SPDX context.", "SPDX_GO_JSONLD", nil)
		return
	}
	r.checks["modelParsing"] = passed
	r.checks["modelVerification"] = passed
	types := make(map[string]map[string]bool, len(graph)+len(rules.instances))
	for id := range rules.instances {
		types[id] = rules.classes(graph, id)
	}
	for id := range graph {
		types[id] = rules.classes(graph, id)
	}
	violation := func(reason string) {
		f := r.add("MODEL_VERIFICATION", "ERROR", "SPDX_SHACL_VIOLATION", "The graph violates an official SPDX constraint.", "SPDX_GO_SHACL", nil)
		f["nativeMessage"] = reason
	}
	// SHACL class targets include inferred superclass membership. Count distinct
	// RDF terms, not repeated declarations in the source serialization.
	for _, id := range sortedKeys(graph) {
		for _, class := range sortedKeys(types[id]) {
			shape := rules.shapes[class]
			if !(term{value: id}).matches(shape.kind) {
				violation("Node kind constraint on " + class)
			}
			for _, p := range shape.rules {
				values := graph[id][p.path]
				if len(values) < p.minCount || p.maxCount > 0 && len(values) > p.maxCount {
					violation("Cardinality constraint on " + p.path)
				}
				for value := range values {
					if !p.conforms(value, types) {
						violation("Value constraint on " + p.path)
					}
					if r.truncated {
						return
					}
				}
			}
		}
	}
	if r.checks["modelVerification"] == passed {
		r.graphSemantics(graph, types)
	}
}

// SPDX 3.0.1 serialization §6 and the normative Core / SimpleLicensing
// constraints include conditions not encoded as SHACL shapes. Retain graph
// diagnostics without manufacturing a source pointer after graph expansion.
func (r *report) graphSemantics(graph dataGraph, types map[string]map[string]bool) {
	const core = "https://spdx.org/rdf/3.0.1/terms/Core/"
	const licensing = "https://spdx.org/rdf/3.0.1/terms/SimpleLicensing/"
	finding := func(code, message string) {
		r.add("MODEL_VERIFICATION", "ERROR", code, message, "EMBEDHARBOR", nil)
	}
	documents := 0
	for _, id := range sortedKeys(graph) {
		if r.truncated {
			return
		}
		cls, predicates := types[id], graph[id]
		if cls[core+"SpdxDocument"] {
			documents++
			if documents == 2 {
				finding("SPDX_MULTIPLE_DOCUMENTS", "A serialization may define at most one SPDX document.")
			}
		}
		if cls[core+"ElementCollection"] {
			if len(predicates[core+"element"]) != 0 && len(predicates[core+"rootElement"]) == 0 {
				finding("SPDX_COLLECTION_MISSING_ROOT", "A collection with explicit members must declare a root element.")
			}
			for _, property := range []string{"element", "rootElement"} {
				for member := range predicates[core+property] {
					if types[member.value][core+"SpdxDocument"] {
						finding("SPDX_COLLECTION_DOCUMENT", "A document cannot be a collection member or root.")
						break
					}
				}
			}
		}
		if targets := predicates[core+"to"]; cls[core+"Relationship"] && len(targets) > 1 {
			if targets[term{value: core + "NoneElement"}] || targets[term{value: core + "NoAssertionElement"}] {
				finding("SPDX_RELATIONSHIP_SPECIAL_TARGET", "A special relationship target must be the sole target.")
			}
		}
		if cls[licensing+"LicenseExpression"] {
			for expr := range predicates[licensing+"licenseExpression"] {
				if expr.value == "NONE" || expr.value == "NOASSERTION" {
					finding("SPDX_LICENSE_EXPRESSION_SENTINEL", "Represent special licensing values with their named individuals.")
				}
			}
		}
	}
}
