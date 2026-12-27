package format

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// This reader accepts ONLY this exact, trusted, immutable model, never an
// input document. Re-audit its vocabulary, shape inventory and graph tests
// before changing this pin. It is not a general-purpose Turtle parser.
const spdxModelSHA = "b5fea1f4164bce153f3eaaa6a28e6c07a6aef84d085c06539a079af32cadb6d5"
const rdfType = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
const xsd = "http://www.w3.org/2001/XMLSchema#"

type ontology struct {
	parents   map[string][]string
	instances map[string][]string
	shapes    map[string]nodeShape
}
type nodeShape struct {
	kind  string
	rules []propertyShape
}
type propertyShape struct {
	path, kind, class, datatype, forbidden string
	minCount, maxCount                     int
	pattern                                *regexp.Regexp
	allowed                                map[string]bool
	excluded                               []string
}

var spdxShapes = sync.OnceValues(loadOntology)

func loadOntology() (*ontology, error) {
	b, err := resources.ReadFile("schemas/spdx-model.ttl")
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(b)) != spdxModelSHA {
		return nil, errors.New("unexpected SPDX model")
	}
	o := &ontology{map[string][]string{}, map[string][]string{}, map[string]nodeShape{}}
	prefixes := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^@prefix (\S+): <([^>]+)>`).FindAllStringSubmatch(string(b), -1) {
		prefixes[m[1]] = m[2]
	}
	iri := func(name string) string {
		if strings.HasPrefix(name, "<") {
			return strings.Trim(name, "<>")
		}
		p, suffix, _ := strings.Cut(name, ":")
		return prefixes[p] + suffix
	}
	// All subjects in this revision start their own paragraph. Remove comments
	// first because a literal can also contain paragraph and list delimiters.
	data := regexp.MustCompile(`(?s)rdfs:comment (?:""".*?"""|"(?:[^"\\]|\\.)*")@en`).ReplaceAllString(string(b), "")
	heading := regexp.MustCompile(`^([^\s]+) a ([^;]+) ;`)
	inheritance := regexp.MustCompile(`rdfs:subClassOf ([^;]+) ;`)
	nodeKind := regexp.MustCompile(`sh:nodeKind sh:(\w+)`)
	// A property is bracketed; its own constraints can contain nested lists.
	fields := regexp.MustCompile(`sh:(path|nodeKind|class|datatype|maxCount|minCount|hasValue) ([^\s\];,]+)`)
	pattern := regexp.MustCompile(`sh:pattern ("(?:[^"\\]|\\.)*")`)
	choices := regexp.MustCompile(`sh:in \( ([^)]*)\)`)
	ids := func(s string) []string {
		var out []string
		for _, id := range strings.Split(s, ",") {
			out = append(out, iri(strings.TrimSpace(id)))
		}
		return out
	}
	classCount, properties, patterns, lists, parents, prohibited := 0, 0, 0, 0, 0, 0
	for _, part := range strings.Split(data, "\n\n") {
		part = strings.TrimSpace(part)
		header := heading.FindStringSubmatch(part)
		if header == nil {
			continue
		}
		name := iri(header[1])
		if !strings.Contains(header[2], "owl:Class") {
			o.instances[name] = ids(header[2])
			continue
		}
		classCount++
		if m := inheritance.FindStringSubmatch(part); m != nil {
			o.parents[name] = ids(m[1])
			parents++
		}
		head, tail, _ := strings.Cut(part, "sh:property ")
		var shape nodeShape
		if m := nodeKind.FindStringSubmatch(head); m != nil {
			shape.kind = m[1]
		}
		for strings.HasPrefix(tail, "[") {
			depth, end := 0, 0
			for i, c := range tail {
				switch c {
				case '[':
					depth++
				case ']':
					depth--
				}
				if depth == 0 {
					end = i + 1
					break
				}
			}
			if end == 0 {
				return nil, errors.New("missing shape terminator")
			}
			block := tail[:end]
			tail = strings.TrimSpace(strings.TrimPrefix(tail[end:], ","))
			var p propertyShape
			for _, field := range fields.FindAllStringSubmatch(block, -1) {
				v := field[2]
				switch field[1] {
				case "path":
					p.path = iri(v)
				case "nodeKind":
					p.kind = strings.TrimPrefix(v, "sh:")
				case "class":
					if strings.Contains(block, "sh:or ") {
						p.excluded = append(p.excluded, iri(v))
					} else {
						p.class = iri(v)
					}
				case "datatype":
					p.datatype = iri(v)
				case "minCount":
					p.minCount, _ = strconv.Atoi(v)
				case "maxCount":
					p.maxCount, _ = strconv.Atoi(v)
				case "hasValue":
					p.forbidden = iri(v)
				}
			}
			if m := pattern.FindStringSubmatch(block); m != nil {
				expr, err := strconv.Unquote(m[1])
				if err != nil {
					return nil, err
				}
				p.pattern, err = regexp.Compile(expr)
				if err != nil {
					return nil, err
				}
				patterns++
			}
			if m := choices.FindStringSubmatch(block); m != nil {
				p.allowed = map[string]bool{}
				for _, v := range strings.Fields(m[1]) {
					p.allowed[iri(v)] = true
				}
				lists++
			}
			if p.forbidden != "" || len(p.excluded) > 0 {
				prohibited++
			}
			if p.path == "" {
				return nil, errors.New("missing property path")
			}
			shape.rules = append(shape.rules, p)
			properties++
		}
		if shape.kind != "" || len(shape.rules) > 0 {
			o.shapes[name] = shape
		}
	}
	if classCount != 90 || properties != 197 || patterns != 21 || lists != 28 || parents != 54 || prohibited != 13 {
		return nil, fmt.Errorf("incomplete SPDX ontology %d classes, %d paths, %d patterns, %d lists, %d inheritance, %d negated", classCount, properties, patterns, lists, parents, prohibited)
	}
	return o, nil
}
