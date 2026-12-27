package profile

import (
	"slices"
	"strconv"
	"strings"
)

const CRAReadinessProfile = "eu-cra-sbom-readiness"

type craEvidence struct {
	Relationships          relationshipReport     `json:"relationships"`
	Inferred               bool                   `json:"inferred"`
	ProfileID              string                 `json:"profileId"`
	Format                 string                 `json:"format"`
	Version                string                 `json:"version"`
	Unsupported            bool                   `json:"unsupported"`
	Subject                *TechnicalObservation  `json:"subject,omitempty"`
	Components             ObservationResult      `json:"components"`
	ComponentsDeclared     bool                   `json:"componentsDeclared"`
	Dependencies           string                 `json:"dependencies"`
	DependencyCount        int                    `json:"dependencyCount"`
	DependencyIssues       []TechnicalObservation `json:"dependencyIssues"`
	Recommendations        []TechnicalObservation `json:"recommendations"`
	RecommendationsChecked bool                   `json:"recommendationsChecked"`
}

type craNode struct {
	data         Object
	ref, pointer string
}

func (n craNode) observation(code, field string) TechnicalObservation {
	return TechnicalObservation{Code: code, Component: cisaBounded(text(n.data, "name")),
		Reference: cisaBounded(n.ref), Path: cisaPointer(n.pointer), Field: field}
}

type craEdge struct{ target, pointer string }

type craGraph struct {
	nodes     map[string]craNode
	ambiguous map[string]bool
	edges     []craEdge
	external  map[string]bool
	subject   *craNode
	empty     bool
	unknown   bool
	unmapped  bool
	inferred  bool
}

func observeCRA(input *evidenceSet) craEvidence {
	doc := input.doc
	result := craEvidence{ProfileID: CRAReadinessProfile, Format: doc.Format, Version: strings.TrimPrefix(doc.Version, "SPDX-"),
		Components: ObservationResult{[]TechnicalObservation{}, true}, DependencyIssues: []TechnicalObservation{}, Recommendations: []TechnicalObservation{}}
	if doc.Encoding != "JSON-LD" && doc.Encoding != "JSON" {
		result.Unsupported = true
		return result
	}
	graph := craGraph{nodes: map[string]craNode{}, ambiguous: map[string]bool{}, external: map[string]bool{}}
	result.Relationships = input.relationships()
	add := func(n craNode) {
		result.ComponentsDeclared = true
		// Names or SPDX element IDs establish identifiability without requiring
		// optional external identifiers. Components with no refs can still be named.
		if !craIdentifiable(doc, n.data) {
			result.Components.add(n.observation("UNIDENTIFIABLE_COMPONENT", ""))
		}
		if n.ref != "" {
			if _, exists := graph.nodes[n.ref]; exists {
				graph.ambiguous[n.ref] = true
				if doc.Encoding == "JSON-LD" {
					result.Components.add(n.observation("DUPLICATE_COMPONENT_REFERENCE", ""))
				}
			}
			graph.nodes[n.ref] = n
		}
	}
	if doc.Encoding == "JSON-LD" {
		graph.spdx3(doc, add)
		result.recommendSpdx3(doc)
	} else {
		visitComponents(doc, func(c Object, pointer string) { add(craNode{c, doc.Ref(c), pointer}) })
		if doc.Format == "CycloneDX" {
			graph.cycloneDX(doc)
		} else {
			graph.spdx2(doc)
		}
	}
	if graph.subject != nil {
		result.Inferred = graph.inferred
		// An explicitly described SPDX file or snippet may be the subject.
		result.ComponentsDeclared = true
		observation := graph.subject.observation("SUBJECT_DECLARED", "")
		result.Subject = &observation
	}
	result.dependencies(graph)
	if doc.Encoding == "JSON" {
		result.RecommendationsChecked = true
		result.reuseObservations(input)
	}
	return result
}

func (r *craEvidence) reuseObservations(input *evidenceSet) {
	declarations := referenceCheck(input.doc, false)
	for _, observation := range declarations.Observations {
		observation.Component = cisaBounded(observation.Component)
		observation.Reference = cisaBounded(observation.Reference)
		observation.Path = cisaPointer(observation.Path)
		r.Components.add(observation)
	}
	refs := input.dependencies()
	// Restrict generic reference findings to the selected root's direct edges.
	if r.Dependencies == "DIRECT_DEPENDENCIES_DECLARED" {
		for _, ref := range refs.Observations {
			if ref.Code == "DANGLING_REFERENCE" {
				for _, edge := range r.DependencyIssues {
					if edge.Path == ref.Path {
						r.Dependencies = "INVALID_DIRECT_REFERENCE"
					}
				}
			}
		}
	}
	identities, fields := input.versions(), completeness(input.doc)
	// A single representative observation per practice, preserving real locations.
	seen := make(map[string]int)
	truncated := false
	for _, facts := range []ObservationResult{identities, fields} {
		for _, observation := range facts.Observations {
			code := observation.Code
			if code == "FIELD_NOT_DECLARED" {
				switch observation.Field {
				case "identity":
					code = "IDENTIFIER_NOT_DECLARED"
				case "supplier":
					code = "SUPPLIER_NOT_DECLARED"
				case "version", "versionInfo":
					code = "VERSION_NOT_DECLARED"
				default:
					continue
				}
			}
			limit := 1
			if code == versionConflict || code == versionUncertain {
				limit = 100
			}
			if seen[code] >= limit {
				truncated = truncated || limit > 1
				continue
			}
			seen[code]++
			observation.Code = code
			observation.Component = cisaBounded(observation.Component)
			observation.Path = cisaPointer(observation.Path)
			observation.Reference = cisaBounded(observation.Reference)
			r.Recommendations = append(r.Recommendations, observation)
		}
	}
	if truncated || !identities.Complete || !fields.Complete {
		r.Recommendations = append(r.Recommendations, TechnicalObservation{Code: "RECOMMENDATIONS_PARTIAL"})
	}
}

func (r *craEvidence) dependencies(g craGraph) {
	r.Dependencies = "SUBJECT_UNDETERMINED"
	if g.subject == nil {
		return
	}
	r.Dependencies = "DEPENDENCIES_UNDECLARED"
	local := map[string]bool{}
	if g.unknown {
		r.Dependencies = "DEPENDENCIES_UNKNOWN"
	}
	var invalid, external *TechnicalObservation
	for _, edge := range g.edges {
		n, exists := g.nodes[edge.target]
		if g.external[edge.target] || cdxExternalID.MatchString(edge.target) {
			evidence := TechnicalObservation{Code: "EXTERNAL_DEPENDENCY", Reference: cisaBounded(edge.target), Path: cisaPointer(edge.pointer)}
			external = &evidence
		} else if !exists || g.ambiguous[edge.target] || edge.target == g.subject.ref {
			evidence := TechnicalObservation{Code: "INVALID_DIRECT_REFERENCE", Reference: cisaBounded(edge.target), Path: cisaPointer(edge.pointer)}
			invalid = &evidence
		} else if !local[edge.target] {
			local[edge.target] = true
			if len(r.DependencyIssues) < 10 {
				evidence := n.observation("DIRECT_REFERENCE", "")
				evidence.Path = cisaPointer(edge.pointer)
				r.DependencyIssues = append(r.DependencyIssues, evidence)
			}
		}
	}
	r.DependencyCount = len(local)
	switch {
	case invalid != nil:
		r.Dependencies, r.DependencyIssues = "INVALID_DIRECT_REFERENCE", []TechnicalObservation{*invalid}
	case g.empty && len(g.edges) > 0:
		r.Dependencies = "CONFLICTING_DEPENDENCY_DECLARATION"
	case external != nil:
		r.Dependencies, r.DependencyIssues = "EXTERNAL_DEPENDENCY", []TechnicalObservation{*external}
	case g.unknown:
	case g.unmapped:
		r.Dependencies = "DEPENDENCY_EXPRESSION_UNSUPPORTED"
	case len(local) > 0:
		r.Dependencies = "DIRECT_DEPENDENCIES_DECLARED"
	case g.empty:
		r.Dependencies = "EXPLICITLY_NO_DEPENDENCIES"
	}
}

func (g *craGraph) selectSubject(candidates []string) {
	var selected *craNode
	for _, ref := range candidates {
		n, ok := g.nodes[ref]
		if !ok || g.ambiguous[ref] || (selected != nil && ref != selected.ref) {
			return
		}
		selected = &n
	}
	g.subject = selected
}

func craIdentifiable(doc *Document, component Object) bool {
	if doc.Format == "SPDX" && (doc.Ref(component) != "" || text(component, "spdxId") != "") {
		return true
	}
	return bsiDeclared(text(component, "name")) || bsiPURL(doc.PURL(component)) || validCPE(text(component, "cpe"))
}

func (g *craGraph) cycloneDX(doc *Document) {
	if doc.Root == nil || !craIdentifiable(doc, doc.Root) || g.ambiguous[doc.Ref(doc.Root)] {
		return
	}
	g.subject = &craNode{doc.Root, doc.Ref(doc.Root), "/metadata/component"}
	if g.subject.ref == "" {
		return
	}
	var visitServices func([]any, string)
	visitServices = func(items []any, parent string) {
		for i, item := range items {
			service := obj(item)
			pointer := craIndex(parent, i)
			ref := doc.Ref(service)
			if ref != "" {
				if _, exists := g.nodes[ref]; exists {
					g.ambiguous[ref] = true
				}
				g.nodes[ref] = craNode{service, ref, pointer}
			}
			visitServices(arr(service["services"]), pointer+"/services")
		}
	}
	visitServices(arr(doc.Raw["services"]), "/services")
	if g.ambiguous[g.subject.ref] {
		g.subject = nil
		return
	}
	for i, item := range arr(doc.Raw["dependencies"]) {
		edge := obj(item)
		if text(edge, "ref") != g.subject.ref {
			continue
		}
		targets, declared := edge["dependsOn"].([]any)
		g.empty = g.empty || declared && len(targets) == 0
		for j, ref := range targets {
			g.edges = append(g.edges, craEdge{str(ref), craIndex(craIndex("/dependencies", i)+"/dependsOn", j)})
		}
	}
}

func (g *craGraph) spdx2(doc *Document) {
	var candidates []string
	for _, item := range arr(doc.Raw["documentDescribes"]) {
		candidates = append(candidates, str(item))
	}
	root := text(doc.Raw, "SPDXID")
	relationships := arr(doc.Raw["relationships"])
	for _, item := range relationships {
		r := obj(item)
		if text(r, "relationshipType") == "DESCRIBES" && text(r, "spdxElementId") == root {
			candidates = append(candidates, text(r, "relatedSpdxElement"))
		}
		if text(r, "relationshipType") == "DESCRIBED_BY" && text(r, "relatedSpdxElement") == root {
			candidates = append(candidates, text(r, "spdxElementId"))
		}
	}
	// SPDX model verification allows the single-package case without DESCRIBES.
	if len(candidates) == 0 && len(doc.Components) == 1 {
		g.inferred = true
		candidates = []string{doc.Ref(doc.Components[0])}
	}
	for _, field := range []string{"files", "snippets"} {
		for i, item := range arr(doc.Raw[field]) {
			f := obj(item)
			ref := doc.Ref(f)
			// Packages, files and snippets share the SPDX element ID namespace.
			// A later declaration must not silently change the dependency target.
			if _, seen := g.nodes[ref]; seen {
				g.ambiguous[ref] = true
				continue
			}
			g.nodes[ref] = craNode{f, ref, craIndex("/"+field, i)}
		}
	}
	g.selectSubject(candidates)
	if g.subject == nil {
		return
	}
	for i, item := range relationships {
		r := obj(item)
		kind, from, to := text(r, "relationshipType"), text(r, "spdxElementId"), text(r, "relatedSpdxElement")
		pointer := craIndex("/relationships", i)
		switch {
		case from == g.subject.ref && slices.Contains([]string{"DEPENDS_ON", "STATIC_LINK", "DYNAMIC_LINK"}, kind):
			g.spdxEdge(doc, to, pointer+"/relatedSpdxElement")
		case to == g.subject.ref && (kind == "DEPENDENCY_OF" || strings.HasSuffix(kind, "_DEPENDENCY_OF")):
			g.spdxEdge(doc, from, pointer+"/spdxElementId")
		}
	}
}

func (g *craGraph) spdxEdge(doc *Document, ref, pointer string) {
	switch ref {
	case "NONE", "NoneElement", "https://spdx.org/rdf/3.0.1/terms/Core/NoneElement":
		g.empty = true
	case "NOASSERTION", "NoAssertionElement", "https://spdx.org/rdf/3.0.1/terms/Core/NoAssertionElement":
		g.unknown = true
	default:
		if parts := spdxExternalID.FindStringSubmatch(ref); parts != nil {
			for _, entry := range arr(doc.Raw["externalDocumentRefs"]) {
				if text(obj(entry), "externalDocumentId") == parts[1] {
					g.external[ref] = true
					break
				}
			}
		}
		g.edges = append(g.edges, craEdge{ref, pointer})
	}
}

func craIndex(path string, i int) string { return path + "/" + strconv.Itoa(i) }

func (g *craGraph) spdx3(doc *Document, add func(craNode)) {
	var documents, boms []Object
	groups := map[string]Object{}
	relationships := []craNode{}
	for i, item := range arr(doc.Raw["@graph"]) {
		c := obj(item)
		ref := text(c, "spdxId")
		n := craNode{c, ref, craIndex("/@graph", i)}
		switch text(c, "type") {
		case "SpdxDocument":
			documents = append(documents, c)
		case "software_Sbom", "Bom":
			boms = append(boms, c)
			groups[ref] = c
		case "software_Package", "software_File", "software_Snippet":
			add(n)
		case "Relationship", "LifecycleScopedRelationship":
			relationships = append(relationships, n)
		}
	}
	var candidates []string
	collections := documents
	if len(collections) == 0 {
		collections = boms
	}
	grouped := map[string][]string{}
	for _, r := range relationships {
		if text(r.data, "relationshipType") == "describes" {
			for _, target := range arr(r.data["to"]) {
				from := craSpdx3Ref(r.data["from"])
				grouped[from] = append(grouped[from], craSpdx3Ref(target))
			}
		}
	}
	for _, collection := range collections {
		for _, entry := range arr(collection["import"]) {
			g.external[text(obj(entry), "externalSpdxId")] = true
		}
		refs := grouped[text(collection, "spdxId")]
		for _, root := range arr(collection["rootElement"]) {
			refs = append(refs, craSpdx3Ref(root))
		}
		for _, ref := range refs {
			if group := groups[ref]; group != nil {
				roots := grouped[ref]
				for _, target := range arr(group["rootElement"]) {
					roots = append(roots, craSpdx3Ref(target))
				}
				if len(roots) == 0 {
					return
				}
				candidates = append(candidates, roots...)
			} else {
				candidates = append(candidates, ref)
			}
		}
	}
	g.selectSubject(candidates)
	if g.subject == nil {
		return
	}
	for _, r := range relationships {
		if craSpdx3Ref(r.data["from"]) != g.subject.ref || !slices.Contains([]string{"dependsOn", "hasStaticLink", "hasDynamicLink", "hasOptionalDependency", "hasProvidedDependency"}, text(r.data, "relationshipType")) {
			continue
		}
		for j, target := range arr(r.data["to"]) {
			ref := craSpdx3Ref(target)
			pointer := craIndex(r.pointer+"/to", j)
			if inline := obj(target); inline != nil {
				switch text(inline, "type") {
				case "software_Package", "software_File", "software_Snippet":
					if _, seen := g.nodes[ref]; !seen && ref != "" {
						add(craNode{inline, ref, pointer})
					}
				default:
					g.unmapped = true
					continue
				}
			}
			g.spdxEdge(doc, ref, pointer)
		}
	}
}

func craSpdx3Ref(value any) string {
	if node := obj(value); node != nil {
		if id := text(node, "spdxId"); id != "" {
			return id
		}
		return text(node, "@id")
	}
	return str(value)
}

// Only mapped SPDX packages have a version/supplier/identifier recommendation.
func (r *craEvidence) recommendSpdx3(doc *Document) {
	seen := map[string]bool{}
	for i, item := range arr(doc.Raw["@graph"]) {
		node := obj(item)
		if text(node, "type") != "software_Package" {
			continue
		}
		r.RecommendationsChecked = true
		n := craNode{node, text(node, "spdxId"), craIndex("/@graph", i)}
		supplier := false
		for _, agent := range arr(node["suppliedBy"]) {
			id := str(agent)
			supplier = supplier || id != "" && !strings.HasSuffix(id, "/NoAssertionElement") && id != "NoAssertionElement"
		}
		for _, option := range []struct {
			declared    bool
			code, field string
		}{
			{spdxExternalIdentifier(node), "IDENTIFIER_NOT_DECLARED", "externalIdentifier"},
			{supplier, "SUPPLIER_NOT_DECLARED", "suppliedBy"},
			{bsiDeclared(text(node, "software_packageVersion")), "VERSION_NOT_DECLARED", "software_packageVersion"},
		} {
			if !option.declared && !seen[option.code] {
				seen[option.code] = true
				r.Recommendations = append(r.Recommendations, n.observation(option.code, option.field))
			}
		}
	}
}
