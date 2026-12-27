package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/embedharbor/ehbom/internal/format"
	c "github.com/embedharbor/ehbom/pkg/contract"
)

// Keep terminal control characters, bidirectional overrides and very long
// user-supplied strings out of the display. Preserve readable Unicode names.
func displayText(s string, maxRunes int) string {
	n := 0
	for i := range s {
		if n == maxRunes {
			s = s[:i] + "…"
			break
		}
		n++
	}
	q := strconv.Quote(s)
	return q[1 : len(q)-1]
}

type sampleNames []string

func (names *sampleNames) add(s string) {
	if len(*names) >= 4 {
		return
	}
	name := displayText(s, 80)
	if strings.TrimSpace(name) != "" && !slices.Contains(*names, name) {
		*names = append(*names, name)
	}
}

func (names sampleNames) String() string {
	switch len(names) {
	case 0:
		return "Not declared"
	case 4:
		return strings.Join(names[:3], ", ") + ", …"
	default:
		return strings.Join(names, ", ")
	}
}

type inventory struct {
	authors, suppliers, tools, examples sampleNames
	componentCount, edgeCount           int
	hasComponents, hasDependencies      bool
	dependenciesUnknown                 bool
}

func (v *inventory) component(node c.Object, versionKey string) {
	if node == nil {
		return
	}
	v.componentCount++
	v.hasComponents = true
	if name := text(node["name"]); name != "" && len(v.examples) < 4 {
		if version := text(node[versionKey]); version != "" {
			name += "@" + version
		}
		v.examples.add(name)
	}
}

func (v *inventory) cyclone(doc c.Object) {
	meta := obj(doc["metadata"])
	for _, author := range list(meta["authors"]) {
		v.authors.add(text(obj(author)["name"]))
	}
	modern := doc["specVersion"] == "1.6" || doc["specVersion"] == "1.7"
	if name := text(obj(meta["manufacturer"])["name"]); modern && name != "" && len(v.authors) == 0 {
		v.authors.add(name + " (manufacturer)")
	}
	v.suppliers.add(text(obj(meta["supplier"])["name"]))
	tools := obj(meta["tools"])
	for _, group := range [][]any{list(meta["tools"]), list(tools["components"]), list(tools["services"])} {
		for _, item := range group {
			v.tools.add(text(obj(item)["name"]))
		}
	}
	// Count the product subject and nested components, excluding tool definitions.
	var visit func(c.Object)
	visit = func(component c.Object) {
		v.component(component, "version")
		v.suppliers.add(text(obj(component["supplier"])["name"]))
		for _, child := range list(component["components"]) {
			visit(obj(child))
		}
	}
	v.hasComponents = list(doc["components"]) != nil
	visit(obj(meta["component"]))
	for _, item := range list(doc["components"]) {
		visit(obj(item))
	}
	entries := list(doc["dependencies"])
	v.hasDependencies = entries != nil && len(entries) == 0
	for _, entry := range entries {
		if refs := list(obj(entry)["dependsOn"]); refs != nil {
			v.hasDependencies = true
			v.edgeCount += len(refs)
		}
	}
}

func spdxName(s string) (string, string) {
	kind, name, _ := strings.Cut(s, ":")
	name = strings.TrimSpace(name)
	// SPDX 2.3 can append a contact in parentheses. Only show the name.
	if i := strings.LastIndexByte(name, '('); i >= 0 && strings.HasSuffix(name, ")") && strings.Contains(name[i:], "@") {
		name = name[:i]
	}
	return kind, strings.TrimSpace(name)
}

// Count declared direct links only. An explicit empty dependency set carries
// different evidence from an omitted or no-assertion declaration.
func (v *inventory) spdxDependency(target string) {
	switch target {
	case "":
		return
	case "NOASSERTION", "NoAssertionElement", "https://spdx.org/rdf/3.0.1/terms/Core/NoAssertionElement":
		v.dependenciesUnknown = true
		return
	case "NONE", "NoneElement", "https://spdx.org/rdf/3.0.1/terms/Core/NoneElement":
	default:
		v.edgeCount++
	}
	v.hasDependencies = true
}

func (v *inventory) spdx2(doc c.Object) {
	for _, item := range list(obj(doc["creationInfo"])["creators"]) {
		kind, name := spdxName(text(item))
		switch kind {
		case "Person", "Organization":
			v.authors.add(name)
		case "Tool":
			v.tools.add(name)
		}
	}
	v.hasComponents = list(doc["packages"]) != nil
	for _, item := range list(doc["packages"]) {
		pkg := obj(item)
		v.component(pkg, "versionInfo")
		_, name := spdxName(text(pkg["supplier"]))
		if pkg["supplier"] == "NOASSERTION" {
			name = "NOASSERTION"
		}
		v.suppliers.add(name)
	}
	for _, item := range list(doc["relationships"]) {
		rel := obj(item)
		kind := text(rel["relationshipType"])
		switch {
		case kind == "DEPENDS_ON", kind == "STATIC_LINK", kind == "DYNAMIC_LINK":
			v.spdxDependency(text(rel["relatedSpdxElement"]))
		case kind == "DEPENDENCY_OF", strings.HasSuffix(kind, "_DEPENDENCY_OF"):
			v.spdxDependency(text(rel["spdxElementId"]))
		}
	}
}

func graphRef(value any) string {
	node := obj(value)
	if node == nil {
		return text(value)
	}
	if id := text(node["spdxId"]); id != "" {
		return id
	}
	return text(node["@id"])
}

func (v *inventory) spdx3(doc c.Object) {
	graph := list(doc["@graph"])
	nodes := map[string]c.Object{}
	for _, item := range graph {
		n := obj(item)
		if id := graphRef(n); id != "" {
			if _, duplicate := nodes[id]; duplicate {
				nodes[id] = nil
			} else {
				nodes[id] = n
			}
		}
	}
	resolve := func(value any) c.Object {
		if node := obj(value); node != nil && (node["name"] != nil || node["createdBy"] != nil) {
			return node
		}
		return nodes[graphRef(value)]
	}
	seen := map[string]bool{}
	for _, item := range graph {
		node := obj(item)
		switch node["type"] {
		case "SpdxDocument":
			// Several documents can share one large creation record.
			if id := graphRef(node["creationInfo"]); id != "" {
				if seen[id] {
					continue
				}
				seen[id] = true
			}
			creation := resolve(node["creationInfo"])
			for _, author := range list(creation["createdBy"]) {
				v.authors.add(text(resolve(author)["name"]))
			}
			for _, tool := range list(creation["createdUsing"]) {
				v.tools.add(text(resolve(tool)["name"]))
			}
		case "software_Package", "software_File", "software_Snippet":
			v.component(node, "software_packageVersion")
			v.suppliers.add(text(resolve(node["suppliedBy"])["name"]))
		case "Relationship", "LifecycleScopedRelationship":
			switch node["relationshipType"] {
			case "dependsOn", "hasStaticLink", "hasDynamicLink", "hasOptionalDependency", "hasProvidedDependency":
				for _, target := range list(node["to"]) {
					v.spdxDependency(graphRef(target))
				}
			}
		}
	}
}

func overview(w io.Writer, raw []byte, r c.Report) error {
	f := obj(r.Assessment["format"])
	version := text(f["specificationVersion"])
	kind := text(f["format"])
	if obj(f["checks"])["versionSupport"] != "PASSED" {
		var declared string
		if kind != "" {
			declared = strings.TrimSpace(displayText(kind+" "+version, 50)) + "    "
		}
		_, err := fmt.Fprintf(w, "SBOM overview    %sNot assessed. See Format findings.\n", declared)
		return err
	}
	doc, err := format.Parse(raw)
	if err != nil {
		return err
	}
	var v inventory
	var heading string
	switch {
	case kind == "CYCLONEDX":
		heading = "CycloneDX " + version + " JSON"
		if rev, ok := doc["version"].(json.Number); ok {
			heading += "    Revision " + displayText(rev.String(), 30)
		}
		v.cyclone(doc)
	case kind == "SPDX" && version == "2.3":
		heading = "SPDX 2.3 JSON"
		v.spdx2(doc)
	case kind == "SPDX" && version == "3.0.1":
		heading = "SPDX 3.0.1 JSON-LD"
		v.spdx3(doc)
	default:
		return nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "SBOM overview    %s\n", heading)
	fmt.Fprintf(&b, "  Authors        %s\n  Suppliers      %s\n  Tools          %s\n", v.authors, v.suppliers, v.tools)
	components := "Not declared"
	if v.hasComponents {
		components = strconv.Itoa(v.componentCount)
		if len(v.examples) != 0 {
			components += "    " + v.examples.String()
		}
	}
	deps := "Not declared"
	if v.hasDependencies {
		deps = fmt.Sprintf("%d declared links", v.edgeCount)
		if v.edgeCount == 1 {
			deps = "1 declared link"
		}
	}
	if v.dependenciesUnknown {
		if v.hasDependencies {
			deps += " (some unknown)"
		} else {
			deps = "Unknown (no assertion)"
		}
	}
	fmt.Fprintf(&b, "  Components     %s\n  Dependencies   %s\n\n", components, deps)
	_, err = io.WriteString(w, b.String())
	return err
}
