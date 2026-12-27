package profile

import (
	"net/mail"
	"strings"
)

// An optional SPDX contact address does not supply a missing creator name.
func namedSPDXCreator(value string) bool {
	name := strings.TrimSpace(value)
	if strings.HasSuffix(name, ")") {
		if start := strings.LastIndexByte(name, '('); start >= 0 {
			contact := strings.TrimSpace(name[start+1 : len(name)-1])
			if _, err := mail.ParseAddress(contact); err == nil {
				name = strings.TrimSpace(name[:start])
			}
		}
	}
	if address, err := mail.ParseAddress(name); err == nil {
		name = address.Name
	}
	return concreteCisaValue(name)
}

func spdxPackageDeclarations(doc *Document, record func(declarationOwner, string)) {
	creation := obj(doc.Raw["creationInfo"])
	owner := newDeclarationOwner("/creationInfo", true)
	for _, field := range []string{"1.1", "1.2"} {
		owner.observe(field, "/spdxVersion", text(doc.Raw, "spdxVersion") == "SPDX-2.3")
	}
	for index, raw := range arr(creation["creators"]) {
		kind, value, valid := strings.Cut(str(raw), ":")
		value = strings.TrimSpace(value)
		if !valid || !concreteCisaValue(value) {
			continue
		}
		pointer := bsiIndex("/creationInfo/creators", index)
		switch kind {
		case "Person", "Organization":
			owner.observe("1.3", pointer, namedSPDXCreator(value))
		case "Tool":
			owner.spdxTool(pointer, value)
		}
	}
	owner.observe("1.7", "/creationInfo/created", concreteCisaValue(text(creation, "created")))
	for statement := range strings.SplitSeq(text(creation, "comment"), ";") {
		if phase, ok := strings.CutPrefix(strings.TrimSpace(statement), "Lifecycle:"); ok {
			owner.observe("1.8", "/creationInfo/comment", declaredGenerationPhase.MatchString(strings.TrimSpace(phase)))
		}
	}
	owner.comment(doc.Raw, "/comment")
	owner.comment(creation, "/creationInfo/comment")
	record(owner, "")
	edges := map[string]string{}
	for index, raw := range arr(doc.Raw["relationships"]) {
		relation := obj(raw)
		from, to := text(relation, "spdxElementId"), text(relation, "relatedSpdxElement")
		switch text(relation, "relationshipType") {
		case "DEPENDENCY_OF", "CONTAINED_BY":
			from, to = to, from
		case "DEPENDS_ON", "CONTAINS":
		default:
			continue
		}
		if from != "" && to != "" && to != "NOASSERTION" {
			edges[from] = bsiIndex("/relationships", index)
		}
	}
	visitComponents(doc, func(component Object, path string) {
		entry := newDeclarationOwner(path, false)
		edge := edges[text(component, "SPDXID")]
		entry.observe("1.9", edge, edge != "")
		entry.observe("2.1", path+"/name", concreteCisaValue(text(component, "name")))
		entry.version(doc, component)
		for index, raw := range arr(component["externalRefs"]) {
			reference := obj(raw)
			switch text(reference, "referenceType") {
			case "purl", "cpe22Type", "cpe23Type", "swh", "gitoid":
				entry.observe("2.3", bsiIndex(path+"/externalRefs", index)+"/referenceLocator", concreteCisaValue(text(reference, "referenceLocator")))
			}
		}
		kind, name, named := strings.Cut(text(component, "originator"), ":")
		entry.observe("2.4", path+"/originator", named && (kind == "Person" || kind == "Organization") && concreteCisaValue(name))
		entry.hashes(arr(component["checksums"]), path+"/checksums", "algorithm", "checksumValue")
		for _, field := range []string{"licenseDeclared", "licenseConcluded"} {
			entry.observe("2.7", path+"/"+field, concreteCisaValue(text(component, field)))
		}
		entry.comment(component, path+"/comment")
		record(entry, text(component, "name"))
	})
}

func spdxGraphDeclarations(doc *Document, record func(declarationOwner, string)) {
	items := arr(doc.Raw["@graph"])
	graph := newBSISPDXGraph(items)
	for index, raw := range items {
		node := obj(raw)
		path := bsiIndex("/@graph", index)
		switch text(node, "type") {
		case "SpdxDocument":
			entry := newDeclarationOwner(path, true)
			info := text(node, "creationInfo")
			creation := graph.nodes[info]
			entry.observe("1.1", "/@context", text(doc.Raw, "@context") != "")
			if text(creation, "type") == "CreationInfo" {
				entry.observe("1.2", graph.positions[info]+"/specVersion", text(creation, "specVersion") == doc.Version)
				entry.observe("1.7", graph.positions[info]+"/created", concreteCisaValue(text(creation, "created")))
				entry.agents(graph, creation, "createdBy", "1.3")
				entry.agents(graph, creation, "createdUsing", "1.4")
			}
			for _, ref := range bsiSPDXRefs(node["rootElement"]) {
				bill := graph.nodes[ref]
				entry.observe("1.8", graph.positions[ref]+"/software_sbomType", text(bill, "type") == "software_Sbom" && len(arr(bill["software_sbomType"])) != 0)
			}
			entry.comment(node, path+"/comment")
			record(entry, "")
		case "software_Package", "software_File", "software_Snippet":
			entry := newDeclarationOwner(path, false)
			entry.observe("2.1", path+"/name", concreteCisaValue(text(node, "name")))
			entry.version(doc, node)
			for position, value := range arr(node["externalIdentifier"]) {
				identifier := obj(value)
				entry.observe("2.3", bsiIndex(path+"/externalIdentifier", position)+"/identifier",
					!spdxContactIdentifier(text(identifier, "externalIdentifierType")) && concreteCisaValue(text(identifier, "identifier")))
			}
			entry.agents(graph, node, "originatedBy", "2.4")
			entry.hashes(arr(node["verifiedUsing"]), path+"/verifiedUsing", "algorithm", "hashValue")
			for _, relation := range graph.outgoing[text(node, "spdxId")] {
				relationPath := graph.positions[text(relation, "spdxId")]
				switch text(relation, "relationshipType") {
				case "dependsOn", "contains", "hasStaticLink", "hasDynamicLink", "hasOptionalDependency", "hasProvidedDependency":
					entry.observe("1.9", relationPath+"/to", relationPath != "" && len(arr(relation["to"])) > 0)
				case "hasDeclaredLicense", "hasConcludedLicense":
					for _, ref := range bsiSPDXRefs(relation["to"]) {
						entry.observe("2.7", graph.positions[ref]+"/simplelicensing_licenseExpression", concreteCisaValue(text(graph.nodes[ref], "simplelicensing_licenseExpression")))
					}
				}
			}
			entry.comment(node, path+"/comment")
			record(entry, text(node, "name"))
		}
	}
}

func (owner *declarationOwner) spdxTool(pointer, name string) {
	version := ""
	if spdxToolVersion.MatchString(name) {
		version = pointer
	}
	owner.tool(pointer, version)
}

func (owner *declarationOwner) agents(graph bsiSPDXGraph, node Object, property, field string) {
	for _, ref := range bsiSPDXRefs(node[property]) {
		agent := graph.nodes[ref]
		name, kind := text(agent, "name"), text(agent, "type")
		if !concreteCisaValue(name) || field == "1.3" && !namedSPDXCreator(name) {
			continue
		}
		pointer := graph.positions[ref] + "/name"
		if field == "1.4" && kind == "Tool" {
			owner.spdxTool(pointer, name)
		} else if field != "1.4" && (kind == "Organization" || kind == "Person" || kind == "Agent") {
			owner.observe(field, pointer, true)
		}
	}
}
