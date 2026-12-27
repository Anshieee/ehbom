package profile

import (
	"regexp"
	"strings"
)

type declarationReport struct {
	Relationships relationshipReport `json:"relationships"`
	Total         int                `json:"total"`
	Owners        []declarationOwner `json:"owners"`
}

type declarationOwner struct {
	Owner  string                      `json:"owner"`
	Fields map[string]declarationField `json:"fields"`
	tools  []cisaTool
}

type cisaTool struct {
	pointer string
	version string
}

func (owner *declarationOwner) tool(pointer, version string) {
	owner.observe("1.4", pointer, true)
	owner.observe("1.5", version, version != "")
	owner.tools = append(owner.tools, cisaTool{pointer: pointer, version: version})
}

type declarationField struct {
	Present       bool   `json:"present"`
	ValuePointer  string `json:"valuePointer,omitempty"`
	Marker        string `json:"marker,omitempty"`
	MarkerPointer string `json:"markerPointer,omitempty"`
}

var declarationOrder = []string{"1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "1.8", "1.10", "1.9", "2.1", "2.2", "2.3", "2.4", "2.5", "2.6", "2.7"}

var disclosureNames = map[string]string{
	"format": "1.1", "edition": "1.2", "author": "1.3", "tool": "1.4", "toolversion": "1.5", "tool-version": "1.5",
	"revision": "1.6", "time": "1.7", "timestamp": "1.7", "phase": "1.8", "edge": "1.9", "signature": "1.10",
	"name": "2.1", "version": "2.2", "identifier": "2.3", "producer": "2.4", "hash": "2.5", "algorithm": "2.6", "license": "2.7",
}

var disclosureAliases = map[string]disclosureField{
	"1.3": authorDisclosure, "1.4": toolDisclosure, "1.7": timestampDisclosure,
	"1.9": relationDisclosure, "2.1": nameDisclosure, "2.7": licenseDisclosure,
}

func newDeclarationOwner(path string, document bool) declarationOwner {
	fields := declarationOrder[9:]
	if document {
		fields = declarationOrder[:9]
	}
	owner := declarationOwner{Owner: path, Fields: make(map[string]declarationField, len(fields))}
	for _, field := range fields {
		owner.Fields[field] = declarationField{}
	}
	return owner
}

func (owner declarationOwner) observe(field, pointer string, present bool) {
	entry, exists := owner.Fields[field]
	if !exists || !present || entry.ValuePointer != "" {
		return
	}
	entry.ValuePointer = cisaPointer(pointer)
	entry.Present = true
	if entry.ValuePointer == "" {
		entry.Marker = "NOT_ASSESSED"
	}
	owner.Fields[field] = entry
}

func (owner declarationOwner) version(doc *Document, component Object) {
	version := componentVersionEvidence(doc, component, owner.Owner)
	owner.observe("2.2", version.JSONPointer, version.Status == rulePassed)
	if version.Code == "VALUE_EXPLICITLY_UNKNOWN" && version.Actual != "" {
		owner.disclose("2.2", version.JSONPointer, version.Actual)
	}
}

func (owner declarationOwner) disclose(field, pointer, value string) {
	entry, exists := owner.Fields[field]
	if !exists || entry.Marker == "NOT_ASSESSED" {
		return
	}
	marker := strings.ToUpper(strings.TrimSpace(value))
	switch marker {
	case disclosureUnknown, disclosureWithheld, "NOASSERTION":
	default:
		marker = disclosureAmbiguous
	}
	if entry.Marker != "" && entry.Marker != marker || entry.ValuePointer != "" && (marker == disclosureUnknown || marker == disclosureWithheld) {
		marker = disclosureConflict
	}
	entry.Marker, entry.MarkerPointer = marker, cisaPointer(pointer)
	if entry.MarkerPointer == "" {
		entry.Marker = "NOT_ASSESSED"
	}
	owner.Fields[field] = entry
}

func (owner declarationOwner) properties(node Object) {
	for index, raw := range arr(node["properties"]) {
		property := obj(raw)
		name, value := strings.ToLower(strings.TrimSpace(text(property, "name"))), text(property, "value")
		pointer := bsiIndex(owner.Owner+"/properties", index) + "/value"
		if subject, explicit := strings.CutPrefix(name, "sbom:disclosure:"); explicit {
			owner.disclose(disclosureNames[subject], pointer, value)
			continue
		}
		local := cisaLocalPropertyName(name)
		for field, alias := range disclosureAliases {
			if _, exists := owner.Fields[field]; exists && alias.property.MatchString(local) {
				if disposition := alias.disposition(value); disposition != "" {
					owner.disclose(field, pointer, disposition)
				}
			}
		}
	}
}

func cycloneDeclarations(doc *Document, record func(declarationOwner, string)) {
	metadata := obj(doc.Raw["metadata"])
	owner := newDeclarationOwner("/metadata", true)
	owner.observe("1.1", "/bomFormat", text(doc.Raw, "bomFormat") == "CycloneDX")
	owner.observe("1.2", "/specVersion", text(doc.Raw, "specVersion") == doc.Version)
	owner.observe("1.3", "/metadata/authors", namedCisaEntity(arr(metadata["authors"])))
	owner.observe("1.3", "/metadata/manufacturer/name", (doc.Version == "1.6" || doc.Version == "1.7") && concreteCisaValue(text(obj(metadata["manufacturer"]), "name")))
	tools := func(entries []any, prefix string) {
		for index, raw := range entries {
			tool := obj(raw)
			if concreteCisaValue(text(tool, "name")) {
				version := ""
				if concreteCisaValue(text(tool, "version")) {
					version = bsiIndex(prefix, index) + "/version"
				}
				owner.tool(bsiIndex(prefix, index)+"/name", version)
			}
		}
	}
	tools(arr(metadata["tools"]), "/metadata/tools")
	for _, kind := range []string{"components", "services"} {
		tools(arr(obj(metadata["tools"])[kind]), "/metadata/tools/"+kind)
	}
	owner.observe("1.6", "/version", doc.Raw["version"] != nil)
	owner.observe("1.7", "/metadata/timestamp", concreteCisaValue(text(metadata, "timestamp")))
	for _, raw := range arr(metadata["lifecycles"]) {
		lifecycle := obj(raw)
		if concreteCisaValue(text(lifecycle, "phase")) || concreteCisaValue(text(lifecycle, "name")) {
			owner.observe("1.8", "/metadata/lifecycles", true)
			break
		}
	}
	for _, property := range cisaProperties(metadata, owner.Owner, "generation-context", "sbom-generation-context", "sbom-lifecycle-phase") {
		owner.observe("1.8", property.pointer, declaredGenerationPhase.MatchString(property.value) || describedGenerationPhase.MatchString(property.value))
	}
	owner.observe("1.10", "/signature", obj(doc.Raw["signature"]) != nil)
	owner.properties(metadata)
	record(owner, "")
	edges := map[string]string{}
	for index, raw := range arr(doc.Raw["dependencies"]) {
		node := obj(raw)
		if _, explicit := node["dependsOn"].([]any); explicit {
			edges[text(node, "ref")] = bsiIndex("/dependencies", index) + "/dependsOn"
		}
	}
	visitComponents(doc, func(component Object, path string) {
		entry := newDeclarationOwner(path, false)
		ref := text(component, "bom-ref")
		entry.observe("1.9", edges[ref], ref != "" && edges[ref] != "")
		entry.observe("2.1", path+"/name", concreteCisaValue(text(component, "name")))
		entry.version(doc, component)
		identity := cisaComponentIdentifier(component, path)
		entry.observe("2.3", identity.JSONPointer, identity.Code != "DECLARATION_MISSING_OR_INVALID")
		producer := cisaProducer(component, path)
		entry.observe("2.4", producer.JSONPointer, producer.Code == "COMPONENT_PRODUCER_DECLARED")
		entry.hashes(arr(component["hashes"]), path+"/hashes", "alg", "content")
		for index, raw := range arr(component["externalReferences"]) {
			if reference := obj(raw); text(reference, "type") == "distribution" {
				entry.hashes(arr(reference["hashes"]), bsiIndex(path+"/externalReferences", index)+"/hashes", "alg", "content")
			}
		}
		if declaredCisaLicense(component) {
			entry.observe("2.7", path+"/licenses", len(arr(component["licenses"])) > 0)
			entry.observe("2.7", path+"/externalReferences", len(arr(component["externalReferences"])) > 0)
		}
		entry.properties(component)
		record(entry, text(component, "name"))
	})
}

func (owner declarationOwner) hashes(entries []any, prefix, algorithm, value string) {
	for index, raw := range entries {
		entry := obj(raw)
		owner.observe("2.5", bsiIndex(prefix, index)+"/"+value, concreteCisaValue(text(entry, value)))
		owner.observe("2.6", bsiIndex(prefix, index)+"/"+algorithm, concreteCisaValue(text(entry, algorithm)))
	}
}

var spdxToolVersion = regexp.MustCompile(`^.+-[vV]?[0-9][0-9a-zA-Z._+~-]*$`)

func (owner declarationOwner) comment(node Object, pointer string) {
	for statement := range strings.SplitSeq(text(node, "comment"), ";") {
		title, value, found := strings.Cut(strings.TrimSpace(statement), ":")
		subject, explicit := strings.CutPrefix(strings.ToLower(title), "disclosure ")
		if found && explicit {
			owner.disclose(disclosureNames[strings.TrimSpace(subject)], pointer, value)
		}
	}
}
