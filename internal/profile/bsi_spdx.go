package profile

import (
	"regexp"
	"slices"
	"strings"
)

type bsiSPDXGraph struct {
	nodes     map[string]Object
	positions map[string]string
	outgoing  map[string][]Object
	incoming  map[string][]Object
}

func newBSISPDXGraph(items []any) bsiSPDXGraph {
	graph := bsiSPDXGraph{map[string]Object{}, map[string]string{}, map[string][]Object{}, map[string][]Object{}}
	for i, item := range items {
		node := obj(item)
		id := text(node, "spdxId")
		if id == "" {
			id = text(node, "@id")
		}
		if id != "" {
			graph.nodes[id] = node
			graph.positions[id] = bsiIndex("/@graph", i)
		}
		if text(node, "type") == "Relationship" {
			from := text(node, "from")
			graph.outgoing[from] = append(graph.outgoing[from], node)
			for _, target := range bsiSPDXRefs(node["to"]) {
				graph.incoming[target] = append(graph.incoming[target], node)
			}
		}
	}
	return graph
}

func (checks *bsiChecks) spdx(doc *Document) {
	items := arr(doc.Raw["@graph"])
	graph := newBSISPDXGraph(items)
	primary := map[string]bool{}
	foundDocument := false
	for i, item := range items {
		node := obj(item)
		location := bsiIndex("/@graph", i)
		if text(node, "type") == "software_Sbom" {
			switch bsiSPDXURI(node, "buildMeta") {
			case bsiValid:
				checks.record("linked-sboms", ruleUnassessed, "The mapped external BOM requires separate verification of its availability, conformance and copied identity.", location+"/externalRef", nil)
			case bsiInvalid:
				checks.record("linked-sboms", ruleFailed, "The mapped external BOM reference has no valid locator.", location+"/externalRef", nil)
			}
		}
		if text(node, "type") != "SpdxDocument" {
			continue
		}
		foundDocument = true
		infoID := text(node, "creationInfo")
		info := graph.nodes[infoID]
		if text(info, "type") != "CreationInfo" {
			for _, code := range []string{"author", "timestamp"} {
				checks.record(code, ruleUnassessed, "The SPDX document creation record cannot be evaluated locally.", location+"/creationInfo", nil)
			}
		} else {
			creator, pointer := graph.creator(info["createdBy"], "urlScheme", graph.positions[infoID]+"/createdBy")
			checks.field("author", creator, true, false,
				"No valid mapped SPDX document creator email or URL was found, or its agent cannot be evaluated locally.", pointer, nil)
			checks.timestamp(text(info, "created"), graph.positions[infoID]+"/created")
		}
		uri := bsiMissing
		for _, id := range bsiSPDXRefs(node["rootElement"]) {
			subject := graph.nodes[id]
			if text(subject, "type") == "software_Sbom" {
				uri = bsiMergeDeclaration(uri, bsiValue(text(subject, "spdxId"), bsiAbsoluteURI))
				for _, root := range bsiSPDXRefs(subject["rootElement"]) {
					primary[root] = true
				}
			} else if text(subject, "type") == "software_Package" {
				primary[id] = true
			}
		}
		checks.field("uri", uri, false, false, "The mapped SPDX SBOM URI is invalid.", location+"/rootElement", nil)
	}
	if !foundDocument {
		for _, code := range []string{"author", "timestamp", "uri"} {
			checks.record(code, ruleUnassessed, "No SPDX document-level record could be mapped.", "/@graph", nil)
		}
	}

	mapped := false
	for i, item := range items {
		c := obj(item)
		if text(c, "type") != "software_Package" {
			continue
		}
		mapped = true
		location := bsiIndex("/@graph", i)
		checks.owner = location
		ref := text(c, "spdxId")
		creator, pointer := graph.creator(c["originatedBy"], "other", location+"/originatedBy")
		checks.field("creator", creator, true, false, "No valid mapped SPDX component creator email or URL was found, or its agent cannot be evaluated locally.", pointer, c)
		checks.required("name", bsiDeclared(text(c, "name")), "No component name or actual filename fallback was declared.", location+"/name", c)
		checks.version(text(c, "software_packageVersion"), location+"/software_packageVersion", c)
		if graph.referenced(ref) {
			additional := bsiSPDXIdentifier(c) != bsiMissing || bsiSPDXURI(c, "securityOther") != bsiMissing
			for _, relation := range graph.outgoing[ref] {
				switch text(relation, "relationshipType") {
				case "hasConcludedLicense", "hasDeclaredLicense", "hasDistributionArtifact":
					additional = true
				}
			}
			checks.linked(location, c, additional)
			continue
		}

		artifacts, artifactMapping := graph.artifacts(ref)
		role := bsiRoleUnknown
		switch {
		case len(artifacts) > 0:
			role = bsiFullyDescribed
		case artifactMapping == bsiMissing && graph.groupsPackages(ref):
			role = bsiLogical
		}
		graphRole := role
		if primary[ref] || artifactMapping != bsiMissing {
			if role == bsiRoleUnknown {
				graphRole = bsiFullyDescribed
			}
		}
		dependency, reason := graph.dependencies(ref)
		checks.dependency(graphRole, dependency, reason, location, c)
		for _, item := range []struct{ code, kind string }{
			{"distribution-license", "hasConcludedLicense"},
			{"original-license", "hasDeclaredLicense"},
			{"effective-license", "other"},
		} {
			required := item.code == "distribution-license"
			licenceRole := role
			if required {
				licenceRole = graphRole
			}
			checks.componentField(licenceRole, item.code, graph.licence(ref, item.kind), required, false,
				"The mapped licence relationship or SPDX expression is missing, invalid or cannot be resolved.", location, c)
		}
		checks.componentField(role, "identifiers", bsiSPDXIdentifier(c), false, bsiPURL(ref) || validCPE(ref),
			"The mapped identifier is malformed or a known identifier is missing from externalIdentifier.", location+"/externalIdentifier", c)
		checks.componentField(role, "security-txt", bsiSPDXURI(c, "securityOther"), false, false,
			"The mapped security.txt URL is invalid.", location+"/externalRef", c)

		if artifactMapping != bsiValid {
			const message = "A complete hasDistributionArtifact relationship to a locally resolvable file is needed to assess the physical fields."
			for _, code := range []string{"filename", "deployable-hash", "executable", "archive", "structured"} {
				state := artifactMapping
				if primary[ref] && state == bsiMissing {
					state = bsiUnmapped
				}
				checks.componentField(role, code, state, true, false, message, location, c)
			}
			if artifactMapping != bsiMissing {
				checks.componentField(role, "deployable-uri", artifactMapping, false, false, message, location, c)
			} else {
				checks.componentField(role, "deployable-uri", bsiMissing, false, false, "", location, c)
			}
		}
		for _, artifact := range artifacts {
			checks.spdxArtifact(artifact, graph.positions[text(artifact, "spdxId")], c)
		}
		sourceURI, sourceHash := graph.source(ref)
		checks.componentField(role, "source-uri", sourceURI, false, false,
			"The mapped source relationship or URI is invalid or cannot be evaluated locally.", location, c)
		checks.componentField(role, "source-hash", sourceHash, false, false,
			"The mapped source relationship or digest is invalid or cannot be evaluated locally.", location, c)
	}
	if !mapped {
		for _, code := range []string{"creator", "name", "version", "filename", "dependencies", "distribution-license", "deployable-hash", "executable", "archive", "structured",
			"source-uri", "deployable-uri", "identifiers", "original-license", "effective-license", "source-hash", "security-txt", "linked-sbom-fields", "linked-sboms"} {
			checks.record(code, ruleUnassessed, "No SPDX package components could be mapped by this assessment.", "/@graph", nil)
		}
	}
}

func bsiSPDXRefs(value any) []string {
	if single := str(value); single != "" {
		return []string{single}
	}
	items := arr(value)
	result := make([]string, 0, len(items))
	for _, item := range items {
		result = append(result, str(item))
	}
	return result
}

func (graph bsiSPDXGraph) creator(raw any, urlType, location string) (bsiDeclaration, string) {
	var url, invalid, external bool
	var identifierLocation string
	for _, ref := range bsiSPDXRefs(raw) {
		agent := graph.nodes[ref]
		if agent == nil {
			external = true
			continue
		}
		if !slices.Contains([]string{"Person", "Organization"}, text(agent, "type")) {
			continue
		}
		for i, item := range arr(agent["externalIdentifier"]) {
			id := obj(item)
			pointer := bsiIndex(graph.positions[ref]+"/externalIdentifier", i) + "/identifier"
			if identifierLocation == "" {
				identifierLocation = pointer
			}
			switch text(id, "externalIdentifierType") {
			case "email":
				if bsiEmail(text(id, "identifier")) {
					return bsiValid, pointer
				}
				invalid = true
				identifierLocation = pointer
			case urlType:
				if bsiWebURL(text(id, "identifier")) {
					url = true
				} else {
					invalid = true
					identifierLocation = pointer
				}
			}
		}
	}
	switch {
	case invalid:
		return bsiInvalid, identifierLocation
	case url:
		return bsiValid, location
	case external:
		return bsiUnmapped, location
	case identifierLocation != "":
		return bsiInvalid, identifierLocation
	default:
		return bsiMissing, location
	}
}

func (graph bsiSPDXGraph) referenced(ref string) bool {
	for _, relation := range graph.incoming[ref] {
		bom := graph.nodes[text(relation, "from")]
		if text(relation, "relationshipType") == "describes" && text(relation, "completeness") == "complete" &&
			text(bom, "type") == "software_Sbom" && bsiSPDXURI(bom, "buildMeta") == bsiValid {
			return true
		}
	}
	return false
}

func (graph bsiSPDXGraph) groupsPackages(ref string) bool {
	for _, relation := range graph.outgoing[ref] {
		if text(relation, "relationshipType") == "contains" {
			for _, target := range bsiSPDXRefs(relation["to"]) {
				if text(graph.nodes[target], "type") == "software_Package" {
					return true
				}
			}
		}
	}
	return false
}

func (graph bsiSPDXGraph) dependencies(ref string) (bsiDeclaration, string) {
	state := bsiMissing
	for _, relation := range graph.outgoing[ref] {
		if !slices.Contains([]string{"dependsOn", "contains"}, text(relation, "relationshipType")) {
			continue
		}
		targets := bsiSPDXRefs(relation["to"])
		completeness := text(relation, "completeness")
		if len(targets) == 0 || !slices.Contains([]string{"complete", "incomplete", "noAssertion"}, completeness) {
			return bsiInvalid, "Declare the relationship target and its completeness."
		}
		if state == bsiMissing {
			state = bsiValid
		}
		for _, target := range targets {
			if spdxBSISpecial(target, "NoneElement") {
				if len(targets) != 1 || completeness == "incomplete" {
					return bsiInvalid, "The explicit empty-dependency marker conflicts with the other declared data."
				}
				continue
			}
			if spdxBSISpecial(target, "NoAssertionElement") || graph.nodes[target] == nil {
				state = bsiUnmapped
			}
		}
		if completeness == "noAssertion" {
			state = bsiUnmapped
		}
	}
	if state == bsiUnmapped {
		return state, "The dependency declaration has unknown completeness or a target that cannot be resolved locally."
	}
	return state, "Declare direct SPDX dependencies or containment and their completeness, including an explicit empty dependency declaration for a leaf."
}

func (graph bsiSPDXGraph) artifacts(ref string) ([]Object, bsiDeclaration) {
	var artifacts []Object
	state := bsiMissing
	for _, relation := range graph.outgoing[ref] {
		if text(relation, "relationshipType") != "hasDistributionArtifact" {
			continue
		}
		targets := bsiSPDXRefs(relation["to"])
		if len(targets) == 0 || text(relation, "completeness") != "complete" {
			return artifacts, bsiInvalid
		}
		if state == bsiMissing {
			state = bsiValid
		}
		for _, target := range targets {
			artifact := graph.nodes[target]
			switch {
			case artifact == nil:
				state = bsiUnmapped
			case text(artifact, "type") != "software_File":
				return artifacts, bsiInvalid
			default:
				artifacts = append(artifacts, artifact)
			}
		}
	}
	return artifacts, state
}

var bsiPurposeDeclaration = regexp.MustCompile(`(?i)^software_additionalpurpose( field)? (is used to indicate the properties of|according to|as defined (by|in)|per|follows) bsi tr-03183-2( v?2\.1\.0)?\.?$`)

func (checks *bsiChecks) spdxArtifact(artifact Object, location string, c Object) {
	checks.required("filename", bsiFileName(text(artifact, "name")), "The SPDX distribution file has no actual filename.", location+"/name", c)
	checks.field("deployable-hash", bsiDigest(arr(artifact["verifiedUsing"]), "algorithm", "hashValue", true), true, false,
		"No valid SHA-512 is mapped to the SPDX distribution file.", location+"/verifiedUsing", c)
	purpose := bsiSPDXRefs(artifact["software_additionalPurpose"])
	structured := slices.Contains(purpose, "container")
	unstructured := slices.Contains(purpose, "firmware")
	flags := []string{}
	comment := strings.Join(strings.Fields(text(artifact, "comment")), " ")
	bsiPurposes := bsiPurposeDeclaration.MatchString(comment)
	if structured != unstructured && (bsiPurposes || slices.Contains(purpose, "archive") && slices.Contains(purpose, "executable")) {
		for _, property := range bsiProperties {
			if property.code == "structured" && structured || property.code != "structured" && slices.Contains(purpose, property.code) {
				flags = append(flags, property.first)
			} else {
				flags = append(flags, property.second)
			}
		}
	}
	checks.properties(c, location+"/software_additionalPurpose", flags, structured && unstructured)
	for _, code := range []string{"executable", "archive"} {
		checks.required(code, bsiPurposes || slices.Contains(purpose, code),
			"Declare the BSI interpretation of software_additionalPurpose so a missing purpose can be read as a negative value.", location+"/software_additionalPurpose", c)
	}
	checks.required("structured", slices.Contains(purpose, "container") != slices.Contains(purpose, "firmware"),
		"The SPDX distribution file needs exactly one BSI purpose for structured or unstructured.", location+"/software_additionalPurpose", c)
	deployable := bsiMergeDeclaration(bsiValue(text(artifact, "binaryArtifact"), bsiAbsoluteURI), bsiSPDXURI(artifact, "binaryArtifact"))
	checks.field("deployable-uri", deployable, false, false,
		"The mapped binaryArtifact URI is invalid.", location+"/binaryArtifact", c)
}

func (graph bsiSPDXGraph) licence(ref, kind string) bsiDeclaration {
	var values []string
	unmapped, none, unknown := false, false, false
	for _, relation := range graph.outgoing[ref] {
		if text(relation, "relationshipType") != kind || kind == "other" && text(relation, "comment") != "hasEffectiveLicense" {
			continue
		}
		targets := bsiSPDXRefs(relation["to"])
		if len(targets) == 0 || text(relation, "completeness") != "complete" {
			return bsiInvalid
		}
		for _, target := range targets {
			node := graph.nodes[target]
			switch text(node, "type") {
			case "simplelicensing_LicenseExpression":
				values = append(values, text(node, "simplelicensing_licenseExpression"))
			case "expandedlicensing_ListedLicense":
				id := text(node, "spdxId")
				const prefix = "https://spdx.org/licenses/"
				if suffix, ok := strings.CutPrefix(id, prefix); ok {
					values = append(values, suffix)
				} else {
					unmapped = true
				}
			default:
				switch {
				case spdxBSISpecial(target, "NoneElement"):
					none = true
				case spdxBSISpecial(target, "NoAssertionElement"):
					unknown = true
				default:
					unmapped = true
				}
			}
		}
	}
	if kind == "hasConcludedLicense" && (none || unknown) || none && (len(values) > 0 || unknown || unmapped) {
		return bsiInvalid
	}
	if none {
		return bsiUnavailable
	}
	state := bsiLicenceDeclaration(values)
	unmapped = unmapped || unknown && len(values) > 0
	if state != bsiInvalid && unmapped {
		return bsiUnmapped
	}
	return state
}

func spdxBSISpecial(value, kind string) bool {
	return value == kind || value == "https://spdx.org/rdf/3.0.1/terms/Core/"+kind
}

func bsiSPDXIdentifier(c Object) bsiDeclaration {
	status := bsiMissing
	for _, item := range arr(c["externalIdentifier"]) {
		id := obj(item)
		raw := text(id, "identifier")
		var valid bool
		switch text(id, "externalIdentifierType") {
		case "cpe22", "cpe23":
			valid = validCPE(raw)
		case "swid":
			valid = bsiDeclared(raw)
		case "packageUrl", "packageURL":
			valid = bsiPURL(raw)
			if valid && !bsiPackageOwner(c, raw, nil) {
				status = bsiUnmapped
			}
		default:
			continue
		}
		if !valid {
			return bsiInvalid
		}
		if status == bsiMissing {
			status = bsiValid
		}
	}
	return status
}

// The CRA profile has a separate discovery check for the presence of an identifier.
// Retain its existing semantics independently of the BSI syntax and applicability checks.
func spdxExternalIdentifier(c Object) bool {
	for _, item := range arr(c["externalIdentifier"]) {
		id := obj(item)
		if slices.Contains([]string{"cpe22", "cpe23", "swid", "packageUrl"}, text(id, "externalIdentifierType")) && bsiDeclared(text(id, "identifier")) {
			return true
		}
	}
	return false
}

func (graph bsiSPDXGraph) source(ref string) (bsiDeclaration, bsiDeclaration) {
	uri, digest := bsiMissing, bsiMissing
	for _, relation := range graph.incoming[ref] {
		if text(relation, "relationshipType") != "generates" {
			continue
		}
		source := graph.nodes[text(relation, "from")]
		if source == nil {
			uri = bsiMergeDeclaration(uri, bsiUnmapped)
			digest = bsiMergeDeclaration(digest, bsiUnmapped)
			continue
		}
		if text(source, "software_primaryPurpose") != "source" {
			continue
		}
		u := bsiSPDXURI(source, "SourceArtifact")
		d := bsiDigest(arr(source["verifiedUsing"]), "algorithm", "hashValue", false)
		if text(relation, "completeness") != "complete" {
			if u != bsiMissing {
				u = bsiInvalid
			}
			if d != bsiMissing {
				d = bsiInvalid
			}
		}
		uri, digest = bsiMergeDeclaration(uri, u), bsiMergeDeclaration(digest, d)
	}
	return uri, digest
}

func bsiMergeDeclaration(left, right bsiDeclaration) bsiDeclaration {
	switch {
	case left == bsiInvalid || right == bsiInvalid:
		return bsiInvalid
	case left == bsiUnmapped || right == bsiUnmapped:
		return bsiUnmapped
	default:
		return max(left, right)
	}
}

func bsiSPDXURI(c Object, kind string) bsiDeclaration {
	status := bsiMissing
	for _, item := range arr(c["externalRef"]) {
		ref := obj(item)
		if !strings.EqualFold(text(ref, "externalRefType"), kind) {
			continue
		}
		locators := bsiSPDXRefs(ref["locator"])
		if len(locators) == 0 {
			return bsiInvalid
		}
		for _, locator := range locators {
			if !bsiAbsoluteURI(locator) || kind == "securityOther" && !bsiWebURL(locator) {
				return bsiInvalid
			}
		}
		status = bsiValid
	}
	return status
}
