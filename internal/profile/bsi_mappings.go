package profile

import (
	"encoding/hex"
	"path"
	"slices"
	"strings"

	purl "github.com/package-url/packageurl-go"
)

type bsiRole int

const (
	bsiRoleUnknown bsiRole = iota
	bsiFullyDescribed
	bsiLogical
	bsiIdentified
	bsiReferenced
)

var bsiProperties = []struct{ code, first, second string }{
	{"executable", "executable", "non-executable"},
	{"archive", "archive", "no archive"},
	{"structured", "structured", "unstructured"},
}

// Identity is checked separately, for every role. Section 5.1 applies the
// referenced and identified field sets before the fully described field set.
func (role bsiRole) includes(code string) bool {
	switch role {
	case bsiReferenced:
		return false
	case bsiIdentified:
		return code == "identifiers"
	case bsiLogical:
		switch code {
		case "dependencies", "distribution-license", "identifiers", "original-license", "effective-license", "security-txt":
			return true
		}
		return false
	default:
		return true
	}
}

func (checks *bsiChecks) componentField(role bsiRole, code string, value bsiDeclaration, required, available bool, message, location string, component Object) {
	if !role.includes(code) {
		checks.record(code, bsiNotApplicable, "This field is outside the applicable component role’s field set under §3.2 and §5.1.", location, component)
		return
	}
	if role == bsiRoleUnknown && required && value == bsiMissing {
		value = bsiUnmapped
		message = "The submitted SBOM does not establish whether this component needs a full description or only identification."
	}
	checks.field(code, value, required, available, message, location, component)
}

func (checks *bsiChecks) linked(location string, c Object, additional bool) {
	basis := "COPIED_IDENTITY_ONLY"
	if additional {
		basis = "ADDITIONAL_FIELDS"
	}
	checks.observe("linked-sboms", ruleUnassessed, "The external BOM is declared. Its availability, conformance and copied identity require separate evidence.", location, c, basis)
	if additional {
		checks.observe("linked-sbom-fields", bsiWarning, "Additional BSI declarations are present on a referenced component. Check which local fields are redundant before removing them.", location, c, basis)
	} else {
		checks.observe("linked-sbom-fields", rulePassed, "No additional local BSI declarations were found on the referenced component.", location, c, basis)
	}
	for _, code := range []string{"filename", "dependencies", "distribution-license", "deployable-hash", "executable", "archive", "structured",
		"source-uri", "deployable-uri", "identifiers", "original-license", "effective-license", "source-hash", "security-txt"} {
		checks.componentField(bsiReferenced, code, bsiUnavailable, false, false, "", location, c)
	}
}

func (checks *bsiChecks) dependency(role bsiRole, value bsiDeclaration, message, location string, c Object) {
	checks.componentField(role, "dependencies", value, true, false, message, location, c)
}

func cdxBSIRole(c Object, referenced, contained bool) bsiRole {
	if referenced {
		return bsiReferenced
	}
	physical := text(c, "type") == "file"
	for _, property := range arr(c["properties"]) {
		switch text(obj(property), "name") {
		case "bsi:component:filename", "bsi:component:executable", "bsi:component:archive", "bsi:component:structured":
			physical = true
		}
	}
	for _, reference := range arr(c["externalReferences"]) {
		if text(obj(reference), "type") == "distribution" && len(arr(obj(reference)["hashes"])) > 0 {
			physical = true
		}
	}
	if !physical && len(arr(c["components"])) > 0 {
		return bsiLogical
	}
	if contained && physical {
		return bsiFullyDescribed
	}
	// CycloneDX runtime scope and a missing distribution mapping do not establish
	// a first-outside-delivery boundary under BSI §5.1.
	return bsiRoleUnknown
}

func (checks *bsiChecks) cycloneDX(input *evidenceSet) {
	doc := input.doc
	metadata := obj(doc.Raw["metadata"])
	checks.required("author", bsiIdentity(obj(metadata["manufacturer"])),
		"The SBOM creator needs a valid mapped email, or a URL when no email is supplied.", "/metadata/manufacturer", nil)
	checks.timestamp(text(metadata, "timestamp"), "/metadata/timestamp")
	checks.field("uri", bsiValue(text(doc.Raw, "serialNumber"), bsiAbsoluteURI), false, false,
		"The mapped SBOM serial number is not a valid URI.", "/serialNumber", nil)

	references := input.dependencies()
	for _, issue := range references.Observations {
		checks.required("dependencies", false, "The dependency endpoint does not resolve to a local component or a recognized BOM-Link.", issue.Path, nil)
	}
	if !references.Complete {
		checks.record("dependencies", ruleUnassessed, "The reference checker reached its observation limit.", "/dependencies", nil)
	}

	graph := cdxBSIGraph(doc.Raw)
	linkedIdentity := map[string]bool{}
	visitComponents(doc, func(c Object, location string) {
		checks.owner = location
		ref := text(c, "bom-ref")
		refs := map[string][]Object{}
		for _, item := range arr(c["externalReferences"]) {
			x := obj(item)
			refs[text(x, "type")] = append(refs[text(x, "type")], x)
		}
		props := map[string][]string{}
		propertyIndex := map[string]int{}
		for i, item := range arr(c["properties"]) {
			x := obj(item)
			name := text(x, "name")
			props[name] = append(props[name], text(x, "value"))
			propertyIndex[name] = i
		}
		linked := cdxExternalID.MatchString(ref) || bsiReferenceURI(refs["bom"]) == bsiValid
		contained := location == "/metadata/component" || strings.HasPrefix(location, "/metadata/component/components/")
		role := cdxBSIRole(c, linked, contained)
		checks.identity(c, location, "/version", text(c, "version"), bsiIdentity(obj(c["manufacturer"])), "/manufacturer")
		if linked {
			linkedIdentity[ref] = true
			for _, item := range refs["bom"] {
				linkedIdentity[text(item, "url")] = true
			}
			additional := len(arr(c["licenses"])) > 0 || len(refs["source-distribution"])+len(refs["distribution"])+len(refs["rfc-9116"]) > 0 ||
				text(c, "purl") != "" || text(c, "cpe") != "" || obj(c["swid"]) != nil
			for name := range props {
				additional = additional || strings.HasPrefix(name, "bsi:component:")
			}
			checks.linked(location, c, additional)
			return
		}
		if bsiReferenceURI(refs["bom"]) == bsiInvalid {
			checks.record("linked-sboms", ruleFailed, "The mapped external BOM reference has no valid locator.", location+"/externalReferences", c)
		}

		dependencyRole := role
		if contained && role == bsiRoleUnknown {
			// These two fields are required for both physical and logical descriptions.
			dependencyRole = bsiFullyDescribed
		}
		dep, reason := graph.declaration(ref, len(arr(c["components"])) > 0)
		checks.dependency(dependencyRole, dep, reason, location+"/bom-ref", c)

		licences := map[string][]string{}
		for _, item := range arr(c["licenses"]) {
			x := obj(item)
			if licence := obj(x["license"]); licence != nil {
				licences[text(licence, "acknowledgement")] = append(licences[text(licence, "acknowledgement")], text(licence, "id"))
			} else {
				licences[text(x, "acknowledgement")] = append(licences[text(x, "acknowledgement")], text(x, "expression"))
			}
		}
		checks.componentField(dependencyRole, "distribution-license", bsiLicenceDeclaration(licences["concluded"]), true, false,
			"No valid distribution licence is recorded in the concluded licence field.", location+"/licenses", c)
		checks.componentField(role, "original-license", bsiLicenceDeclaration(licences["declared"]), false, false,
			"The original licence declaration must use a valid SPDX identifier or expression.", location+"/licenses", c)
		const official = "bsi:component:effectiveLicense"
		const unconfirmed = "bsi:component:effectiveLicence"
		effective := props[official]
		pointer := location + "/properties"
		declaration := bsiLicenceDeclaration(effective)
		switch len(effective) {
		case 1:
			pointer = bsiIndex(pointer, propertyIndex[official])
			if declaration == bsiValid && role.includes("effective-license") {
				checks.confirmEffectiveLicense(pointer, c)
			}
		case 0:
			if len(props[unconfirmed]) > 0 {
				declaration = bsiUnmapped
				pointer = bsiIndex(pointer, propertyIndex[unconfirmed]) + "/value"
			}
		default:
			declaration = bsiInvalid
		}
		checks.componentField(role, "effective-license", declaration, false, false,
			"The effective licence declaration requires one valid SPDX identifier or expression on the assessed component.", pointer, c)
		if len(effective) > 0 && len(props[unconfirmed]) > 0 && role.includes("effective-license") {
			alias := bsiIndex(location+"/properties", propertyIndex[unconfirmed]) + "/value"
			basis := "ALIAS_REPEATS_VALUE"
			for _, value := range props[unconfirmed] {
				if !slices.Contains(effective, value) {
					basis = "ALIAS_DIFFERS"
				}
			}
			checks.observe("effective-license", ruleUnassessed, "This alternate spelling requires mapping review. Compare the terms with the official property.", alias, c, basis)
		}

		identifier := bsiMissing
		for _, id := range []struct {
			key, value string
			valid      func(string) bool
		}{
			{"purl", text(c, "purl"), bsiPURL},
			{"cpe", text(c, "cpe"), validCPE},
			{"swid", text(obj(c["swid"]), "tagId"), bsiDeclared},
		} {
			value := bsiValue(id.value, id.valid)
			if value == bsiInvalid || value == bsiValid && identifier == bsiMissing {
				identifier = value
			}
			if value == bsiInvalid {
				checks.field("identifiers", value, false, false, "A mapped component identifier is malformed.", location+"/"+id.key, c)
			}
		}
		if !bsiPackageOwner(c, text(c, "purl"), props["bsi:component:filename"]) {
			checks.observe("identifiers", ruleUnassessed, "The generic package coordinate and component name differ. Check the package identity and aliases.", location+"/purl", c, "OWNER_UNCONFIRMED")
		} else if identifier != bsiInvalid {
			checks.componentField(role, "identifiers", identifier, false, bsiPURL(ref) || validCPE(ref),
				"An identifier is present as the component reference but missing from the mapped identifier field.", location, c)
		}
		checks.componentField(role, "security-txt", bsiReferences(refs["rfc-9116"], bsiWebURL), false, false,
			"The mapped security.txt URL is invalid.", location+"/externalReferences", c)

		checks.componentField(role, "filename", bsiSingleProperty(props["bsi:component:filename"], bsiFileName), true, false,
			"Declare the actual filename without a filesystem path.", location+"/properties", c)
		var flags []string
		conflict := false
		for _, p := range bsiProperties {
			name := "bsi:component:" + p.code
			values := props[name]
			pointer := location + "/properties"
			if len(values) == 1 {
				pointer = bsiIndex(pointer, propertyIndex[name]) + "/value"
			}
			state := bsiSingleProperty(values, func(value string) bool {
				return value == p.first || value == p.second
			})
			conflict = conflict || slices.Contains(values, p.first) && slices.Contains(values, p.second)
			if state == bsiValid {
				flags = append(flags, values[0])
			}
			checks.componentField(role, p.code, state, true, false, "Declare "+name+" consistently with value “"+p.first+"” or “"+p.second+"”.", pointer, c)
		}
		checks.properties(c, location+"/properties", flags, conflict)
		if len(refs["distribution"]) == 0 {
			checks.componentField(role, "deployable-hash", bsiMissing, true, false, "No mapped distribution digest was found.", location+"/externalReferences", c)
		}
		if len(refs["source-distribution"]) == 0 {
			checks.componentField(role, "source-hash", bsiMissing, false, false, "", location+"/externalReferences", c)
		}
		for index, raw := range arr(c["externalReferences"]) {
			reference := obj(raw)
			pointer := bsiIndex(location+"/externalReferences", index) + "/hashes"
			switch text(reference, "type") {
			case "distribution":
				checks.componentField(role, "deployable-hash", bsiDigest(arr(reference["hashes"]), "alg", "content", true), true, false,
					"No valid, consistent SHA-512 is mapped to this deployable file.", pointer, c)
			case "source-distribution":
				checks.componentField(role, "source-hash", bsiDigest(arr(reference["hashes"]), "alg", "content", false), false, false,
					"The mapped source digest is invalid or its algorithm cannot be verified.", pointer, c)
			}
		}
		checks.componentField(role, "source-uri", bsiReferenceURI(refs["source-distribution"]), false, bsiReferenceURI(refs["vcs"]) == bsiValid,
			"The mapped source URI is invalid or an available repository URI is missing from source-distribution.", location+"/externalReferences", c)
		checks.componentField(role, "deployable-uri", bsiReferenceURI(refs["distribution"]), false, false,
			"The mapped deployable URI is invalid.", location+"/externalReferences", c)
	})
	checks.owner = ""
	for i, item := range arr(doc.Raw["dependencies"]) {
		dependency := obj(item)
		for _, field := range []string{"dependsOn", "provides"} {
			for j, raw := range arr(dependency[field]) {
				if ref := str(raw); cdxExternalID.MatchString(ref) && !linkedIdentity[ref] {
					location := bsiIndex(bsiIndex("/dependencies", i)+"/"+field, j)
					checks.record("linked-sboms", ruleUnassessed, "This external dependency cannot be bound to copied component identity in the submitted SBOM.", location, nil)
				}
			}
		}
	}
	if obj(metadata["component"]) == nil {
		checks.record("build-scope", ruleUnassessed, "The submitted SBOM does not identify a primary component for verifying every delivery path.", "/metadata/component", nil)
	}
}

type bsiCdxGraph struct {
	edges        map[string]int
	direct       map[string]bool
	completeness map[string]string
	assemblies   map[string]string
}

func cdxBSIGraph(raw Object) bsiCdxGraph {
	graph := bsiCdxGraph{edges: map[string]int{}, direct: map[string]bool{}, completeness: map[string]string{}, assemblies: map[string]string{}}
	for _, item := range arr(raw["dependencies"]) {
		ref := text(obj(item), "ref")
		graph.edges[ref]++
		graph.direct[ref] = len(arr(obj(item)["dependsOn"])) > 0
	}
	for _, item := range arr(raw["compositions"]) {
		composition := obj(item)
		state := text(composition, "aggregate")
		if !slices.Contains([]string{"complete", "incomplete", "unknown"}, state) {
			continue
		}
		for _, key := range []string{"dependencies", "assemblies"} {
			scopes := graph.completeness
			if key == "assemblies" {
				scopes = graph.assemblies
			}
			for _, value := range arr(composition[key]) {
				ref := str(value)
				if entry := obj(value); entry != nil {
					ref = text(entry, "ref")
				}
				previous := scopes[ref]
				if previous == "" {
					scopes[ref] = state
				} else if previous != state {
					scopes[ref] = "conflicting"
				}
			}
		}
	}
	return graph
}

func (graph bsiCdxGraph) declaration(ref string, contains bool) (bsiDeclaration, string) {
	const missing = "Declare the component in the dependency graph, including leaf components, and indicate completeness in a composition."
	state := graph.completeness[ref]
	if state == "" && contains && !graph.direct[ref] {
		state = graph.assemblies[ref]
	}
	if ref == "" || graph.edges[ref] == 0 || state == "" {
		return bsiMissing, missing
	}
	if graph.edges[ref] > 1 || state == "conflicting" || contains && graph.assemblies[ref] == "conflicting" {
		return bsiInvalid, "The dependency source appears more than once or has conflicting completeness declarations."
	}
	if state == "unknown" {
		return bsiUnmapped, "The graph declares its completeness as unknown. Confirm completeness separately."
	}
	return bsiValid, ""
}

func (checks *bsiChecks) identity(c Object, location, versionPath, version string, creator bool, creatorPath string) {
	checks.required("creator", creator, "The component creator needs a valid mapped email, or a URL when no email is supplied.", location+creatorPath, c)
	checks.required("name", bsiDeclared(text(c, "name")), "No component name or actual filename fallback was declared.", location+"/name", c)
	checks.version(version, location+versionPath, c)
}

func (checks *bsiChecks) version(version, location string, c Object) {
	if strings.HasPrefix(version, ">") || strings.HasPrefix(version, "<") || strings.HasPrefix(version, "^") || strings.HasPrefix(version, "~") {
		checks.record("version", ruleUnassessed, "The declaration looks like a version range. The exact interpreted dependency in delivery and the issuer’s assignment require build or release records.", location, c)
		return
	}
	checks.required("version", bsiDeclared(version), "Declare the creator’s unchanged version or, when none was assigned, the RFC 3339 file modification time.", location, c)
}
func bsiPURL(raw string) bool {
	_, err := purl.FromString(raw)
	return err == nil
}

func bsiPackageOwner(component Object, raw string, filenames []string) bool {
	if raw == "" {
		return true
	}
	coordinate, err := purl.FromString(raw)
	if err != nil || plausiblePackageOwner(component, coordinate) {
		return true
	}
	name := text(component, "name")
	return slices.Contains(filenames, name) && strings.EqualFold(strings.TrimSuffix(name, path.Ext(name)), coordinate.Name)
}

func bsiSingleProperty(values []string, valid func(string) bool) bsiDeclaration {
	if len(values) == 0 {
		return bsiMissing
	}
	if valid(values[0]) && !slices.ContainsFunc(values, func(value string) bool { return value != values[0] }) {
		return bsiValid
	}
	return bsiInvalid
}

func (checks *bsiChecks) properties(component Object, location string, flags []string, conflict bool) {
	if conflict {
		checks.observe("property-consistency", ruleFailed, "The same file has mutually exclusive property declarations.", location, component, "CONTRADICTION")
	} else if len(flags) == len(bsiProperties) {
		checks.observe("property-consistency", rulePassed, "The declared combination is internally consistent. Actual file properties require artifact evidence.", location, component, strings.Join(flags, ";"))
	}
}

func bsiReferenceURI(refs []Object) bsiDeclaration {
	return bsiReferences(refs, bsiAbsoluteURI)
}

func bsiReferences(refs []Object, valid func(string) bool) bsiDeclaration {
	for _, ref := range refs {
		if !valid(text(ref, "url")) {
			return bsiInvalid
		}
	}
	if len(refs) > 0 {
		return bsiValid
	}
	return bsiMissing
}

func bsiDigest(items []any, algorithm, value string, requireSHA512 bool) bsiDeclaration {
	if len(items) == 0 {
		return bsiMissing
	}
	if requireSHA512 {
		if bsiSHA512(items, algorithm, value) {
			return bsiValid
		}
		return bsiInvalid
	}
	result := bsiValid
	for _, item := range items {
		raw := obj(item)
		digest := text(raw, value)
		size := cisaHashSize(text(raw, algorithm))
		if _, err := hex.DecodeString(digest); digest == "" || err != nil || size > 0 && len(digest) != size {
			return bsiInvalid
		}
		if size == 0 {
			result = bsiUnmapped
		}
	}
	return result
}
