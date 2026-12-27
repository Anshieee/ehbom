package profile

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/knqyf263/go-cpe/naming"
	purl "github.com/package-url/packageurl-go"
)

type TechnicalObservation struct {
	Code         string   `json:"code"`
	Reference    string   `json:"reference,omitempty"`
	Path         string   `json:"path,omitempty"`
	Field        string   `json:"field,omitempty"`
	Component    string   `json:"component,omitempty"`
	RelatedPaths []string `json:"relatedPaths,omitempty"`
	Basis        string   `json:"basis,omitempty"`
}

type ObservationResult struct {
	Observations []TechnicalObservation `json:"observations"`
	Complete     bool                   `json:"complete"`
}

func (r *ObservationResult) add(observation TechnicalObservation) {
	if len(r.Observations) == 1000 {
		r.Complete = false
		return
	}
	r.Observations = append(r.Observations, observation)
}

// One set per assessment. The selected profiles consume these observations
// sequentially. Caches are confined to the current document.
type evidenceSet struct {
	doc            *Document
	dependencyRefs *ObservationResult
	identities     *ObservationResult
	relations      *relationshipReport
}

var (
	spdxLocalID    = regexp.MustCompile(`^SPDXRef-[A-Za-z0-9.-]+$`)
	spdxExternalID = regexp.MustCompile(`^(DocumentRef-[A-Za-z0-9.-]+):SPDXRef-[A-Za-z0-9.-]+$`)
	cdxExternalID  = regexp.MustCompile(`^urn:cdx:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/[1-9][0-9]*#.+$`)
)

func visitComponents(doc *Document, visit func(Object, string)) {
	var walk func([]any, string)
	walk = func(items []any, prefix string) {
		for index, item := range items {
			component := obj(item)
			path := prefix + "/" + strconv.Itoa(index)
			visit(component, path)
			if doc.Format == "CycloneDX" {
				walk(arr(component["components"]), path+"/components")
			}
		}
	}
	if doc.Format == "SPDX" {
		walk(arr(doc.Raw["packages"]), "/packages")
		return
	}
	walk(arr(doc.Raw["components"]), "/components")
	if doc.Root != nil {
		visit(doc.Root, "/metadata/component")
		walk(arr(doc.Root["components"]), "/metadata/component/components")
	}
}

func (input *evidenceSet) dependencies() ObservationResult {
	if input.dependencyRefs == nil {
		observed := referenceCheck(input.doc, true)
		input.dependencyRefs = &observed
	}
	return *input.dependencyRefs
}

func referenceCheck(doc *Document, dependencies bool) ObservationResult {
	if doc.Encoding == "JSON-LD" {
		return ObservationResult{[]TechnicalObservation{}, false}
	}

	refs := make(map[string]string)
	external := make(map[string]bool)
	findings := ObservationResult{[]TechnicalObservation{}, true}
	invalid := func(code, ref, path string, related ...string) {
		findings.add(TechnicalObservation{Code: code, Reference: ref, Path: path, RelatedPaths: related})
	}
	addRef := func(ref, path string) {
		if ref == "" {
			return
		}
		if !dependencies {
			if doc.Format == "SPDX" && !spdxLocalID.MatchString(ref) {
				invalid("INVALID_REFERENCE", ref, path)
			}
			if original, exists := refs[ref]; exists {
				invalid("DUPLICATE_REFERENCE", ref, path, original)
			}
		}
		if _, exists := refs[ref]; !exists {
			refs[ref] = path
		}
	}
	refField := "/bom-ref"
	if doc.Format == "SPDX" {
		refField = "/SPDXID"
		addRef(text(doc.Raw, "SPDXID"), refField)
		for _, group := range []string{"files", "snippets"} {
			for i, item := range arr(doc.Raw[group]) {
				addRef(text(obj(item), "SPDXID"), "/"+group+"/"+strconv.Itoa(i)+refField)
			}
		}
		for _, item := range arr(doc.Raw["externalDocumentRefs"]) {
			external[text(obj(item), "externalDocumentId")] = true
		}
	} else {
		var services func([]any, string)
		services = func(items []any, prefix string) {
			for i, item := range items {
				path := prefix + "/" + strconv.Itoa(i)
				service := obj(item)
				addRef(text(service, "bom-ref"), path+refField)
				services(arr(service["services"]), path+"/services")
			}
		}
		services(arr(doc.Raw["services"]), "/services")
	}
	visitComponents(doc, func(component Object, path string) { addRef(doc.Ref(component), path+refField) })
	if dependencies {
		endpoint := func(ref, path string, allowSpecial bool) {
			if _, known := refs[ref]; known {
				return
			}
			if doc.Format == "SPDX" {
				if allowSpecial && (ref == "NONE" || ref == "NOASSERTION") {
					return
				}
				if parts := spdxExternalID.FindStringSubmatch(ref); parts != nil && external[parts[1]] {
					return
				}
			} else if cdxExternalID.MatchString(ref) {
				return
			}
			invalid("DANGLING_REFERENCE", ref, path)
		}
		if doc.Format == "SPDX" {
			for i, item := range arr(doc.Raw["relationships"]) {
				relationship := obj(item)
				path := "/relationships/" + strconv.Itoa(i)
				endpoint(text(relationship, "spdxElementId"), path+"/spdxElementId", false)
				endpoint(text(relationship, "relatedSpdxElement"), path+"/relatedSpdxElement", true)
			}
			for i, ref := range arr(doc.Raw["documentDescribes"]) {
				endpoint(str(ref), "/documentDescribes/"+strconv.Itoa(i), false)
			}
		} else {
			for i, item := range arr(doc.Raw["dependencies"]) {
				dep := obj(item)
				path := "/dependencies/" + strconv.Itoa(i)
				endpoint(text(dep, "ref"), path+"/ref", false)
				for _, field := range []string{"dependsOn", "provides"} {
					for j, ref := range arr(dep[field]) {
						endpoint(str(ref), path+"/"+field+"/"+strconv.Itoa(j), false)
					}
				}
			}
		}
	}
	return findings
}

func validCPE(value string) bool {
	switch {
	case strings.HasPrefix(value, "cpe:2.3:"):
		_, err := naming.UnbindFS(value)
		return err == nil
	case strings.HasPrefix(value, "cpe:/"):
		_, err := naming.UnbindURI(value)
		return err == nil
	default:
		return false
	}
}

func (input *evidenceSet) versions() ObservationResult {
	if input.identities == nil {
		observed := observeComponentVersions(input.doc)
		input.identities = &observed
	}
	return *input.identities
}

func observeComponentVersions(doc *Document) ObservationResult {
	if doc.Encoding == "JSON-LD" {
		return ObservationResult{[]TechnicalObservation{}, false}
	}

	findings := ObservationResult{[]TechnicalObservation{}, true}
	visitComponents(doc, func(c Object, path string) {
		version := doc.VersionOf(c)
		versionPath := path + "/version"
		if doc.Format == "SPDX" {
			versionPath = path + "/versionInfo"
		}
		add := func(code, location string, related ...string) {
			findings.add(TechnicalObservation{Code: code, Reference: doc.Ref(c), Component: text(c, "name"), Path: location, RelatedPaths: related})
		}
		switch strings.ToLower(strings.TrimSpace(version)) {
		case "unknown", "unspecified", "n/a", "noassertion":
			add("PLACEHOLDER_VERSION", versionPath)
		}
		check := func(raw, fieldPath string) {
			if raw == "" {
				return
			}
			if parsed, err := purl.FromString(raw); err != nil {
				add("INVALID_PURL", fieldPath)
			} else if code, basis := versionPairObservation(text(c, "name"), version, parsed); code != "" {
				findings.add(TechnicalObservation{Code: code, Basis: basis, Reference: doc.Ref(c),
					Component: text(c, "name"), Path: fieldPath, RelatedPaths: []string{versionPath}})
			}
		}
		if doc.Format == "SPDX" {
			for i, item := range arr(c["externalRefs"]) {
				ref := obj(item)
				location := path + "/externalRefs/" + strconv.Itoa(i) + "/referenceLocator"
				raw := text(ref, "referenceLocator")
				switch text(ref, "referenceType") {
				case "purl":
					check(raw, location)
				case "cpe22Type", "cpe23Type":
					if !validCPE(raw) {
						add("INVALID_CPE", location)
					}
				}
			}
		} else {
			check(doc.PURL(c), path+"/purl")
			if raw := doc.CPE(c); raw != "" && !validCPE(raw) {
				add("INVALID_CPE", path+"/cpe")
			}
		}
	})
	return findings
}

func completeness(doc *Document) ObservationResult {
	if doc.Encoding == "JSON-LD" {
		return ObservationResult{[]TechnicalObservation{}, false}
	}

	fields := []string{"name", "version", "supplier", "purl", "licenses"}
	if doc.Format == "SPDX" {
		fields = []string{"name", "versionInfo", "supplier", "licenseConcluded"}
	}
	findings := ObservationResult{[]TechnicalObservation{}, true}
	var visit func([]any, string)
	visit = func(items []any, prefix string) {
		for index, item := range items {
			c := obj(item)
			path := prefix + "/" + strconv.Itoa(index)
			for _, key := range fields {
				if value := c[key]; value == nil || value == "" || lenOrNonArray(value) == 0 {
					findings.add(TechnicalObservation{Code: "FIELD_NOT_DECLARED", Reference: doc.Ref(c), Path: path, Field: key, Component: text(c, "name")})
				}
			}
			if doc.PURL(c) == "" && doc.CPE(c) == "" {
				findings.add(TechnicalObservation{Code: "FIELD_NOT_DECLARED", Reference: doc.Ref(c), Path: path, Field: "identity", Component: text(c, "name")})
			}
			if doc.Format == "CycloneDX" {
				visit(arr(c["components"]), path+"/components")
			}
		}
	}
	if doc.Format == "SPDX" {
		visit(arr(doc.Raw["packages"]), "/packages")
	} else {
		visit(arr(doc.Raw["components"]), "/components")
		visit(arr(doc.Root["components"]), "/metadata/component/components")
	}
	// An absence is a technical observation. Acceptance depends on the caller's policy.
	return findings
}

func lenOrNonArray(value any) int {
	if values, ok := value.([]any); ok {
		return len(values)
	}
	return -1
}
