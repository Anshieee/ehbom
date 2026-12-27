package repair

import (
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/github/go-spdx/v2/spdxexp"
	"github.com/package-url/packageurl-go"
)

// Methods lists registered semantic actions; actual eligibility depends on the
// document, its findings, existing declarations and the supplied evidence.
func Methods() []string {
	return append([]string{
		"ENTER_COMPONENT_NAME", "ENTER_COMPONENT_VERSION", "ENTER_COMPONENT_IDENTIFIER",
		"ENTER_DOCUMENT_REVISION", "CORRECT_FORMAT_DECLARATION", "CORRECT_SPEC_VERSION",
		"ENTER_SBOM_AUTHOR", "ENTER_CREATOR_ORGANIZATION", "ENTER_CREATOR_CONTACT",
		"ENTER_GENERATOR", "ENTER_GENERATOR_VERSION", "ENTER_CREATION_TIME", "ENTER_LIFECYCLE",
		"ENTER_MANUFACTURER", "ENTER_MANUFACTURER_CONTACT", "ENTER_SERIAL_NUMBER",
		"ENTER_DECLARED_LICENSE", "ENTER_CONCLUDED_LICENSE",
		"CORRECT_DISCLOSURE", "REMOVE_REDUNDANT_FIELDS", "RECONNECT_REFERENCE",
		"ENTER_DEPENDENCIES", "ENTER_SOURCE_URL", "ENTER_DISTRIBUTION_URL", "ENTER_SECURITY_URL",
		"ENTER_BOM_URL", "ENTER_FILE_FACTS", "ENTER_DIGEST",
		"RECONCILE_COMPONENT_VERSION",
		"REMOVE_TRAILING_COMMA", "NORMALIZE_DIGEST", "NORMALIZE_ALGORITHM", "FIX_HASH_BINDING", "FIX_DISTRIBUTION_HASH_LABEL",
		"ENTER_COVERAGE", "FIX_LICENSE_EXCEPTION", "MIGRATE_LEGACY_TOOL_MODEL", declareProduct,
	}, editMethods()...)
}

var (
	toolVersion        = regexp.MustCompile("^/metadata/tools/(?:components/|services/)?[0-9]+/version$")
	toolField          = regexp.MustCompile("^/metadata/tools/(?:components/|services/)?[0-9]+/(?:name|version)$")
	creationTool       = regexp.MustCompile("^/creationInfo/creators/[0-9]+$")
	versionTypo        = regexp.MustCompile("^1[.][4-7]0+$")
	rolePrefix         = regexp.MustCompile("(?i)^(person|organization|tool):")
	idPattern          = regexp.MustCompile("^[A-Za-z0-9.+-]+$")
	serialPattern      = regexp.MustCompile("^urn:uuid:[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")
	unsupportedVersion = regexp.MustCompile("(?i)^(?:unknown|withheld|noassertion|none|latest|n/a|unspecified|tbd|undefined|placeholder|[?*-]+)$")
)

func concrete(s string) bool { return validText(s, 512) && !unsupportedVersion.MatchString(s) }
func version(s string) bool  { return concrete(s) && !strings.ContainsAny(s, "*^~<>=|") }
func name(s string) bool {
	return concrete(s) && !strings.ContainsAny(s, "<>") && !rolePrefix.MatchString(s)
}
func instant(s string) bool {
	_, err := time.Parse(time.RFC3339, s)
	return err == nil && strings.HasSuffix(s, "Z")
}
func license(s string) bool {
	if !validText(s, 256) || len(strings.Fields(s)) > 15 || strings.Contains(s, "LicenseRef-") || strings.Contains(s, "DocumentRef-") {
		return false
	}
	ok, _ := spdxexp.ValidateLicenses([]string{s})
	return ok
}
func webURL(s string) bool {
	u, err := url.Parse(s)
	return validText(s, 512) && err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Hostname() != "" && u.User == nil
}
func (e *editor) choose(method string, rules ...string) {
	e.method, e.rules = method, rules
}
func (e *editor) scalar(method string, value string, rules ...string) error {
	e.choose(method, rules...)
	if !validText(value, 512) {
		return errFacts
	}
	if old, exists := get(e.doc, e.path); exists && old != nil {
		if _, ok := old.(string); !ok {
			return errTarget
		}
	}
	return e.set(e.path, value)
}

// writeLeaf creates only absent parents in a known object path. The operation
// starts at the first missing member, so replay never silently creates a parent.
func (e *editor) writeLeaf(path string, value any) error {
	for {
		p, k := parent(path)
		if _, exists := get(e.doc, p); exists {
			return e.set(path, value)
		}
		if k == "" || indexPattern.MatchString(k) {
			return errTarget
		}
		value = object{k: value}
		path = p
	}
}
func (e *editor) appendTo(path string, value any) error {
	previous, exists := get(e.doc, path)
	items, ok := previous.([]any)
	if exists && !ok {
		return errTarget
	}
	return e.writeLeaf(path, append(slices.Clone(items), value))
}

func (e *editor) prepare() error {
	v := e.facts["value"]
	if e.facts["method"] == declareProduct {
		return e.declareProduct(obj(v))
	}
	s := str(v)
	if method := str(e.facts["method"]); e.kind == "cdx" && slices.Contains(editMethods(), method) {
		return e.edit(method, obj(v))
	}
	if e.base != "" {
		if e.kind == "cdx" && e.field == "/version" && e.facts["method"] == "RECONCILE_COMPONENT_VERSION" {
			return e.reconcile(obj(v))
		}
		if e.kind == "ld" && e.field == "" {
			return e.graphLicense(s)
		}
		switch {
		case e.field == "/name":
			if !name(s) {
				return errFacts
			}
			if e.owner["name"] != nil && concrete(str(e.owner["name"])) {
				return errTarget
			}
			return e.scalar("ENTER_COMPONENT_NAME", s, "cisa:2.1", "bsi:name", "cra:CRA-004")
		case (e.kind == "cdx" && e.field == "/version") || (e.kind == "spdx" && e.field == "/versionInfo") || (e.kind == "ld" && e.field == "/software_packageVersion"):
			if !version(s) {
				return errFacts
			}
			if !matchesPackageVersion(e.owner, s) {
				return errTarget
			}
			return e.scalar("ENTER_COMPONENT_VERSION", s, "cisa:2.2", "bsi:version", "cra:CRA-004")
		case (e.kind == "cdx" && e.field == "/purl") || (e.kind == "ld" && e.field == "/externalIdentifier") || (e.kind == "spdx" && e.field == "/externalRefs"):
			id, err := packageurl.FromString(s)
			if err != nil || id.Name == "" || !strings.EqualFold(id.Name, str(e.owner["name"])) {
				return errFacts
			}
			if id.Version != "" {
				for _, k := range []string{"version", "software_packageVersion", "versionInfo"} {
					if current := str(e.owner[k]); current != "" && id.Version != current {
						return errFacts
					}
				}
			}
			if e.kind != "cdx" {
				e.choose("ENTER_COMPONENT_IDENTIFIER", "cisa:2.3", "bsi:identifiers")
				for _, raw := range arr(e.owner[e.field[1:]]) {
					ref := obj(raw)
					if ref["referenceType"] == "purl" || ref["externalIdentifierType"] == "packageUrl" {
						return errTarget
					}
				}
				if e.kind == "ld" {
					return e.appendTo(e.path, object{"type": "ExternalIdentifier", "externalIdentifierType": "packageUrl", "identifier": s})
				}
				return e.appendTo(e.path, object{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": s})
			}
			return e.scalar("ENTER_COMPONENT_IDENTIFIER", s, "cisa:2.3", "bsi:identifiers", "cra:CRA-004")
		case e.kind == "spdx" && e.field == "/originator":
			if !name(s) {
				return errFacts
			}
			return e.scalar("ENTER_MANUFACTURER", "Organization: "+s, "cisa:2.4")
		case e.kind == "spdx" && (e.field == "/licenseDeclared" || e.field == "/licenseConcluded"):
			if !license(s) {
				return errFacts
			}
			if old := str(e.owner[e.field[1:]]); old != "" && old != "NOASSERTION" {
				return errTarget
			}
			if e.field == "/licenseDeclared" {
				return e.scalar("ENTER_DECLARED_LICENSE", s, "cisa:2.7")
			}
			return e.scalar("ENTER_CONCLUDED_LICENSE", s, "cisa:2.7")
		case e.kind == "cdx" && e.field == "/manufacturer/name" && e.doc["specVersion"] != "1.4" && e.doc["specVersion"] != "1.5":
			if !name(s) {
				return errFacts
			}
			e.choose("ENTER_MANUFACTURER", "cisa:2.4", "bsi:creator")
			return e.writeLeaf(e.path, s)
		case e.kind == "cdx" && e.field == "/manufacturer/contact/0/email":
			return e.contact(s)
		}
	}
	if e.kind == "cdx" {
		switch e.path {
		case "/version":
			if _, ok := integer(v); !ok {
				return errFacts
			}
			if _, ok := integer(e.doc["version"]); ok {
				return errTarget
			}
			e.choose("ENTER_DOCUMENT_REVISION", "cisa:1.6", "cra:CRA-002")
			return e.set(e.path, v)
		case "/bomFormat":
			declared, exists := e.doc["bomFormat"]
			if s != "CycloneDX" || exists && !strings.EqualFold(str(declared), "CDX") && !strings.EqualFold(str(declared), "CycloneDX") ||
				e.doc["components"] == nil && e.doc["metadata"] == nil && e.doc["dependencies"] == nil {
				return errTarget
			}
			return e.scalar("CORRECT_FORMAT_DECLARATION", s, "cisa:1.1")
		case "/specVersion":
			if e.facts["method"] == "MIGRATE_LEGACY_TOOL_MODEL" {
				return e.convert(obj(v))
			}
			old := str(e.doc["specVersion"])
			if !versionTypo.MatchString(old) || old[:3] != s {
				return errTarget
			}
			return e.scalar("CORRECT_SPEC_VERSION", s, "cisa:1.2")
		case "/metadata/authors/0/name":
			if !name(s) {
				return errFacts
			}
			e.choose("ENTER_SBOM_AUTHOR", "cisa:1.3")
			e.aliases = []string{"/metadata/authors", "/metadata"}
			if authors := arr(obj(e.doc["metadata"])["authors"]); len(authors) > 0 {
				if len(authors) != 1 || concrete(str(obj(authors[0])["name"])) {
					return errTarget
				}
				return e.set(e.path, s)
			}
			return e.appendTo("/metadata/authors", object{"name": s})
		case "/metadata/manufacturer/name":
			if !name(s) || e.doc["specVersion"] == "1.4" || e.doc["specVersion"] == "1.5" {
				return errFacts
			}
			e.choose("ENTER_CREATOR_ORGANIZATION", "cisa:1.3", "bsi:author")
			return e.writeLeaf(e.path, s)
		case "/metadata/manufacturer/contact/0/email":
			return e.contact(s)
		case "/metadata/timestamp":
			if !instant(s) {
				return errFacts
			}
			e.choose("ENTER_CREATION_TIME", "cisa:1.7", "bsi:timestamp")
			return e.writeLeaf(e.path, s)
		case "/metadata/lifecycles/0/phase":
			if !slices.Contains([]string{"design", "pre-build", "build", "post-build", "operations", "discovery", "decommission"}, s) || e.doc["specVersion"] == "1.4" {
				return errFacts
			}
			if len(arr(obj(e.doc["metadata"])["lifecycles"])) > 0 {
				return errTarget
			}
			e.choose("ENTER_LIFECYCLE", "cisa:1.8")
			e.aliases = []string{"/metadata/lifecycles"}
			return e.appendTo("/metadata/lifecycles", object{"phase": s})
		case "/metadata/tools":
			value := obj(v)
			if !keys(value, "name", "version") || !name(str(value["name"])) || !version(str(value["version"])) {
				return errFacts
			}
			if _, exists := get(e.doc, e.path); exists {
				return errTarget
			}
			e.choose("ENTER_GENERATOR", "cisa:1.4")
			tool := object{"name": value["name"], "version": value["version"]}
			if e.doc["specVersion"] == "1.4" {
				return e.writeLeaf(e.path, []any{tool})
			}
			tool["type"] = "application"
			return e.writeLeaf(e.path, object{"components": []any{tool}})
		case "/serialNumber":
			if !serialPattern.MatchString(s) || e.doc["serialNumber"] != nil {
				return errFacts
			}
			return e.scalar("ENTER_SERIAL_NUMBER", s, "bsi:uri")
		}
		if toolVersion.MatchString(e.path) {
			p, _ := parent(e.path)
			tool, _ := get(e.doc, p)
			if !version(s) || !name(str(obj(tool)["name"])) || concrete(str(obj(tool)["version"])) {
				return errFacts
			}
			e.aliases = []string{p, p + "/name"}
			return e.scalar("ENTER_GENERATOR_VERSION", s, "cisa:1.5")
		}
		return e.cycloneDX(v)
	}
	if e.kind == "spdx" {
		switch e.path {
		case "/creationInfo/created":
			if !instant(s) {
				return errFacts
			}
			return e.scalar("ENTER_CREATION_TIME", s, "cisa:1.7")
		case "/creationInfo/creators":
			if !name(s) {
				return errFacts
			}
			e.choose("ENTER_SBOM_AUTHOR", "cisa:1.3")
			e.aliases = []string{"/creationInfo"}
			return e.appendTo(e.path, "Person: "+s)
		}
		if creationTool.MatchString(e.path) {
			current, ok := get(e.doc, e.path)
			if !ok || !strings.HasPrefix(str(current), "Tool: ") || !version(s) {
				return errTarget
			}
			return e.scalar("ENTER_GENERATOR_VERSION", str(current)+"-"+s, "cisa:1.5")
		}
	}
	return errTarget
}
func email(s string) bool {
	parsed, err := mail.ParseAddress(s)
	return err == nil && parsed.Address == s && validText(s, 254)
}
func (e *editor) contact(s string) error {
	if !email(s) {
		return errFacts
	}
	if e.base == "" {
		e.choose("ENTER_CREATOR_CONTACT", "bsi:author")
	} else {
		e.choose("ENTER_MANUFACTURER_CONTACT", "bsi:creator")
	}
	path := strings.TrimSuffix(e.path, "/0/email")
	e.aliases = []string{strings.TrimSuffix(path, "/contact")}
	prev, _ := get(e.doc, path)
	if len(arr(prev)) != 0 {
		return errTarget
	}
	return e.appendTo(path, object{"email": s})
}
