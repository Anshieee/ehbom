package cli

import (
	"bytes"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/embedharbor/ehbom/internal/format"
	"github.com/embedharbor/ehbom/internal/repair"
	c "github.com/embedharbor/ehbom/pkg/contract"
)

// Choices are suggestions bound to observed locations. Only the existing
// planner can decide whether an answer is valid and produce operations.
type pickChoice struct {
	rule, label, method, path string
	ref                       any
	data                      c.Object
}

type pickMenu struct {
	doc          c.Object
	items        []pickChoice
	seen         map[string]bool
	dependencies map[string]bool
}

var (
	pickOwner = regexp.MustCompile("^(/(?:metadata/component|components/[0-9]+)(?:/components/[0-9]+)*|/packages/[0-9]+|/@graph/[0-9]+)(?:/|$)")
	pickTool  = regexp.MustCompile("^/metadata/tools/(?:components/|services/)?[0-9]+")
	pickEdge  = regexp.MustCompile("^/dependencies/[0-9]+/dependsOn/[0-9]+$")
	pickSpec  = regexp.MustCompile("^1[.][4-7]0+$")
)

func pickAt(doc c.Object, path string) any {
	var v any = doc
	if path == "" {
		return v
	}
	for _, k := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		switch x := v.(type) {
		case c.Object:
			v = x[k]
		case []any:
			i, err := strconv.Atoi(k)
			if err != nil || i < 0 || i >= len(x) {
				return nil
			}
			v = x[i]
		default:
			return nil
		}
	}
	return v
}

func (m *pickMenu) add(rule, label, method, path string, data c.Object) {
	key := method + " " + path + " " + text(data["ref"])
	if m.seen[key] || len(path) > 2048 {
		return
	}
	m.seen[key] = true
	var ref any
	if match := pickOwner.FindStringSubmatch(path); match != nil {
		base := match[1]
		node := obj(pickAt(m.doc, base))
		if node == nil {
			return
		}
		switch {
		case strings.HasPrefix(base, "/@graph/"):
			if node["type"] != "software_Package" {
				return
			}
			ref = node["spdxId"]
			if ref == nil {
				ref = node["@id"]
			}
		case strings.HasPrefix(base, "/packages/"):
			ref = node["SPDXID"]
		default:
			ref = node["bom-ref"]
		}
	}
	m.items = append(m.items, pickChoice{rule, label, method, path, ref, data})
}

func pickCandidates(raw []byte, r c.Report) []pickChoice {
	if r.Execution == "INCOMPLETE" || r.Run.Scope.DetachedSignature {
		return nil
	}
	f := obj(r.Assessment["format"])
	doc, err := format.Parse(raw)
	if err != nil {
		// Only a single misplaced root comma is addressable without a parsed document.
		findings := list(f["findings"])
		end := bytes.TrimRight(raw, " \r\t\n")
		if len(findings) == 1 && obj(findings[0])["code"] == "INVALID_JSON" && len(end) > 2 && end[len(end)-1] == '}' {
			i := len(bytes.TrimRight(end[:len(end)-1], " \r\t\n")) - 1
			if i > 0 && end[i] == ',' {
				if _, err := format.Parse(append(bytes.Clone(raw[:i]), raw[i+1:]...)); err == nil {
					return []pickChoice{{rule: "Format", label: "Remove trailing comma at byte " + strconv.Itoa(i), method: "REMOVE_TRAILING_COMMA", data: c.Object{"offset": i}}}
				}
			}
		}
		return nil
	}
	m := pickMenu{doc: doc, seen: make(map[string]bool), dependencies: make(map[string]bool)}
	if f["status"] != "VALID" {
		for _, it := range list(f["findings"]) {
			finding := obj(it)
			if finding["severity"] != "ERROR" {
				continue
			}
			loc := obj(finding["location"])
			p, prop := text(loc["jsonPointer"]), text(loc["property"])
			if prop != "" && !strings.HasSuffix(p, "/"+prop) {
				p += "/" + prop
			}
			m.formatChoice(p)
		}
		return m.items
	}
	for _, entry := range list(doc["dependencies"]) {
		m.dependencies[text(obj(entry)["ref"])] = true
	}
	cisa, bsi, cra := obj(r.Assessment["cisa"]), obj(r.Assessment["bsi"]), obj(r.Assessment["cra"])
	for _, v := range list(cisa["requirements"]) {
		row := obj(v)
		for _, e := range list(row["evidence"]) {
			ev := obj(e)
			if pickIssue(row, ev) {
				m.issue("CISA "+text(row["id"]), text(ev["jsonPointer"]))
			}
		}
	}
	for _, v := range list(bsi["rules"]) {
		row := obj(v)
		entries := list(row["checks"])
		if len(entries) == 0 {
			entries = list(row["findings"])
		}
		for _, e := range entries {
			ev := obj(e)
			if pickIssue(row, ev) {
				m.issue("BSI "+text(row["code"]), text(ev["jsonPointer"]))
			}
		}
	}
	for _, v := range list(cra["findings"]) {
		row := obj(v)
		if row["ruleId"] == "CRA-005" {
			m.issue("CRA-005", text(row["jsonPointer"]))
		}
	}
	if s := obj(cra["structure"]); s["binding"] == "EXPLICIT" && s["dependencies"] == "DEPENDENCIES_UNDECLARED" {
		m.issue("CRA-005", text(s["subject"]))
	}
	if cisa["versionConsistencyComplete"] == true {
		for _, v := range list(cisa["versionConsistency"]) {
			m.conflict("CISA", obj(v))
		}
	}
	if cra["recommendationsAssessed"] == true {
		for _, v := range list(cra["recommendations"]) {
			rec := obj(v)
			m.conflict("CRA", obj(rec["versionConsistency"]))
			switch rec["ruleId"] {
			case "VERSION_NOT_DECLARED", "PLACEHOLDER_VERSION", "IDENTIFIER_NOT_DECLARED", "INVALID_PURL":
				m.issue("CRA "+text(rec["ruleId"]), text(rec["jsonPointer"]))
			}
		}
	}
	if repair.CanDeclareCRAProduct(doc, r.Assessment) {
		// The product has no existing owner or componentRef to bind. Its new
		// reference and its outgoing edges must be supplied together.
		m.items = append(m.items, pickChoice{
			rule: "CRA-003 + CRA-005", label: "Declare product and direct dependencies",
			method: "DECLARE_CRA_PRODUCT", path: "/metadata/component", data: c.Object{"doc": doc},
		})
	}
	return m.items
}

func pickIssue(row, ev c.Object) bool {
	if row["findingsTruncated"] == true || row["truncated"] == true || row["complete"] == false {
		return false
	}
	switch row["status"] {
	case "FAILED", "WARNING", "REVIEW_REQUIRED":
		return ev["status"] == nil || ev["status"] == "FAILED" || ev["status"] == "WARNING" || ev["status"] == "REVIEW_REQUIRED"
	case "NOT_ASSESSED":
		// Only these methods accept an unassessed observation in Propose.
		switch row["code"] {
		case "filename", "executable", "archive", "structured", "deployable-hash", "distribution-license", "version":
			return ev["basis"] == "UNMAPPED"
		}
		return ev["code"] == "VALUE_EXPLICITLY_UNKNOWN" || ev["code"] == "TOOL_USE_NOT_ESTABLISHED"
	}
	return false
}

func (m *pickMenu) conflict(profile string, item c.Object) {
	if item["code"] != "VERSION_CONFLICT" {
		return
	}
	p := text(item["versionPointer"])
	match := pickOwner.FindStringSubmatch(p)
	if match == nil || p != match[1]+"/version" || item["purlPointer"] != match[1]+"/purl" {
		return
	}
	owner := obj(pickAt(m.doc, match[1]))
	m.add(profile+" version conflict", "Reconcile component version with PURL", "RECONCILE_COMPONENT_VERSION", p, c.Object{"previousVersion": owner["version"], "purl": owner["purl"]})
}

func (m *pickMenu) formatChoice(p string) {
	add := func(label, method string) { m.add("Format", label, method, p, nil) }
	switch p {
	case "/bomFormat":
		if s := text(m.doc["bomFormat"]); s == "" || strings.EqualFold(s, "CDX") || strings.EqualFold(s, "CycloneDX") {
			add("Format declaration", "CORRECT_FORMAT_DECLARATION")
		}
	case "/specVersion":
		if pickSpec.MatchString(text(m.doc["specVersion"])) {
			add("Specification version spelling", "CORRECT_SPEC_VERSION")
		}
	case "/version":
		add("Document revision", "ENTER_DOCUMENT_REVISION")
	case "/metadata/timestamp", "/creationInfo/created":
		add("Creation time", "ENTER_CREATION_TIME")
	case "/creationInfo/creators", "/metadata/authors/0/name":
		add("SBOM author", "ENTER_SBOM_AUTHOR")
	default:
		match := pickOwner.FindStringSubmatch(p)
		if match == nil {
			return
		}
		field := strings.TrimPrefix(p, match[1])
		switch {
		case field == "/name":
			add("Component name", "ENTER_COMPONENT_NAME")
		case field == "/version" || field == "/versionInfo" || field == "/software_packageVersion":
			add("Component version", "ENTER_COMPONENT_VERSION")
		case field == "/purl":
			add("Component PURL", "ENTER_COMPONENT_IDENTIFIER")
		case strings.HasSuffix(field, "/hashes/0/content"):
			add("Normalize digest spelling", "NORMALIZE_DIGEST")
		case strings.HasSuffix(field, "/hashes/0/alg"):
			switch {
			case strings.HasPrefix(field, "/externalReferences/"):
				add("Distribution digest algorithm", "FIX_DISTRIBUTION_HASH_LABEL")
			case pickAt(m.doc, p) == nil:
				add("Missing digest algorithm", "FIX_HASH_BINDING")
			default:
				add("Normalize digest algorithm", "NORMALIZE_ALGORITHM")
			}
		}
	}
}

func (m *pickMenu) issue(rule, p string) {
	cdx := m.doc["bomFormat"] == "CycloneDX"
	modern := cdx && (m.doc["specVersion"] == "1.6" || m.doc["specVersion"] == "1.7")
	spdx := m.doc["spdxVersion"] == "SPDX-2.3"
	add := func(label, method, path string) { m.add(rule, label, method, path, nil) }
	switch rule {
	case "CISA 1.3":
		if cdx {
			add("SBOM author", "ENTER_SBOM_AUTHOR", "/metadata/authors/0/name")
			if modern {
				add("SBOM creator organization", "ENTER_CREATOR_ORGANIZATION", "/metadata/manufacturer/name")
			}
		} else if spdx {
			add("SBOM author", "ENTER_SBOM_AUTHOR", "/creationInfo/creators")
		}
	case "CISA 1.4":
		if cdx && pickAt(m.doc, "/metadata/tools") == nil {
			add("Generating tool", "ENTER_GENERATOR", "/metadata/tools")
		}
	case "CISA 1.5":
		if tool := pickTool.FindString(p); cdx && tool != "" {
			add("Generating tool version", "ENTER_GENERATOR_VERSION", tool+"/version")
		}
		if spdx && strings.HasPrefix(p, "/creationInfo/creators/") {
			add("Generating tool version", "ENTER_GENERATOR_VERSION", p)
		}
	case "CISA 1.6":
		if cdx && m.doc["version"] == nil {
			add("Document revision", "ENTER_DOCUMENT_REVISION", "/version")
		}
	case "CISA 1.7", "BSI timestamp":
		if cdx {
			add("Creation time", "ENTER_CREATION_TIME", "/metadata/timestamp")
		} else if spdx {
			add("Creation time", "ENTER_CREATION_TIME", "/creationInfo/created")
		}
	case "CISA 1.8":
		if cdx && m.doc["specVersion"] != "1.4" && len(list(pickAt(m.doc, "/metadata/lifecycles"))) == 0 {
			add("Lifecycle phase", "ENTER_LIFECYCLE", "/metadata/lifecycles/0/phase")
		}
	case "CISA P4":
		if cdx && strings.Contains(p, "/properties/") && strings.HasSuffix(p, "/value") {
			add("Disclosure status", "CORRECT_DISCLOSURE", p)
		}
	case "BSI uri":
		if cdx && m.doc["serialNumber"] == nil {
			add("Document serial number", "ENTER_SERIAL_NUMBER", "/serialNumber")
		}
	case "BSI author":
		if modern && len(list(pickAt(m.doc, "/metadata/manufacturer/contact"))) == 0 {
			add("SBOM creator contact", "ENTER_CREATOR_CONTACT", "/metadata/manufacturer/contact/0/email")
		}
	case "BSI format-version":
		tools := list(pickAt(m.doc, "/metadata/tools"))
		if cdx && len(tools) == 1 && len(obj(tools[0])) == 2 {
			tool := obj(tools[0])
			m.add(rule, "Migrate legacy tool to CycloneDX 1.6", "MIGRATE_LEGACY_TOOL_MODEL", "/specVersion", c.Object{"source": m.doc["specVersion"], "target": "1.6", "application": tool["name"], "version": tool["version"]})
		}
	case "CISA 1.9", "BSI dependencies", "CRA-005":
		if cdx && pickEdge.MatchString(p) {
			add("Reconnect dependency", "RECONNECT_REFERENCE", p)
			return
		}
	}
	base := pickOwner.FindStringSubmatch(p)
	if base == nil {
		return
	}
	b := base[1]
	node := obj(pickAt(m.doc, b))
	if node == nil {
		return
	}
	field := func(cdxPath, spdxPath, ldPath string) string {
		if cdx {
			return b + cdxPath
		}
		if spdx {
			return b + spdxPath
		}
		return b + ldPath
	}
	switch rule {
	case "CISA 2.1", "BSI name":
		add("Component name", "ENTER_COMPONENT_NAME", b+"/name")
	case "CISA 2.2", "BSI version", "CRA VERSION_NOT_DECLARED", "CRA PLACEHOLDER_VERSION":
		add("Component version", "ENTER_COMPONENT_VERSION", field("/version", "/versionInfo", "/software_packageVersion"))
	case "CISA 2.3", "BSI identifiers", "CRA INVALID_PURL", "CRA IDENTIFIER_NOT_DECLARED":
		add("Component PURL", "ENTER_COMPONENT_IDENTIFIER", field("/purl", "/externalRefs", "/externalIdentifier"))
	case "CISA 2.4":
		if modern || spdx {
			add("Component manufacturer", "ENTER_MANUFACTURER", field("/manufacturer/name", "/originator", ""))
		}
	case "BSI creator":
		if modern && len(list(obj(node["manufacturer"])["contact"])) == 0 {
			add("Manufacturer contact", "ENTER_MANUFACTURER_CONTACT", b+"/manufacturer/contact/0/email")
		}
	case "CISA 2.5", "CISA 2.6":
		if cdx && len(list(node["hashes"])) == 0 {
			add("Executable SHA-256", "ENTER_DIGEST", b+"/hashes")
		}
	case "CISA 2.7", "BSI original-license", "BSI distribution-license":
		if cdx && len(list(node["licenses"])) == 1 && strings.Contains(text(obj(list(node["licenses"])[0])["expression"]), " AND ") {
			add("Correct SPDX exception operator", "FIX_LICENSE_EXCEPTION", b+"/licenses/0/expression")
			return
		}
		if rule != "BSI distribution-license" {
			add("Declared license", "ENTER_DECLARED_LICENSE", field("/licenses", "/licenseDeclared", ""))
		}
		if rule == "BSI distribution-license" || spdx {
			add("Concluded license", "ENTER_CONCLUDED_LICENSE", field("/licenses", "/licenseConcluded", ""))
		}
	case "BSI dependencies", "CRA-005", "CISA 1.9":
		ref := text(node["bom-ref"])
		if !cdx || ref == "" || len(ref) > 512 {
			return
		}
		info := c.Object{"ref": ref, "spec": m.doc["specVersion"], "base": b}
		if !m.dependencies[ref] {
			m.add(rule, "Record dependencies", "ENTER_DEPENDENCIES", "/dependencies", info)
		} else if rule == "BSI dependencies" {
			m.add(rule, "Dependency coverage", "ENTER_COVERAGE", "/compositions", info)
		}
	case "BSI linked-sbom-fields":
		if cdx && (node["purl"] != nil || node["licenses"] != nil) {
			add("Remove redundant declarations", "REMOVE_REDUNDANT_FIELDS", b)
		}
	case "BSI filename", "BSI executable", "BSI archive", "BSI structured", "BSI deployable-hash":
		if cdx && m.doc["specVersion"] == "1.6" {
			add("Delivered file details", "ENTER_FILE_FACTS", b+"/properties")
		}
	case "BSI source-uri", "BSI deployable-uri", "BSI security-txt", "BSI linked-sboms":
		if !cdx {
			return
		}
		for i, v := range list(node["externalReferences"]) {
			ref := obj(v)
			if len(list(ref["hashes"])) > 0 {
				continue
			}
			u, err := url.Parse(text(ref["url"]))
			if err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Hostname() != "" && u.User == nil {
				continue
			}
			path := b + "/externalReferences/" + strconv.Itoa(i) + "/url"
			switch text(ref["type"]) + " " + rule {
			case "source-distribution BSI source-uri":
				add("Source URL", "ENTER_SOURCE_URL", path)
			case "distribution BSI deployable-uri":
				add("Distribution URL", "ENTER_DISTRIBUTION_URL", path)
			case "rfc-9116 BSI security-txt":
				add("Security URL", "ENTER_SECURITY_URL", path)
			case "bom BSI linked-sboms":
				add("Linked SBOM URL", "ENTER_BOM_URL", path)
			}
		}
	}
}
