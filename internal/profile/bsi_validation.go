package profile

import (
	"encoding/hex"
	"net/mail"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/github/go-spdx/v2/spdxexp"
)

const BSI21Profile = "bsiv21"

const (
	bsiWarning            = "WARNING"
	bsiNotApplicable      = "NOT_APPLICABLE"
	bsiMust               = "MUST"
	bsiMustNot            = "MUST NOT"
	bsiConditional        = "Conditional MUST"
	bsiShould             = "SHOULD"
	bsiShouldNot          = "SHOULD NOT"
	bsiMay                = "MAY"
	bsiNoApplicableReason = "No declaration in the assessed scope makes this rule applicable."
	bsiFindingLimit       = 64
)

type bsiRule struct {
	Code             string              `json:"code"`
	Reference        string              `json:"reference"`
	Title            string              `json:"title"`
	Recommendation   string              `json:"recommendation"`
	RequirementLevel string              `json:"requirementLevel"`
	RelatedLevels    []string            `json:"relatedRequirementLevels,omitempty"`
	Status           string              `json:"status"`
	Reason           string              `json:"reason"`
	Count            int                 `json:"affectedCount"`
	Findings         []bsiFinding        `json:"findings"`
	Truncated        bool                `json:"findingsTruncated,omitempty"`
	Checks           []bsiCheck          `json:"checks,omitempty"`
	CheckCount       int                 `json:"checkCount"`
	Relationships    *relationshipReport `json:"relationships,omitempty"`
}

type bsiCheck struct {
	Owner       string `json:"owner"`
	JSONPointer string `json:"jsonPointer"`
	Status      string `json:"status"`
	Basis       string `json:"basis,omitempty"`
}

type bsiFinding struct {
	Status       string `json:"status"`
	Description  string `json:"description"`
	Component    string `json:"component,omitempty"`
	ComponentRef string `json:"componentRef,omitempty"`
	JSONPointer  string `json:"jsonPointer,omitempty"`
}

func bsiRules() []bsiRule {
	rules := []bsiRule{
		{Code: "property-consistency", Reference: "3.1, 8.1.7, 8.2", Title: "Consistency of file property declarations", Recommendation: "Do not contradict the component’s executable, archive or structured properties. Table 7 gives examples, not an exhaustive list of file types."},
		{Code: "signature-encoding", Reference: "8.1.15", Title: "Inline ES256 signature encoding", Recommendation: "For a single ES256 signature, use 64 bytes encoded as unpadded base64url. Replace an invalid signature only with signing authority."},
		{Code: "signature", Reference: "8.1.15", Title: "Digital signature evidence", Recommendation: "Verify the signature, signing identity and trust separately. A declaration alone cannot establish authenticity."},
		{Code: "format", Reference: "4", Title: "SBOM format and version", Recommendation: "Use a released CycloneDX 1.6+ or SPDX 3.0.1+ JSON or XML format."},
		{Code: "vulnerabilities", Reference: "3.1", Title: "Vulnerability information", Recommendation: "Deliver vulnerability information in a separate VEX or advisory document."},
		{Code: "author", Reference: "5.2.1, 8.2", Title: "SBOM creator", Recommendation: "Declare the SBOM creator’s email address or a URL if email is unavailable."},
		{Code: "timestamp", Reference: "5.2.1", Title: "SBOM timestamp", Recommendation: "Declare the compilation timestamp using the format’s date-time syntax."},
		{Code: "uri", Reference: "5.2.3, 8.2", Title: "SBOM URI", Recommendation: "Include the SBOM URI when it exists and can be expressed in the format."},
		{Code: "creator", Reference: "5.2.2, 8.2", Title: "Component creator", Recommendation: "Declare the component creator’s email address or a URL if email is unavailable."},
		{Code: "name", Reference: "5.2.2", Title: "Component name", Recommendation: "Use the creator’s assigned name or, when unavailable, the actual filename."},
		{Code: "version", Reference: "5.2.2", Title: "Component version", Recommendation: "Provide the creator’s version or the RFC 3339 file modification time if no version exists."},
		{Code: "filename", Reference: "3.2, 5.2.2, 8.2", Title: "Component filename", Recommendation: "Declare the actual filename without its filesystem path."},
		{Code: "dependencies", Reference: "5.2.2, 8.2", Title: "Dependency relationships and completeness declaration", Recommendation: "Declare local dependency relationships, empty lists for CycloneDX leaves, and their completeness."},
		{Code: "distribution-license", Reference: "5.2.2, 6.1, 8.2", Title: "Distribution licences", Recommendation: "Declare concluded distribution licences as SPDX identifiers or expressions."},
		{Code: "deployable-hash", Reference: "3.2, 5.2.2, 8.2", Title: "Deployable SHA-512", Recommendation: "Declare a SHA-512 digest with 128 hexadecimal characters for the deployable file."},
		{Code: "executable", Reference: "3.2, 5.2.2, 8.2", Title: "Executable property", Recommendation: "Use the BSI executable value on the applicable component or SPDX distribution file."},
		{Code: "archive", Reference: "3.2, 5.2.2, 8.2", Title: "Archive property", Recommendation: "Use the BSI archive value on the applicable component or SPDX distribution file."},
		{Code: "structured", Reference: "3.2, 5.2.2, 8.2", Title: "Structured property", Recommendation: "Declare whether the physical file is structured, using the format’s BSI mapping."},
		{Code: "source-uri", Reference: "5.2.4, 8.2", Title: "Source code URI", Recommendation: "Provide the source code URI when it exists and can be expressed."},
		{Code: "deployable-uri", Reference: "5.2.4, 8.2", Title: "Deployable URI", Recommendation: "Provide the direct deployable URI when it exists and can be expressed."},
		{Code: "identifiers", Reference: "5.2.4, 8.2", Title: "Other unique identifiers", Recommendation: "Provide existing component identifiers such as a PURL, CPE or SWID tag."},
		{Code: "original-license", Reference: "5.2.4, 6.1, 8.2", Title: "Original licences", Recommendation: "If available, record original licences with valid SPDX identifiers or expressions."},
		{Code: "effective-license", Reference: "5.2.5, 6.1, 8.2", Title: "Effective licence", Recommendation: "If provided, use a valid SPDX identifier or expression."},
		{Code: "source-hash", Reference: "5.2.5, 8.2", Title: "Source code hash", Recommendation: "Provide a source code hash if available."},
		{Code: "security-txt", Reference: "5.2.5, 8.2", Title: "security.txt URL", Recommendation: "Provide the component creator’s security.txt URL if available."},
		{Code: "build-scope", Reference: "3.2, 5.1", Title: "Build origin, component roles and actual dependency coverage", Recommendation: "Review the build inputs, delivery scope and full dependency inventory."},
		{Code: "artifact-integrity", Reference: "5.2.2, 6.1", Title: "Artifact integrity and licence attribution", Recommendation: "Verify digests against the deployed files and confirm licence attribution and precedence separately."},
		{Code: "linked-sbom-fields", Reference: "3.2.5", Title: "Local fields on referenced components", Recommendation: "Remove only confirmed redundant declarations. Keep the BOM reference, copied identity and fields required by the format."},
		{Code: "linked-sboms", Reference: "3.2.5, 5.1, 8.1.16, 8.2", Title: "Referenced SBOM content", Recommendation: "Compare references and copied fields against any external SBOMs."},
	}
	for i := range rules {
		rule := &rules[i]
		rule.RequirementLevel = bsiMust
		switch rule.Code {
		case "signature", "signature-encoding":
			rule.RequirementLevel = bsiShould
		case "property-consistency":
			rule.RequirementLevel = bsiConditional
		case "vulnerabilities":
			rule.RequirementLevel = bsiMustNot
		case "uri", "source-uri", "deployable-uri", "identifiers", "original-license", "linked-sboms":
			rule.RequirementLevel = bsiConditional
		case "effective-license", "source-hash", "security-txt":
			rule.RequirementLevel = bsiMay
		}
		switch rule.Code {
		case "version":
			rule.RelatedLevels = []string{bsiMustNot, bsiConditional, bsiShould}
		case "author", "creator", "artifact-integrity":
			rule.RelatedLevels = []string{bsiConditional}
		case "build-scope":
			rule.RelatedLevels = []string{bsiShould, bsiMay}
		case "linked-sbom-fields":
			rule.RequirementLevel = bsiShouldNot
		}
		rule.Status = bsiNotApplicable
		rule.Reason = bsiNoApplicableReason
		rule.Findings = []bsiFinding{}
	}
	return rules
}

type bsiChecks struct {
	rules map[string]*bsiRule
	owner string
}

var bsiStatusRank = map[string]int{bsiNotApplicable: 0, rulePassed: 1, ruleUnassessed: 2, bsiWarning: 3, ruleFailed: 4}

func (checks *bsiChecks) record(code, status, description, location string, component Object) {
	checks.observe(code, status, description, location, component, "")
}

func (checks *bsiChecks) observe(code, status, description, location string, component Object, basis string) {
	rule := checks.rules[code]
	rule.CheckCount++
	escalated := bsiStatusRank[status] > bsiStatusRank[rule.Status]
	if len(location) <= 512 && len(checks.owner) <= 512 {
		observation := bsiCheck{checks.owner, cisaPointer(location), status, basis}
		if len(rule.Checks) < 16 {
			rule.Checks = append(rule.Checks, observation)
		} else if escalated {
			rule.Checks[len(rule.Checks)-1] = observation
		}
	}
	if status == bsiNotApplicable && rule.Reason == bsiNoApplicableReason && description != "" {
		rule.Reason = description
	}
	if escalated {
		rule.Status = status
		rule.Reason = description
		if status == rulePassed && description == "" {
			rule.Reason = "The mapped declarations satisfy the checks that can be performed on the submitted SBOM."
		}
	}
	if status == rulePassed || status == bsiNotApplicable {
		return
	}
	rule.Count++
	if len(rule.Findings) == bsiFindingLimit {
		rule.Truncated = true
		if !escalated {
			return
		}
		rule.Findings = rule.Findings[:bsiFindingLimit-1]
	}
	rule.Findings = append(rule.Findings, bsiFinding{Status: status, Description: description,
		JSONPointer: cisaPointer(location), Component: cisaBounded(text(component, "name")),
		ComponentRef: cisaBounded(bsiComponentRef(component))})
}

func (checks *bsiChecks) confirmEffectiveLicense(pointer string, component Object) {
	rule := checks.rules["effective-license"]
	if len(rule.Findings) < 20 {
		rule.Findings = append(rule.Findings, bsiFinding{Status: rulePassed, Description: "The component declares an effective licence.",
			JSONPointer: cisaPointer(pointer), Component: cisaBounded(text(component, "name")),
			ComponentRef: cisaBounded(bsiComponentRef(component))})
	}
}

func bsiComponentRef(component Object) string {
	if id := text(component, "spdxId"); id != "" {
		return id
	}
	return text(component, "bom-ref")
}

func (checks *bsiChecks) required(code string, valid bool, message, location string, component Object) {
	if valid {
		checks.record(code, rulePassed, "", location, component)
		return
	}
	checks.record(code, ruleFailed, message, location, component)
}

type bsiDeclaration int

const (
	bsiMissing     bsiDeclaration = iota // The file does not establish availability.
	bsiUnavailable                       // Inapplicable or known not to exist in the relevant scope.
	bsiValid
	bsiInvalid
	bsiUnmapped // Evidence is present but cannot be evaluated by this mapper.
)

func bsiValue(value string, validate func(string) bool) bsiDeclaration {
	if value == "" {
		return bsiMissing
	}
	if validate(value) {
		return bsiValid
	}
	return bsiInvalid
}

func (checks *bsiChecks) field(code string, value bsiDeclaration, required, available bool, message, location string, component Object) {
	status := bsiNotApplicable
	switch value {
	case bsiValid:
		status, message = rulePassed, ""
	case bsiInvalid:
		status = ruleFailed
	case bsiUnmapped:
		status = ruleUnassessed
	case bsiUnavailable:
		message = "The mapped declaration explicitly indicates there is no applicable value."
	case bsiMissing:
		if required || available {
			status = ruleFailed
		} else if checks.rules[code].RequirementLevel != bsiMay {
			status = bsiWarning
			message = "No mapped declaration was found. Confirm whether the information exists and can be expressed in this format."
		} else {
			message = "This optional field was not declared."
		}
	}
	basis := [...]string{"MISSING", "UNAVAILABLE", "VALID", "INVALID", "UNMAPPED"}[value]
	checks.observe(code, status, message, location, component, basis)
}

func assessBSIDeclarations(input *evidenceSet) []bsiRule {
	doc := input.doc
	rules := bsiRules()
	checks := bsiChecks{rules: make(map[string]*bsiRule, len(rules))}
	for i := range rules {
		checks.rules[rules[i].Code] = &rules[i]
	}
	checks.record("format", rulePassed, "The local format check accepted the released specification and it meets the BSI minimum version.", "", nil)
	checks.required("vulnerabilities", !bsiEmbeddedVulnerabilities(doc), "Vulnerability information is embedded in the SBOM.", "", nil)
	if doc.Encoding == "JSON-LD" {
		checks.spdx(doc)
	} else {
		checks.cycloneDX(input)
	}
	checks.owner = ""
	relationships := input.relationships()
	checks.rules["dependencies"].Relationships = &relationships
	checks.signature(doc)
	checks.record("build-scope", ruleUnassessed, "Build inputs and delivery evidence are needed to establish the dependency boundary and actual recursive coverage.", "", nil)
	checks.record("artifact-integrity", ruleUnassessed, "Verifying the actual files, creator and applicable licence terms requires evidence outside the submitted SBOM.", "", nil)
	return rules
}

func bsiTimestamp(value string) bool {
	_, err := time.Parse(time.RFC3339, value)
	return err == nil
}

func (checks *bsiChecks) signature(doc *Document) {
	if doc.Format != "CycloneDX" || obj(doc.Raw["signature"]) == nil {
		checks.observe("signature", ruleUnassessed, "No mapped inline signature. Check detached evidence separately.", "", nil, "NO_INLINE_DECLARATION")
		return
	}
	declaration := cycloneSignature(doc, standardRule{}).Evidence[0]
	signature := obj(doc.Raw["signature"])
	_, chain := signature["chain"]
	_, multiple := signature["signers"]
	if text(signature, "algorithm") == "ES256" && !chain && !multiple {
		if declaration.Status == ruleFailed {
			checks.observe("signature-encoding", ruleFailed, "The ES256 signature value must encode 64 bytes as unpadded base64url.", "/signature/value", nil, declaration.Code)
		} else {
			checks.observe("signature-encoding", rulePassed, "The ES256 encoding is valid. This does not establish signer identity or trust.", "/signature/value", nil, "SIGNATURE_ENCODING_VALID")
		}
	}
	checks.observe("signature", ruleUnassessed, "An inline signature is declared. Its authenticity and signing authority were not verified.", declaration.JSONPointer, nil, declaration.Code)
}

func (checks *bsiChecks) timestamp(value, location string) {
	if !bsiTimestamp(value) {
		checks.required("timestamp", false, "The SBOM compilation timestamp is missing or invalid.", location, nil)
		return
	}
	basis := "OFFSET"
	if strings.HasSuffix(value, "Z") || strings.HasSuffix(value, "+00:00") {
		basis = "UTC"
	}
	checks.observe("timestamp", rulePassed, "", location, nil, basis)
}

func bsiLicenceDeclaration(values []string) bsiDeclaration {
	if len(values) == 0 {
		return bsiMissing
	}
	if bsiLicences(values) {
		return bsiValid
	}
	return bsiInvalid
}

func bsiAbsoluteURI(raw string) bool {
	uri, err := url.Parse(raw)
	return err == nil && uri.IsAbs() && strings.IndexFunc(raw, func(r rune) bool { return r <= ' ' || r >= 127 }) == -1 &&
		(uri.Hostname() != "" || uri.Opaque != "" || uri.Scheme == "file" && strings.HasPrefix(uri.Path, "/"))
}

func bsiWebURL(raw string) bool {
	uri, err := url.Parse(raw)
	return err == nil && uri.Hostname() != "" && bsiAbsoluteURI(raw)
}

func bsiEmail(raw string) bool {
	addr, err := mail.ParseAddress(raw)
	return err == nil && addr.Address == raw
}

func bsiIdentity(entity Object) bool {
	var emailDeclared bool
	for _, contact := range arr(entity["contact"]) {
		email := text(obj(contact), "email")
		emailDeclared = emailDeclared || email != ""
		if bsiEmail(email) {
			return true
		}
	}
	if emailDeclared {
		return false
	}
	for _, raw := range arr(entity["url"]) {
		if bsiWebURL(str(raw)) {
			return true
		}
	}
	return false
}

func bsiDeclared(value string) bool {
	return strings.TrimSpace(value) != "" && !cisaUnknown(value)
}

func bsiLicences(values []string) bool {
	if len(values) == 0 {
		return false
	}
	for _, value := range values {
		if !bsiDeclared(value) || len(value) > 1024 || len(strings.Fields(value)) > 80 {
			return false
		}
		identifiers, err := spdxexp.ExtractLicenses(value)
		if err != nil || len(identifiers) == 0 {
			return false
		}
		for _, identifier := range identifiers {
			for _, token := range strings.Fields(identifier) {
				_, custom, found := strings.Cut(token, "LicenseRef-")
				if found {
					entity, id, namespaced := strings.Cut(custom, "-")
					if !namespaced || entity == "" || id == "" {
						return false
					}
				}
			}
		}
	}
	return true
}

func bsiSHA512(items []any, algorithm, value string) bool {
	matched := ""
	for _, raw := range items {
		item := obj(raw)
		digest := text(item, value)
		if !strings.EqualFold(strings.ReplaceAll(text(item, algorithm), "-", ""), "sha512") {
			continue
		}
		if _, err := hex.DecodeString(digest); err != nil || len(digest) != 128 || matched != "" && !strings.EqualFold(matched, digest) {
			return false
		}
		matched = digest
	}
	return matched != ""
}

func bsiFileName(name string) bool {
	return bsiDeclared(name) && path.Base(name) == name && !strings.Contains(name, `\`) && name != "." && name != ".."
}

func bsiIndex(prefix string, index int) string { return prefix + "/" + strconv.Itoa(index) }

func bsiEmbeddedVulnerabilities(doc *Document) bool {
	if doc.Format == "CycloneDX" {
		return len(arr(doc.Raw["vulnerabilities"])) > 0
	}
	for _, node := range arr(doc.Raw["@graph"]) {
		if text(obj(node), "type") == "security_Vulnerability" {
			return true
		}
	}
	return false
}
