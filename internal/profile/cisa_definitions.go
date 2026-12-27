package profile

import "fmt"

// These definitions retain the host report IDs and component/metadata split.
// In particular, dependency relationships (1.9) belong to component data.
type definition struct {
	id, title, group, expected, needed string
}

var definitions = []definition{
	{"1.1", "SBOM data format name", "SBOM_METADATA", "Declare the SBOM format used to generate the document.", ""},
	{"1.2", "SBOM data format version", "SBOM_METADATA", "Declare the version of the SBOM format.", ""},
	{"1.3", "SBOM author", "SBOM_METADATA", "Record the person or organization that created the SBOM data.", ""},
	{"1.4", "SBOM tool name", "SBOM_METADATA", "Record the actual tool used to generate or amend the SBOM.", ""},
	{"1.5", "SBOM tool version", "SBOM_METADATA", "Record the corresponding tool version or explicitly document that it is unknown.", ""},
	{"1.6", "SBOM version", "SBOM_METADATA", "Identify the version of this SBOM document separately from the component or format version.", ""},
	{"1.7", "SBOM timestamp", "SBOM_METADATA", "Record when the SBOM data last changed, with an offset or UTC.", ""},
	{"1.8", "SBOM generation context", "SBOM_METADATA", "Describe the lifecycle phase and available data used to generate the SBOM.", ""},
	{"1.9", "Component dependency relationship", "COMPONENT_DATA", "Record dependency relationships between components with resolvable references.", ""},
	{"1.10", "SBOM author signature", "SBOM_METADATA", "Provide a verifiable signature attributable to the SBOM author.", ""},
	{"2.1", "Component name", "COMPONENT_DATA", "Use the name assigned by the component producer.", ""},
	{"2.2", "Component version", "COMPONENT_DATA", "Record the producer-assigned version or explicitly document that it is unknown.", ""},
	{"2.3", "Component identifiers", "COMPONENT_DATA", "Declare a machine-readable identifier such as a valid PURL or CPE.", ""},
	{"2.4", "Component producer", "COMPONENT_DATA", "Identify the producing entity or explicitly document unknown provenance.", ""},
	{"2.5", "Component hash value", "COMPONENT_DATA", "Provide the hexadecimal hash of the executable artifact or document that it is unavailable.", ""},
	{"2.6", "Component hash algorithm", "COMPONENT_DATA", "Identify the approved algorithm that produced the artifact hash.", ""},
	{"2.7", "Component license", "COMPONENT_DATA", "Provide a machine-readable license identifier, expression, or a reference to the license terms.", ""},
	{"P1", "Accommodation of updates", "PRACTICES_AND_PROCESSES", "Issue corrections promptly.", "Provide the correction procedure and a revision history."},
	{"P2", "Coverage", "PRACTICES_AND_PROCESSES", "Include all components and transitive dependencies in scope.", "Provide a build manifest or comparable inventory, dependency evidence, and any linked SBOMs."},
	{"P3", "Distribution and delivery", "PRACTICES_AND_PROCESSES", "Make the right SBOM revision available promptly to authorized recipients.", "Provide delivery records and the distribution or access policy."},
	{"P4", "Explicitly identifying unknown information", "PRACTICES_AND_PROCESSES", "Distinguish unknown and withheld data and provide a way to ask about redactions.", "Provide the rationale for withheld information and the process for recipient inquiries."},
	{"P5", "Frequency", "PRACTICES_AND_PROCESSES", "Issue an SBOM with each build or release and reissue it when relevant data changes.", "Provide release and SBOM publication histories."},
	{"P6", "Machine-processable data", "PRACTICES_AND_PROCESSES", "Maintain interoperable support for widely used formats and review deprecated formats.", "Provide format-support policy and interoperability tests. The separate format result covers this uploaded document."},
}

func explanation(basis, status, algorithm string) string {
	switch basis {
	case "EMBEDDED_SIGNATURE_MISSING":
		return "No embedded author signature was found in this SBOM. Strict mode requires one. A detached signature may exist."
	case "SIGNATURE_ENCODING_VALID":
		return "Embedded signature declaration and " + algorithm + " encoding checks passed. Signature authenticity and signer identity were not verified."
	case "INVALID_SIGNATURE_ENCODING":
		return fmt.Sprintf("The embedded %s value must use unpadded base64url encoding of %d bytes.", algorithm, signatureSizes[algorithm])
	case "SIGNATURE_ENCODING_INVALID":
		return "An embedded ES256 signature must encode 64 bytes using unpadded base64url. Signer trust has not been verified."
	case "SIGNATURE_TRUST_REQUIRED":
		return "Signature presence may be observed. Provide trusted signer material and the original signature to verify attribution and integrity."
	case "SPDX_JSONLD_PARTIAL_MAPPING":
		return "This SPDX JSON-LD field was not assessed by the verified provider mapping."
	case "SPDX_REVISION_NOT_EXPLICIT":
		return "Provide an explicit document revision or a revision record for the SPDX document."
	case "COMPONENT_MAPPING_INCOMPLETE":
		return "The provider did not establish coverage for all components in the submitted document."
	case "IDENTITY_EVIDENCE_INCOMPLETE", "DEPENDENCY_EVIDENCE_INCOMPLETE":
		return "The observations reached their processing limit. Further review is needed."
	case "REFERENCE_VALIDITY":
		return "A local dependency reference was invalid or unresolved. Resolve the reported reference using the original document."
	case "LOCAL_RELATIONSHIPS":
		return "Checks declared inclusion and dependency links, including explicit empty declarations. Verify missing or external links and actual build coverage separately."
	case "DECLARED_NO_DEPENDENCIES":
		return "The document explicitly declares no dependencies for its only component. Dependency completeness still needs independent evidence."
	case "HASH_LENGTH_VALIDITY":
		return "A declared artifact hash length does not match its algorithm."
	case "IDENTIFIER_SYNTAX", "IDENTIFIER_SYNTAX_AND_CONSISTENCY":
		return "A component identifier was malformed."
	}
	switch status {
	case "PASSED":
		return "The submitted document satisfied the executed check. Its declarations were not independently attested."
	case "FAILED":
		return "The submitted document contained a missing or invalid declaration."
	case "NOT_ASSESSED":
		return "The evidence in the submitted document did not establish this requirement."
	case "NOT_APPLICABLE":
		return "The rule does not apply to the submitted evidence."
	case "ERROR":
		return "The rule could not complete."
	}
	return "The check could not complete."
}
