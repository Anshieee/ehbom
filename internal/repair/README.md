# Offline repair facts and scope in ehbom

Each facts object describes one action on one target. `Propose` produces a candidate. Before writing a revision, the host must reassess the candidate with the original run settings, call `Verify` and complete the regression checks. The original file, facts and plan are each bound to their exact bytes. Users supply the facts. The tool cannot attest to their accuracy, a signer's identity, the completeness of the inventory or the contents of external resources.

## Batch repairs for diagnosed issues

The CLI and the Go engine's `Plan` and `Apply` accept a single object or an array of 2 to 32 objects. All entries in a batch must share the original file digest, assessment scope and `synthetic` flag. The user approves the full set of changes once. The engine then rebuilds the plan in input order. Each repair requires diagnostic evidence from the original file. Use the single-action workflow for proactive edits. A batch file can contain at most 2,000,000 bytes, with a 64 KiB limit per entry.

The combined plan records each entry's `intent`, `checks` and `paths`, and lists operations in order. A later operation may supply a missing field in an object created earlier in the batch. The engine blocks the entire batch if it finds a conflict, a stale target, a protected target, an unresolved repair or a regression during reassessment. The document revision or SPDX 2.3 namespace changes only once. One undo restores the original bytes and keeps the revision and history. Intermediate files require no separate approvals or undo steps.

## Two facts formats

For a runnable v1 example, see the [HP author facts](../../testdata/author-facts.json) and the [input SBOM](../../testdata/author.json). Version 1 infers simple actions from the target path. Its `value` must be a single string or a positive integer. Version 2 adds a required `method` for the explicit actions in the table below and for facts with multiple fields. This example uses the same HP sample.

```json
{
  "kind": "facts",
  "contractVersion": 2,
  "method": "ENTER_SBOM_AUTHOR",
  "sourceSha256": "96c82d4c201623d90e31e0c64ae4521bb39deb1ebf4cd40efa23800ba67edc1e",
  "synthetic": true,
  "target": { "pointer": "/metadata/authors/0/name", "componentRef": null },
  "record": { "buildId": "build-142", "reference": "synthetic-build-manifest" },
  "value": "HP",
  "origin": "USER_SUPPLIED_UNVERIFIED"
}
```

- Set `sourceSha256` to the lowercase hexadecimal SHA-256 digest of the original input bytes. Set `synthetic` and the evidence record according to the actual source. Keep secrets out of facts files.
- Use a canonical JSON Pointer for the target. If a CycloneDX (CDX) component has a `bom-ref`, supply that unique identifier. For SPDX targets, use the corresponding `SPDXID` or `spdxId`. Use `null` for document fields and CDX components without an identifier. Only a trailing comma in the root object uses an empty pointer.
- The method, target level, value and set of fields must all match. Each object is limited to 64 KiB. The engine rejects generic patches, extra fields, duplicate keys, ambiguous identities and protected or signed files. It refuses to write if it detects a self-reference or cannot safely preserve existing data.
- Each operation records `oldValue` or `expected=ABSENT`. CycloneDX normally increments the revision once. If the revision is absent, the next revision is 2, based on the default of 1. An explicit revision repair uses the confirmed positive integer directly. A change to SPDX 2.3 generates a new deterministic `documentNamespace`. SPDX 3.0.1 keeps existing node identifiers.

## Missing product subject and top-level dependencies

The CLI and Go engine use `DECLARE_CRA_PRODUCT` to address two findings together. The v2 target must be `{"pointer":"/metadata/component","componentRef":null}`. The bundled synthetic example uses the following `value`.

```json
{
  "type": "application",
  "name": "demo-app",
  "version": "1.0.0",
  "ref": "app",
  "purl": "pkg:generic/demo-app@1.0.0",
  "manufacturer": "Sample Labs",
  "email": "product@example.invalid",
  "declaredLicense": "MIT",
  "license": "MIT",
  "dependsOn": ["sample"],
  "coverage": "complete",
  "confirmedComplete": true
}
```

- Use this method only for format-valid CycloneDX 1.6 or 1.7 JSON with no declared product. CRA-003 and CRA-005 must both require review. The structure must report `UNDETERMINED` for the binding and `SUBJECT_UNDETERMINED` for dependencies. The method cannot overwrite an existing product or promote an existing component to product. For a subject that already exists, use the separate methods for missing or broken relationships.
- Choose a local `ref` that is unused in the document. Use only letters, digits, periods, plus signs and hyphens. The PURL must include the matching name and version. Supply one SPDX identifier per license. `declaredLicense` records the original declaration and `license` records the assessed conclusion for distribution.
- `dependsOn` accepts up to 250 references. Each must identify exactly one local component in the existing inventory. Tools, services, self-references, duplicates and dangling references are invalid. Set `confirmedComplete` to `true`. An empty array explicitly confirms that the product has no direct dependencies. Declare overall dependency `coverage` separately as `complete` or `incomplete`. If any fact is unknown, stop and avoid guessing.
- The only additions are the subject, its top-level dependency entry and a composition scoped to the new identifier. Existing relationships retain their order. Reassessment must show an explicit binding to the new subject and a pass for both CRA rules. All regression checks for the original scope still apply. You can combine this repair with others for a single preview, approval and undo.

## Supported mappings for 48 legacy actions

The table covers only the implemented subset. In example paths, `C` stands for `/components/0` or another actual CDX component path, and `R` stands for `C/externalReferences/0`. Put each example value in `value`. Actions marked **Edit** require v2 and `"confirmedEdit":true` in the value object. A replacement uses `{"previous":"old value","replacement":"new value","confirmedEdit":true}`.

Edits run on valid input and produce an `EDIT_ONLY` receipt. Suggestions, unassessed items and user corrections do not count as repaired rules. All other actions require a matching diagnosis and reassessment.

| Legacy action | Go method | Example target and constraints |
|---|---|---|
| FIX_SBOM_AUTHOR | ENTER_SBOM_AUTHOR / ENTER_CREATOR_ORGANIZATION | Enter the author at `/metadata/authors/0/name` or the organization that prepared the SBOM at `/metadata/manufacturer/name`. |
| FIX_FORMAT_NAME | CORRECT_FORMAT_DECLARATION | Set `/bomFormat` to `CycloneDX`. The CDX structure and version must be recognizable. |
| FIX_SPEC_VERSION | CORRECT_SPEC_VERSION | Correct only trailing-zero spellings such as `1.60` at `/specVersion`. |
| FIX_LIFECYCLE | ENTER_LIFECYCLE | Set `/metadata/lifecycles/0/phase` to a supported standard phase such as `build`. |
| FIX_SBOM_TIME | ENTER_CREATION_TIME / EDIT_TIMESTAMP | Use an RFC 3339 UTC timestamp at `/metadata/timestamp`. The second method is an **Edit** replacement. |
| FIX_ADD_THE_GENERATING_TOOL | ENTER_GENERATOR | Supply `{"name":"demo","version":"1.0"}` at `/metadata/tools` only when the field is absent. |
| EDIT_GENERATOR | EDIT_GENERATOR | **Edit**. Replace `/metadata/tools/components/0/version` or the tool's name. Both the original name and version must be unambiguous. |
| FIX_GENERATOR_VERSION | ENTER_GENERATOR_VERSION | Supply `/metadata/tools/components/0/version` for an existing tool that lacks an actual version. |
| FIX_COMPONENT_MANUFACTURER | ENTER_MANUFACTURER | Supply `C/manufacturer/name` for CDX 1.6 or later only. |
| FIX_ADD_EDGE | ENTER_DEPENDENCIES / ADD_EDGE | At `/dependencies`, supply `{"ref":"app","dependsOn":["lib"],"confirmedComplete":true}`. For `ADD_EDGE` (**Edit**), supply `{"from":"app","to":"lib"}`. |
| FIX_REFERENCE | RECONNECT_REFERENCE | Set `/dependencies/0/dependsOn/0` to a unique, declared local target. The repair also updates dependency coverage declarations that use the same broken reference. |
| NORMALIZE_DIGEST | NORMALIZE_DIGEST | At `C/hashes/0/content`, normalize only colons or whitespace in an encoding that already contains all digest bytes. See the digest requirements below. |
| MOVE_DIGEST_BINDING | MOVE_DIGEST_BINDING | **Edit**. At `R/hashes`, supply `fromURL`, `toURL` and `sha512`. Both distribution URLs must be unique and belong to the same component. The destination must have no digest. |
| NORMALIZE_ALGORITHM | NORMALIZE_ALGORITHM | At `C/hashes/0/alg`, normalize only an alias of the same algorithm. |
| FIX_HASH_BINDING | FIX_HASH_BINDING | At `C/hashes/0/alg`, supply a missing algorithm only when the facts match every digest byte. |
| FIX_COMPONENT_IDENTIFIERS | ENTER_COMPONENT_IDENTIFIER | At `C/purl`, the PURL must match the component name and any known version. |
| FIX_DECLARED_LICENSE | ENTER_DECLARED_LICENSE | Supply a valid SPDX expression at `C/licenses`. Preserve any existing conclusion. |
| FIX_TERMS_URL | EDIT_TERMS_URL | **Edit**. Replace `C/licenses/0/license/url` for named proprietary terms only. Use `null` for `previous` if the original URL is absent. |
| NAME_PROPRIETARY_LICENSE | NAME_PROPRIETARY_LICENSE | **Edit**. Supply `{"name":"Vendor terms"}` at `C/licenses`. This records the name alone and leaves the terms unverified. |
| FIX_COMPONENT_NAME | ENTER_COMPONENT_NAME / EDIT_COMPONENT_NAME | Supply a missing `C/name`. To correct an existing name, use an **Edit** replacement only when the component has neither a PURL nor a CPE. |
| FIX_COMPONENT_VERSION | ENTER_COMPONENT_VERSION | Supply a specific `C/version`. Ranges and placeholders are invalid. |
| FIX_ADD_COMPONENT | ADD_COMPONENT | **Edit**. At `/components`, supply `ref`, `type`, `name` and `version`. The new local identifier must not take over an existing reference. |
| FIX_DELIVERY_URL | EDIT_EXTERNAL_URL | **Edit**. Replace `/externalReferences/0/url` only for an external reference with a clear purpose. |
| FIX_RELEASE_BINDING | EDIT_RELEASE_VERSION | **Edit**. Replace `/metadata/component/version` only to correct a product version typo when there are no associated identifiers, digests or external links. |
| FIX_LOCAL_SYNTAX | REMOVE_TRAILING_COMMA | Use `""` for the root. The value is the zero-based byte offset of the sole trailing comma in the root object. The result must parse strictly. |
| FIX_CONVERT_MODEL | MIGRATE_LEGACY_TOOL_MODEL | Target `/specVersion` only for the legacy 1.4 or 1.5 tool model. See the migration limits below. |
| FIX_CHILD_URL | ENTER_BOM_URL / EDIT_EXTERNAL_URL | Use `R/url` with purpose `bom`. For a valid but incorrect URL, use an **Edit** replacement. External content remains unassessed. |
| FIX_CREATOR_CONTACT | ENTER_CREATOR_CONTACT | Supply `/metadata/manufacturer/contact/0/email` when the original contact list is empty. |
| FIX_COMPONENT_CREATOR_CONTACT | ENTER_MANUFACTURER_CONTACT | Supply `C/manufacturer/contact/0/email`. Do not substitute the distributor's address. |
| FIX_SET_AN_UNNAMED_FILE_S_COMPONENT_NAME | ENTER_COMPONENT_NAME | Supply the confirmed name of the actual file component at `C/name`. |
| FIX_FILENAME | ENTER_FILE_FACTS | Supply confirmed, complete delivery facts at `C/properties`. Never infer the file's role from its name. |
| FIX_CONTAINMENT | EDIT_CONTAINMENT | **Edit**. At `/components`, supply `{"parent":"app","child":"module"}`. Both components must be top-level. Move the entire child under the parent and preserve dependency edges. |
| FIX_RECORD_NO_DEPENDENCIES | ENTER_DEPENDENCIES | At `/dependencies`, supply `{"ref":"app","dependsOn":[],"confirmedComplete":true}`. For 1.6, add `"confirmedScope":true` only when the scope is confirmed complete and a coverage declaration is also needed. |
| FIX_COVERAGE | ENTER_COVERAGE | At `/compositions`, supply `{"ref":"app","aggregate":"complete","confirmedScope":true}`. `incomplete` is also valid. Preserve existing assembly declarations. |
| FIX_DISTRIBUTION_LICENSE | ENTER_CONCLUDED_LICENSE | Supply the actual distribution license at `C/licenses`. Preserve the original license. |
| FIX_DISTRIBUTION_HASH_LABEL | FIX_DISTRIBUTION_HASH_LABEL | At `R/hashes/0/alg`, accept only an algorithm alias with all SHA-512 bytes for the same distribution URL. |
| FIX_FILE_PROPERTIES | ENTER_FILE_FACTS / EDIT_FILE_PROPERTY | Supply delivery facts at `C/properties`. To correct an existing property, use an **Edit** replacement at `C/properties/0/value` for a single known BSI role property. |
| FIX_SERIAL_NUMBER | ENTER_SERIAL_NUMBER | Supply a confirmed lowercase UUID URN at `/serialNumber`. |
| FIX_SOURCE_URL | ENTER_SOURCE_URL / EDIT_EXTERNAL_URL | Use `R/url` with purpose `source-distribution`. Use the **Edit** method to correct an already valid URL. |
| FIX_DISTRIBUTION_URL | ENTER_DISTRIBUTION_URL / EDIT_EXTERNAL_URL | Use `R/url` with purpose `distribution`. Use the **Edit** method to correct an already valid URL. |
| FIX_SECURITY_URL | ENTER_SECURITY_URL / EDIT_EXTERNAL_URL | Use `R/url` with purpose `rfc-9116`. Use the **Edit** method to correct an already valid URL. |
| FIX_LICENSE_TOKEN | EDIT_LICENSE_TOKEN | **Edit**. Replace `C/licenses/0/expression` only to change a single local identifier for a concluded license to a verified SPDX ID. |
| FIX_LICENSE_EXCEPTION | FIX_LICENSE_EXCEPTION | At `C/licenses/0/expression`, supply `{"license":"GPL-2.0-only","exception":"Classpath-exception-2.0"}`. Only correct an erroneous `AND` to a valid `WITH` for the same two terms. |
| FIX_ASSIGN_A_PRODUCT_REFERENCE | ASSIGN_PRODUCT_REFERENCE | **Edit**. At `/metadata/component/bom-ref`, supply `{"ref":"app-1"}`. The identifier must be new and unused. |
| FIX_REVERSE_EDGE | REVERSE_EDGE | **Edit**. At `/dependencies`, supply the intended direction `{"from":"app","to":"lib"}`. This requires exactly one reverse edge and no coverage declaration. |
| FIX_AFFECTED_REFERENCE | EDIT_AFFECTED_REFERENCE | **Edit**. Replace `/vulnerabilities/0/affects/0/ref` only when the original entry contains just a local `ref`. |
| FIX_REPORTING_URL | EDIT_EXTERNAL_URL | **Edit**. Replace `/externalReferences/0/url` for purpose `security-contact`. |
| RECONCILE_COMPONENT_VERSION | RECONCILE_COMPONENT_VERSION | At `C/version`, supply `{"previousVersion":"1.0.0","purl":"pkg:npm/mod@2.0.0","version":"2.0.0"}` only for a confirmed conflict at the same location. |

### Additional facts and limits

- `ENTER_DOCUMENT_REVISION` takes a JSON integer from 1 to 9007199254740991 at `/version`. For `CORRECT_DISCLOSURE`, supply `UNKNOWN`, `WITHHELD` or `CONFIRM_VERSION:1.2` at `C/properties/0/value`. The last option requires the existing version to be exactly `1.2` and the flag to occur only once. The P4 process must remain unassessed.
- For `REMOVE_REDUNDANT_FIELDS`, supply `{"confirmedRedundant":true,"fields":["purl","licenses"]}` at `C`. This permits only selected simple duplicate declarations on an externally linked CDX 1.6 component. Preserve the component's identity and original external link. Any remaining warning stays unresolved.
- Digest normalization and binding require `{"alg":"SHA-256","content":"full hexadecimal digest","artifact":"original component bom-ref"}`. SHA-512 is also supported. The component must already be explicitly identified as executable. For a distribution digest, set `artifact` to the actual unique distribution URL. `ENTER_DIGEST` takes a complete SHA-256 digest at `C/hashes`. `ENTER_SOURCE_DIGEST` is an **Edit**. Supply `{"declaration":"full SHA-512 hexadecimal digest"}` at `R/hashes` on the source reference. The engine stays offline and never infers the algorithm from the digest length.
- `ENTER_FILE_FACTS` takes `{"delivered":true,"filename":"app.bin","executable":"executable","archive":"no archive","structured":"unstructured","url":"https://example.invalid/app.bin","sha512":"full SHA-512 hexadecimal digest"}`. It fills only missing entries for the same file. Existing conflicts, ambiguous roles or multiple distribution targets cause rejection. `ENTER_EFFECTIVE_LICENSE` is an **Edit**. Supply `{"declaration":"MIT"}` at `C/properties`.
- Use `MIGRATE_LEGACY_TOOL_MODEL` only when BSI rejects the old version and the source format is valid. Supply `{"source":"1.5","target":"1.6","application":"demo","version":"1.0","confirmedMigration":true}`. The original `metadata.tools` must contain exactly one tool with only a name and a version. After confirmation, the engine converts it to an application under `metadata.tools.components`. `conversion.go` rejects fields outside the supported subset. Reassessment must clear the original rejection, pass `bsi:format` and proceed to assess the actual content. Changing only the version label and converting between formats are prohibited.
- SPDX 2.3 component targets use a package path such as `/packages/0`. Supported diagnoses cover `name`, `versionInfo`, `externalRefs`, `originator`, `licenseDeclared` and `licenseConcluded`. Document targets include `/creationInfo/created` and `/creationInfo/creators`.
- SPDX 3.0.1 supports only explicit `software_Package` nodes in the standard context. Supported fields are `name`, `software_packageVersion` and `externalIdentifier`. For a declared or concluded license, target the package node itself, for example `/@graph/4`. The engine appends the license expression and relationship nodes together. An existing relationship for the same role, an identifier collision or an ambiguous creation record causes rejection.
- Diagnostic repairs require the relevant assessment to be selected, an exact match to the diagnosed location and preservation of unknown fields and JSON numbers. For most rules, the candidate must also pass the rule on reassessment. A remaining failure of the same rule elsewhere may therefore block an individual repair. CRA metadata recommendations and version conflicts are checked only at the original location. Those checks cannot establish compliance for the entire document. Completeness, signature trust, delivery roles and external materials still require independent confirmation.
- Tests cover supported cases and key refusal conditions for these methods. The file structure, assessment scope and verifiable diagnostic evidence together determine which repairs apply.
