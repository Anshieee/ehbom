# Format resource provenance

ehbom embeds pinned specification snapshots from `schemas/` at build time. Local file names and line endings can differ from upstream. Neither a document’s schema URL nor its JSON-LD context authorizes a network or filesystem read.

| Local resources | Origin | Attribution and terms |
| --- | --- | --- |
| `bom-1.*.schema.json`, `spdx-1*.schema.json` | CycloneDX specification [1.4](https://github.com/CycloneDX/specification/tree/1.4/schema), [1.5.1](https://github.com/CycloneDX/specification/tree/1.5.1/schema), [1.6.2](https://github.com/CycloneDX/specification/tree/1.6.2/schema), [1.7.2](https://github.com/CycloneDX/specification/tree/1.7.2/schema) | CycloneDX Project, [Apache License 2.0](Apache-2.0.txt). Each edition retains its own upstream `spdx.schema.json` enum, renamed locally to identify its edition. |
| `cryptography-defs.schema.json` | [CycloneDX 1.7.2](https://github.com/CycloneDX/specification/tree/1.7.2/schema) | CycloneDX Project. The primary schema declares Apache License 2.0. |
| `jsf-0.82-14.schema.json`, `jsf-0.82.schema.json` | CycloneDX 1.4, and shared bytes from 1.5.1, 1.6.2 and 1.7.2 | JSON Signature Format by Anders Rundgren, OpenKeyStore Project, [Apache License 2.0](Apache-2.0.txt). Both files preserve the upstream attribution. |
| `spdx-2.3.schema.json` | [SPDX 2.3 maintenance release 2.3.1](https://github.com/spdx/spdx-spec/blob/6f2cb47d13db19b12c23885573b22ef32ec1ada5/schemas/spdx-schema.json) | SPDX Project, [CC BY 3.0](https://creativecommons.org/licenses/by/3.0/). The native declaration remains `SPDX-2.3`. |
| `spdx-model.ttl` | [SPDX 3.0.1 ontology](https://spdx.org/rdf/3.0.1/spdx-model.ttl) | Copyright (C) 2024 SPDX Project. The ontology declares [Community-Spec-1.0](https://spdx.org/licenses/Community-Spec-1.0.html). |
| `spdx-schema.json`, `spdx-context.jsonld` | [SPDX 3.0.1 JSON schema](https://spdx.org/schema/3.0.1/spdx-json-schema.json) and [SPDX 3.0.1 context](https://spdx.org/rdf/3.0.1/spdx-context.jsonld) | SPDX Project. These generated files carry no individual license declaration. |

The [SPDX 3.0.1 serializations](https://spdx.github.io/spdx-spec/v3.0.1/serializations/) accompany the [SPDX 3.0.1 specification](https://spdx.github.io/spdx-spec/v3.0.1/front/copyright/). The JSON Schema and JSON-LD context carry no separate file-level license. See the [upstream license file](../../licenses/SPDX-Specification-3.0.1.txt) and the [distribution notice](../../NOTICE), including the [SPDX 2.3.1 partial reproduction notice](https://spdx.github.io/spdx-spec/v2.3.1/conformance/). Local serialization snapshots have whitespace differences from the live URLs. The bundled digests identify the exact bytes used here.

## Updating the snapshot

Verify every file with `shasum -a 256 -c SHA256SUMS` from this directory. `Identity()` also binds the sorted filename, byte count and full contents of each asset into one SHA-256 digest for run locks. A refresh changes that digest. Update the listed upstream sources, checksums, conformance evidence and notices together.

The SPDX 3.0.1 implementation expands RDF with the pinned context and validates the constraints in this specific OWL/SHACL snapshot. The model reader requires the recorded digest and checks its class and constraint inventory. Review its vocabulary and negative fixtures before changing the pin. This package provides no general Turtle or SHACL API. It does not run the Java SPDX store import or verify external documents. For SPDX 2.3 it imports the native Go model and verifies local relationships, identifiers, license references and a subset of semantic constraints. CycloneDX library model verification, cross-object uniqueness, dangling references and full citation expression evaluation remain explicitly outside the Format verdict.
