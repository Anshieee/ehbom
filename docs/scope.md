# Reading an ehbom result

A validation report describes the evidence available in one input document under one set of checks. A successful repair means the requested changes passed their verification. Always inspect the overall decision separately.

## What ALLOW covers

Format checks always run. Select optional checks explicitly in automation, for example `ehbom validate input.json --profile cisa,bsi,cra --json`. Each rule retains its own status. Warnings, unassessed items and inapplicable checks remain visible. A required review can block delivery.

- CycloneDX JSON 1.4 through 1.7 and SPDX JSON 2.3 or JSON-LD 3.0.1 have version-specific resources. The CLI does not fetch remote schemas or resolve external documents. Some cross-object references and citation expressions fall outside the format verdict. See [resource notes](../internal/format/NOTICE.md).
- The CISA profile reports minimum-element evidence. Strict mode adds a signature requirement. The tool does not establish identity or signature trust.
- The BSI profile checks version eligibility before content. A version rejection can prevent further assessment.
- CRA readiness checks the file's structure, identity and dependency evidence. Legal applicability and independent verification of the declarations remain outside the tool.

## Safe handling

The CLI reads files up to 20,000,000 bytes. Supported repair operations depend on the document, available evidence and the selected checks. Signed or protected inputs are read-only. Declare detached signatures with `--detached-signature`. The CLI does not search for adjacent signatures.

Interactive history is local to the current user and working directory. Use `history` to find records. The configuration directory can contain absolute paths, revised files, plans, locks, reports and receipts. These records are not separately encrypted. Keep the original, revision and bundle intact. Undo verifies them and writes a separate working copy. Restore a chain of edits in reverse order. Keep sensitive inputs, console output, reports, facts and history out of version control.

## Automation

| Command | Exit codes |
| --- | --- |
| validate and reassess | 0 allow, 1 block, 2 usage or I/O, 3 unsupported or lock mismatch, 4 incomplete |
| compare | 0 match, 1 different, 3 incomparable |
| repair commands | 0 completed, 2 usage or I/O, 3 lock mismatch, 4 incomplete, 5 refused |

Interactive cancellation can also return 0. Use explicit plans and receipts in automation. Check each command's help for its exact options and codes. A digest binds bytes. Verify the provenance of plans and the authority of the approver separately.
