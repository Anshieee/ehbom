# Project direction

The first milestone is a repeatable offline workflow for examining, correcting and rechecking a single SBOM. We welcome examples of confusing diagnostics or hard-to-follow prompts on macOS, Linux and Windows.

## Good first contributions

- Run the [walkthrough](walkthrough.md) on a supported platform. Propose a clearer prompt for a step where you hesitated.
- Add a minimal synthetic example for a confusing warning. Specify the exact rule and distinguish an invalid declaration from missing evidence.
- Clarify a repair example in English. Keep the commands and example bytes unchanged so reviewers can run it.

## Larger proposals

We would like more coverage of cross-object reference checks, SPDX 3.0.1 semantics and repair refusal cases. Before implementing a change that could alter a gate or invalidate a saved plan, open a [design discussion](https://github.com/EmbedHarbor/ehbom/discussions) with a before-and-after example and a compatibility plan.

The CLI and the Go code it needs are the scope of this repository. Preserve offline use, explicit approval and byte-exact recovery in every proposal.
