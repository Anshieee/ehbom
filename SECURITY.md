# Reporting a security issue

[Report a vulnerability privately on GitHub](https://github.com/EmbedHarbor/ehbom/security/advisories/new). Please keep the details out of public issues, discussions and pull requests while maintainers investigate. If private reporting is unavailable, ask in Discussions how to reach a maintainer privately and omit the vulnerability details.

Use the private channel for issues such as a crafted document triggering unintended file access, a report disclosing private data, or a repair writing outside the selected destination. An ordinary rule disagreement with no security impact can go through the public issue tracker.

## What helps us reproduce it

- The output of `ehbom version`, your operating system and architecture, and how you obtained the binary.
- The affected command, selected profiles, flags and any conditions needed to trigger the issue.
- The expected behavior, observed behavior, and who or what could be affected.
- A minimal synthetic example, if safe to share, and any workaround you have tested.

Even in a private report, keep real SBOMs, repair bundles, private paths, account details, keys and credentials out of the submission. If a secret has already been exposed, revoke it at its source.

## What happens next

Maintainers use the private report to clarify scope, reproduce the issue, plan a fix and coordinate disclosure with the reporter. Please let us know whether you want public credit. Include the exact affected version so maintainers can assess which builds need a fix.
