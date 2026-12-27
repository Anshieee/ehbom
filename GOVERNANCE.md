# How ehbom is maintained

ehbom is a maintainer-led project in the [EmbedHarbor organization](https://github.com/EmbedHarbor). The project covers the offline command-line tool, the Go code it uses, its tests and documentation.

## Participation and decisions

Anyone can propose a change, contribute a synthetic example, or review a pull request. Start a [discussion](https://github.com/EmbedHarbor/ehbom/discussions) for a design with multiple possible approaches. Put a concrete change in an issue or pull request so others can follow the decision.

Maintainers review contributions and decide what to merge. They weigh reproducible evidence, standards references, privacy, offline use, compatibility with scripts, and how an operator can verify or undo a change. When views differ, the reviewing maintainer should summarize the trade-offs and record the decision in the relevant thread. A new example or standards reference can reopen the discussion.

## Responsibilities

Maintainers triage issues, review changes, moderate project spaces and coordinate private security reports. Contributors interested in taking on maintenance can describe their sustained contributions and the area they would like to support in Discussions. Existing maintainers review the request with the organization owners, who manage repository access.

## Releases

A merge to `main` does not publish a release. Maintainers initiate releases manually after reviewing test results, changes in command behavior and the materials included in the distribution. Changes that affect validation decisions, scripts or stored repair records should be called out in the release notes.

Report security issues through [SECURITY.md](SECURITY.md). Community participation follows the [code of conduct](CODE_OF_CONDUCT.md).
