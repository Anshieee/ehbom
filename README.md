# ehbom

[![CLI tests](https://github.com/EmbedHarbor/ehbom/actions/workflows/ci.yml/badge.svg)](https://github.com/EmbedHarbor/ehbom/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[中文说明](README.zh-CN.md) · [Walkthrough](docs/walkthrough.md) · [Contribute](CONTRIBUTING.md) · [Discuss](https://github.com/EmbedHarbor/ehbom/discussions)

**Inspect and repair a software bill of materials offline.** ehbom is a Go CLI for CycloneDX JSON and SPDX JSON / JSON-LD. It shows which declarations are missing, asks for facts you can verify and previews the proposed changes. Each approved batch produces one revision with a receipt. Reassess it under the original settings or undo the batch to recover the original bytes.

No account or network connection is required at runtime. The current build is a developer preview for macOS and Linux.

## Try it in a minute

For a prebuilt CLI, see [Releases](https://github.com/EmbedHarbor/ehbom/releases). To build from source, use Go 1.27.4 or later. The first build may download the pinned Go modules.

```sh
git clone https://github.com/EmbedHarbor/ehbom.git
cd ehbom
CGO_ENABLED=0 go build -trimpath -o ehbom ./cmd/ehbom

./ehbom inspect testdata/author.json
./ehbom validate testdata/author.json --profile all
```

The sample deliberately returns `BLOCK` and exit code 1. It contains a library named `sample`. The file does not tell you which product uses that library.

```sh
./ehbom fix testdata/author.json --interactive
```

Choose one repair or enter a list such as `1,3-8,10,13`. Follow the [example answers](docs/walkthrough.md) to declare a synthetic application and its dependency. Check the whole preview before approving. For a real document, leave a required answer blank to cancel if the facts are unknown.

```sh
./ehbom validate author.fixed.json --profile all
./ehbom history
./ehbom undo --last
```

If the output already exists, use the path printed next to `Saved`. Undo creates a separate restored file. Keep the original and revision until you finish verification.

For an automated demo that uses a temporary directory, run `sh conformance/allow.sh ./ehbom`. It checks the exact sample digest before approving any change.

```text
original     BLOCK     CRA-003 and CRA-005 need review
revision     ALLOW     both checks pass
restored     BLOCK     byte-for-byte match with the original
```

## What gets checked?

| Scope | What it examines |
| --- | --- |
| Format | CycloneDX 1.4 through 1.7 JSON, SPDX 2.3 JSON and SPDX 3.0.1 JSON-LD |
| CISA | Minimum elements, declarations and file evidence, with an optional strict signature requirement |
| BSI | TR-03183-2 v2.1.0 format eligibility and content checks |
| CRA | File readiness, product identification, component identification and direct dependency evidence |

`validate` checks format by default. Use `--profile all` for all profiles. Interactive `fix` defaults to all profiles. Check `./ehbom capabilities --json` for the exact formats, repair methods and limits in your build.

**Read the remaining warnings and unassessed items even after ALLOW.** This decision applies to the selected checks. The CLI cannot establish the truth of supplied facts, signature trust, completeness of external evidence or legal compliance. See [scope and limitations](docs/scope.md).

## Use it in a build

```sh
./ehbom validate bom.json --profile all --json
```

Treat a nonzero exit as a reason to stop and inspect the result. Use [plan, preview and explicit approval](docs/walkthrough.md#review-a-plan-in-automation) when a change requires review. Keep full reports, receipts and local history private.

| Task | Commands |
| --- | --- |
| Examine | `inspect`, `validate`, `capabilities` |
| Make a reviewed change | `fix`, `plan`, `preview`, `apply` |
| Check the result | `reassess`, `compare`, `report` |
| Recover | `history`, `undo` |

Every command has its own help, for example `./ehbom fix --help`.

## Join the project

A useful first contribution is a small synthetic example that exposes an ambiguous diagnostic. Include the command you ran, the actual result and the relevant specification section. [Ask a question](https://github.com/EmbedHarbor/ehbom/discussions), [report a bug](https://github.com/EmbedHarbor/ehbom/issues/new/choose) or read the [roadmap](docs/roadmap.md).

- [Contributing and tests](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md) · [Governance](GOVERNANCE.md)
- [Report a vulnerability privately](SECURITY.md) · [Build release archives](docs/releasing.md)

## License

The project's own code is licensed under [Apache-2.0](LICENSE). The embedded specifications and third-party software retain their own terms. See [NOTICE](NOTICE), [resource provenance](internal/format/NOTICE.md) and [third-party licenses](licenses/).
