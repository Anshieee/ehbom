# Contributing to ehbom

A small SBOM that exposes a confusing result is a valuable contribution. You can also improve a prompt, document a command, or add a regression test.

Write documentation, user-facing messages, issues and pull requests in English. Keep support for Unicode in SBOM data and file paths.

## Choose a starting point

- Ask questions and compare approaches in [Discussions](https://github.com/EmbedHarbor/ehbom/discussions).
- [Open an issue](https://github.com/EmbedHarbor/ehbom/issues/new/choose) for a reproducible defect, an incorrect assessment, or a specific feature proposal.
- If a defect could expose information or cause harm, follow [SECURITY.md](SECURITY.md) before sharing details.

Please follow the [code of conduct](CODE_OF_CONDUCT.md). For changes to a rule, a file format, or an exit code, describe the intended behavior and the effect on existing scripts early. A short example often settles the question.

## Make a safe example

Start with a file from `testdata/` or write a small synthetic document from scratch. Use invented component names, versions and identifiers, and addresses under `example.invalid`. Keep only the fields needed to reproduce the behavior.

Public issues, pull requests, commits and CI logs are visible to everyone. Keep customer files, private package names, contact details, local paths, credentials, signing material, reports and repair history out of them. Check what you have staged with `git diff --cached`.

## Build and test

Use Go 1.27.4 or newer. From the repository root, run the following commands in a Unix shell. The first build may fetch Go modules.

```sh
go build -o ./ehbom ./cmd/ehbom
./ehbom inspect testdata/author.json
go test ./...
go vet ./...
sh scripts/check.sh
```

Run `gofmt` on changed Go files. For a quick test while editing, pass a package path to `go test`, such as `go test ./internal/cli`. In a bug fix, include a regression test that reproduces the problem before the change.

## Reviewing changes to validation and repair

- **Validation** — identify the standard, version, profile and rule. Link the relevant specification section where possible. Test a nearby case that should give a different result.
- **Repair** — show how the operator supplies each missing fact. Check the preview, reassess under the same settings, and verify that undo restores the original bytes. Include a refusal or cancellation case. A repair can succeed while other checks still block the file.
- **CLI** — check help text, exit codes and machine-readable output if affected. Keep offline commands usable without an account or a running service.

## Open a pull request

Fork the repository, create a branch and keep the change focused. Explain the previous behavior, the new behavior, and the checks you ran. Flag any checks you could not run. Include the provenance and license of any new third-party material.

Contribute only material you are authorized to share under the project's [Apache License 2.0](LICENSE), with any separately licensed material clearly identified. Maintainers review contributions and handle releases as described in [GOVERNANCE.md](GOVERNANCE.md).
