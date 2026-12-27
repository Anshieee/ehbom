# Verifying an ehbom release

## Check the file before running it

Download the archive for your OS and CPU from [Releases](https://github.com/EmbedHarbor/ehbom/releases). Download `provenance.sigstore.json` from the same release. This Sigstore bundle covers the six archives, the six executables inside them and `SHA256SUMS`. Use the GitHub CLI in the directory containing the downloads. The command below works in a shell or PowerShell. Substitute your actual filename.

```sh
gh attestation verify ehbom-0.1.1-darwin-arm64.tar.gz --repo EmbedHarbor/ehbom --signer-workflow EmbedHarbor/ehbom/.github/workflows/packages.yml --source-ref refs/heads/main --deny-self-hosted-runners --bundle provenance.sigstore.json
```

For a specific release, check the source commit against the release tag. With a trusted full commit ID, add `--source-digest <commit>` to the command. To check the executable after extraction, replace the archive name with `ehbom/ehbom` or `ehbom/ehbom.exe`. Stop if verification fails. Verification tools may require internet access to establish trust. The CLI runs offline.

## Detached signatures

Cosign v3 can also verify the executable or the checksum file directly. Download the matching signature alongside it. For Windows x64, the archive is `ehbom-0.1.1-windows-amd64.zip` and the detached executable signature is `ehbom-0.1.1-windows-amd64.exe.sigstore.json`.

```sh
cosign verify-blob --bundle SHA256SUMS.sigstore.json --certificate-identity https://github.com/EmbedHarbor/ehbom/.github/workflows/packages.yml@refs/heads/main --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
cosign verify-blob --bundle ehbom-0.1.1-windows-amd64.exe.sigstore.json --certificate-identity https://github.com/EmbedHarbor/ehbom/.github/workflows/packages.yml@refs/heads/main --certificate-oidc-issuer https://token.actions.githubusercontent.com ehbom/ehbom.exe
```

After verifying the manifest, compare the SHA-256 digest of your download to the exact filename listed there. Use `shasum -a 256 FILE` on macOS, `sha256sum FILE` on Linux or `Get-FileHash FILE -Algorithm SHA256` in PowerShell. An unauthenticated checksum alone cannot confirm the publisher.

Sigstore authenticates the publishing workflow and binds its signatures to these files. These builds have no Apple Developer ID notarization or Microsoft Authenticode signature. OS trust prompts may appear. Follow your organization's software policy.

## Maintainer runbook

1. Set the release version in `pkg/engine/engine.go`. Review the exact diff, dependency licenses, the release file list and test evidence. Never package local history, source SBOMs from users, credentials or signing keys.
2. Run `sh scripts/check.sh` on macOS or Linux. With Go 1.27.5 and Python 3.10+ in a clean checkout, `python3 scripts/package.py` builds into a new `dist/`. Compare two clean builds using the same toolchain, including compression libraries. ZIP and gzip metadata are fixed. Compression differences across hosts can change archive digests.
3. Wait for the CLI tests on main. Dispatch **Verify, sign and draft a release** from that branch. The workflow runs the packaged sample on six platforms and checks the CI result for the same commit. If hosted Apple Silicon capacity is unavailable, run `sh scripts/check-apple-silicon.sh dist/ehbom-0.1.1-darwin-arm64.tar.gz` on a native Apple Silicon Mac with a clean build of that commit. Supply the resulting SHA-256 digest in the dispatch form. The workflow then requires byte equality with the tested archive. Only the signing job can request the short-lived signing identity. It verifies every subject and tests rejection of a modified manifest. Only the draft job can write releases.
4. Review the draft target, all 15 assets, the workflow logs and the verified manifest. Recheck the downloaded assets against the signed commit. Test the [Homebrew formula](https://github.com/EmbedHarbor/homebrew-tap) generated from that manifest. Add installation instructions and limitations, then publish the draft and update the tap. Test a fresh installation.
5. For a bad release, warn users, mark the affected version as a prerelease, restore the previous known-good formula or withdraw a broken first formula, and issue a new patch release. Never move a published tag or replace its assets.
