# Packaging a developer preview

1. Start from a clean, reviewed commit. Check the version in `pkg/engine/engine.go`, the release notes, compatible run locks, dependencies, license files, resource pins and notices.
2. With Go 1.27.5, Node.js 24 and Python 3.10 or newer, run `sh scripts/check.sh` and `python3 scripts/package.py`. The script creates a new `dist` directory. Move any previous output aside first.
3. From `dist`, run `shasum -a 256 -c SHA256SUMS` or `sha256sum -c SHA256SUMS`. Review the archive list with `tar tzf`. Extract each on the matching platform, enter its `ehbom` directory and run `./ehbom version` and `sh conformance/allow.sh ./ehbom`.
4. The manual **Build preview archives** workflow creates review artifacts on main. It has read-only repository permissions. A maintainer reviews the results, tags the exact tested commit and attaches the approved archives and checksum manifest to a GitHub prerelease.

The distribution ships macOS and Linux command-line binaries for arm64 and amd64. The Python packaging helper and Node.js regression suite are development tools. A checksum can detect changes to an archive. It provides no independent publisher authentication. Disclose signature status and any untested targets in release notes.

Never replace published files under a reused version. If an issue is discovered, document it and prepare a corrected version. For a vulnerability, follow the [security process](../SECURITY.md) first.
