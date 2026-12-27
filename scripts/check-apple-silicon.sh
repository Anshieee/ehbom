#!/bin/sh
# For constrained hosted runner capacity, check the exact archive on a native
# Apple Silicon host. Only run this against your own clean release build.
set -eu
test "$(uname -s)-$(uname -m)" = Darwin-arm64
file=${1:?Supply a local darwin-arm64 release archive}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp "$file" "$work/release.tar.gz"
cd "$work"
tar xzf release.tar.gz
(cd ehbom && ./ehbom version && sh conformance/allow.sh ./ehbom) >&2
shasum -a 256 release.tar.gz | cut -d ' ' -f 1
