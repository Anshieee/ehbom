#!/bin/sh
# Offline acceptance for the bundled synthetic author fixture only.
# Run from the module root as sh conformance/interactive.sh ./ehbom
set -eu
case "$1" in
  /*) cli=$1 ;;
  *) cli=$PWD/$1 ;;
esac
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export HOME="$work/home" XDG_CONFIG_HOME="$work/config"
mkdir "$HOME"
cp testdata/author.json "$work/author.json"
cd "$work"
digest() {
  if command -v sha256sum >/dev/null; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}
test "$(digest author.json)" = 96c82d4c201623d90e31e0c64ae4521bb39deb1ebf4cd40efa23800ba67edc1e
expect() {
  expected=$1
  shift
  rc=0
  "$cli" "$@" >log || rc=$?
  if [ "$rc" -ne "$expected" ]; then
    echo "$1 exited $rc (expected $expected)" >&2
    exit 1
  fi
}
expect 0 inspect author.json
grep -q 'CycloneDX 1.6 JSON' log
grep -q 'sample@1.0.0' log
expect 0 validate author.json
expect 1 validate author.json --profile all --details before
grep -q '1.3  SBOM author' log
grep -q '/metadata/authors' log
printf '1\nHP\nn\n' | expect 0 fix author.json --interactive
test ! -e author.fixed.json
printf '1\nHP\ny\n' | expect 0 fix author.json --interactive
grep -q 'Passed 7 -> 8' log
grep -q '1.3 SBOM author  FAILED -> PASSED' log
grep -q 'Overall decision  BLOCK' log
test "$(digest author.fixed.json)" = 259d34d95b7490a2c9f4b1a9fa44dd8f7f82981e3029b70133c923acb6a2a249
expect 0 history
grep -q ACTIVE log
bundle=$(find "$work" -type d -name bundle)
expect 1 reassess author.json --bundle "$bundle"
expect 1 validate author.fixed.json --lock "$bundle/after.lock.json" --details check
expect 0 compare "$bundle/after.json" check
grep -q MATCH log
expect 0 report check --out check.html
test -s check.html
expect 0 undo --last
grep -q RESTORED log
cmp author.json "$bundle/../restored/working.json"
expect 0 compare before "$bundle/../restored/after.json"
grep -q MATCH log
expect 0 history --json
grep -q RESTORED log
expect 5 undo --last --json
grep -q NO_ACTIVE_FIX log
echo 'PASS  author round trip, cancellation, report, byte restore and repeated undo refusal'
