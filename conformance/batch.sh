#!/bin/sh
# Run from the module or package root. Automated approval is restricted to
# the exact synthetic fixture, using an isolated working directory and HOME.
set -eu
case "${1:?usage: sh conformance/batch.sh ./ehbom}" in
  /*) cli=$1 ;;
  *) cli=$PWD/$1 ;;
esac
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export HOME="$work/home" XDG_CONFIG_HOME="$work/config"
src=testdata/author.json
mkdir "$HOME" "$work/testdata"
cp "$src" "$work/$src"
cd "$work"

check_source() {
  if command -v sha256sum >/dev/null; then
    sum=$(sha256sum "$src")
  else
    sum=$(shasum -a 256 "$src")
  fi
  test "${sum%% *}" = 96c82d4c201623d90e31e0c64ae4521bb39deb1ebf4cd40efa23800ba67edc1e
}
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
no_output() {
  check_source
  test ! -e author.fixed.json
  expect 0 history --json
  grep -Fq '"runs": []' log
}
review() {
  check_source
  printf '1,3,4,5\nHP\n2.4.0\n2026-01-01T00:00:00Z\nbuild\n%s\n' "$1" |
    expect 0 fix "$src" --interactive
  # Prompts may share a line when stdin is a pipe. Count occurrences.
  awk '{ previews += gsub(/Change preview/, "")
         prompts += gsub(/Apply these changes/, "") }
       END { exit (previews != 1 || prompts != 1) }' log
  sed -n '/Change preview/,/Apply these changes/p' log >preview
  for value in HP 2.4.0 2026-01-01T00:00:00Z build; do
    grep -Fq "$value" preview
  done
}
check_source
expect 0 inspect "$src"
grep -Fq 'Revision 1' log
expect 1 validate "$src" --profile all --details before.json

# Declining halfway through data entry or at final approval must not leave
# even the first repair applied.
printf '1,3,4,5\nHP\n2.4.0\n\n' | expect 0 fix "$src" --interactive
grep -Fq 'Cancelled' log
no_output
review n
no_output
review y
grep -Fq 'Passed 7 -> 11' log
grep -Fq 'Failed 6 -> 2' log
grep -Fq 'Overall decision  BLOCK' log
for rule in 3 5 7 8; do
  grep -q "1[.]$rule .*FAILED -> PASSED" log
done
check_source
expect 0 inspect author.fixed.json
grep -Eq 'Revision 2[[:space:]]*$' log
grep -Fq 'sample@1.0.0' log
expect 0 history --json
test "$(grep -Fc '"id":' log)" -eq 1
grep -Fq '"state": "ACTIVE"' log
bundle=$(find "$work" -type d -name bundle)
test -d "$bundle"
cmp author.fixed.json "$bundle/revised.json"
expect 1 reassess "$src" --bundle "$bundle"
expect 1 validate author.fixed.json --lock "$bundle/after.lock.json" --details check.json
expect 0 compare "$bundle/after.json" check.json
grep -Fq MATCH log

expect 0 undo --last
grep -Fq RESTORED log
check_source
cmp "$src" "$bundle/../restored/working.json"
expect 0 compare before.json "$bundle/../restored/after.json"
grep -Fq MATCH log
expect 0 history --json
test "$(grep -Fc '"id":' log)" -eq 1
grep -Fq '"state": "RESTORED"' log
expect 5 undo --last --json
grep -Fq NO_ACTIVE_FIX log
echo 'PASS  author batch, two cancellations, single approval and revision, matching reports and byte restore'
