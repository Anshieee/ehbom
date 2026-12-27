#!/bin/sh
# Run the full CLI regression suite on macOS or Linux with Go and Node.js.
set -eu
cd "$(dirname "$0")/.."
umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/ehbom-check.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
export CGO_ENABLED=0 GOWORK=off
unset EHBOM_VECTOR_DIR EHBOM_PICKER_VECTORS
command -v node >/dev/null || { echo 'Node.js is required for the CLI matrix.' >&2; exit 1; }

# Check the entire embedded set, including additions and missing files.
(
  cd internal/format
  export LC_ALL=C
  awk '
    NF != 2 || length($1) != 64 || $1 !~ /^[a-f0-9]+$/ { exit 1 }
    { print $2 }
    END { if (NR != 15) exit 1 }
  ' SHA256SUMS > "$work/pinned"
  find schemas -type f > "$work/files"
  sort -o "$work/pinned" "$work/pinned"
  sort -o "$work/files" "$work/files"
  diff -u "$work/pinned" "$work/files"
  if command -v sha256sum >/dev/null; then
    sha256sum -c SHA256SUMS
  else
    shasum -a 256 -c SHA256SUMS
  fi
)
gofmt -l cmd internal pkg > "$work/format"
if [ -s "$work/format" ]; then
  echo 'Run gofmt on these files:' >&2
  cat "$work/format" >&2
  exit 1
fi
go vet -mod=readonly ./...
go mod verify

# The picker test replays every guided repair from the generated facts.
mkdir "$work/vectors"
EHBOM_VECTOR_DIR="$work/vectors" go test -mod=readonly -count=1 ./internal/repair
EHBOM_PICKER_VECTORS="$work/vectors" go test -mod=readonly -count=1 ./...

go build -mod=readonly -trimpath -buildvcs=false -o "$work/ehbom" ./cmd/ehbom
for scenario in interactive batch allow; do
  sh "conformance/$scenario.sh" "$work/ehbom"
done
node conformance/methods.mjs "$work/ehbom" --summary
