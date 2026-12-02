#!/usr/bin/env bash
# Build the release binary twice, from two copies of this tree in two
# different temporary directories, and compare the SHA-256s.
set -euo pipefail
cd "$(dirname "$0")/.."
src=$(pwd -P)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sums=()
for n in first second-copy-with-a-longer-path; do
  mkdir -p "$work/$n"
  tar -C "$src" --exclude=./target --exclude=./dist --exclude=./.git -cf - . | tar -C "$work/$n" -xf -
  (cd "$work/$n" && CARGO_TARGET_DIR="$work/$n/target" scripts/build-release.sh >/dev/null)
  sums+=("$(cut -d' ' -f1 "$work/$n/dist/SHA256SUMS")")
  echo "$n: ${sums[-1]}"
done
if [[ ${sums[0]} == "${sums[1]}" ]]; then
  echo "reproducible: ${sums[0]}"
else
  echo "NOT reproducible" >&2
  exit 1
fi
