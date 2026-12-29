#!/bin/sh
# Every check of this repository, on this machine: what is pushed was checked
# here. The same ones are in .github/workflows/ci.yml, which is off unless the
# repository's variable CI_CHECKS is `on`.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# cauthy-sdk-spec at the commit ci.yml and release.yml pin, in a folder of its
# own: from the checkout beside this one, or from GitHub.
ref=$(sed -n 's/^ *ref: \([0-9a-f]\{40\}\).*/\1/p' .github/workflows/release.yml)
beside=${SPEC_DIR:-$root/../cauthy-sdk-spec}
git -C "$beside" cat-file -e "$ref^{commit}" 2>/dev/null ||
  beside=https://github.com/vennet-developers/cauthy-sdk-spec.git
git clone -q --no-checkout "$beside" "$tmp/spec"
git -C "$tmp/spec" checkout -q "$ref"

# Each Node this package supports, with fnm. The installed packages are Node 22's.
on() { v=$1; shift; fnm exec --using="$v" "$@"; }
for v in 20 22 24; do
  on "$v" node -v >/dev/null || { echo "Node $v is missing: fnm install $v" >&2; exit 2; }
done

on 22 npm ci --no-audit --no-fund
echo "known vulnerabilities, from high up"
on 22 npm audit --audit-level=high
for v in 20 22 24; do
  echo "Node $v"
  on "$v" npm run typecheck
  on "$v" npm test
done
on 22 npm run check:fixtures
on 22 env SPEC_DIR="$tmp/spec" LEVEL=switches REPORT="$tmp/conformance.json" npm run conformance
on 22 env SPEC_DIR="$tmp/spec" npm run vectors
on 22 npm run check:package
