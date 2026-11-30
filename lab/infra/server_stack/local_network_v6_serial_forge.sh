#!/usr/bin/env bash
# Pin the image Forge and serialize only the initial L1 deployment broadcast.
# No retries, resume flags, key logging, or alternate binary selection.
set -euo pipefail
forge=/opt/foundry/bin/forge
expected=e566b8d96a3053d3fc84a1b2d3068b7cf587c6ff13fb3232ba45132f0ae2fccf
[[ -f "$forge" && -x "$forge" && $(sha256sum -- "$forge" | cut -d' ' -f1) == "$expected" ]] || { echo 'pinned Forge identity mismatch' >&2; exit 1; }
if [[ ${1:-} == script && ${2:-} == script/deploy/DeployAztecL1Contracts.s.sol ]]; then
  [[ $# == 10 && $3 == --sig && $4 == 'run()' && $5 == --private-key && -n $6 && $7 == --rpc-url && -n $8 && $9 == --broadcast && ${10} == --disable-external-identification ]] || { echo 'unexpected L1 deployment Forge arguments' >&2; exit 2; }
  exec "$forge" "$@" --slow
fi
exec "$forge" "$@"
