#!/usr/bin/env bash
# Run the lockfile's Barretenberg binary on a compatible Linux runtime.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "Unsupported Barretenberg architecture" >&2; exit 2 ;;
esac
bb="$REPO_ROOT/aztec/node_modules/@aztec-foundation/bb.js/build/$arch-linux/bb"
[ -x "$bb" ] || { echo "Install aztec dependencies from yarn.lock first" >&2; exit 2; }
image=azteclabs/aztec:6.0.0@sha256:59b10cc8e89bb9226db1f771a5abbe5d5f8d71483c00c7472187e6ddc7adab8d
exec docker run --rm --security-opt seccomp=unconfined \
  --user "$(id -u):$(id -g)" \
  -v "$REPO_ROOT:$REPO_ROOT" -w "$PWD" \
  -e HARDWARE_CONCURRENCY=1 --entrypoint "$bb" "$image" "$@"
