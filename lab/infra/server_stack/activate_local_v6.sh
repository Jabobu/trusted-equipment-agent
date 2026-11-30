#!/usr/bin/env bash

# Source this file to select the reviewed v6 Node runtime. Dependency
# activation is a separate transaction: aztec/node_modules must already be the
# exact frozen v6 tree before this helper succeeds.

_local_v6_script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_local_v6_repo_root="$(cd "$_local_v6_script_dir/../../.." && pwd)"
export LOCAL_V6_NODE_ROOT="${LOCAL_V6_NODE_ROOT:-$(dirname "$(dirname "$(readlink -f "$(command -v node)")")")}"

if [ ! -x "$LOCAL_V6_NODE_ROOT/bin/node" ]; then
  echo "activate_local_v6: missing exact Node runtime: $LOCAL_V6_NODE_ROOT/bin/node" >&2
  return 1 2>/dev/null || exit 1
fi

export PATH="$LOCAL_V6_NODE_ROOT/bin:$PATH"
if [ "$(node --version)" != "v24.15.0" ]; then
  echo "activate_local_v6: expected Node v24.15.0, got $(node --version)" >&2
  return 1 2>/dev/null || exit 1
fi

if ! _local_v6_runtime_json="$($LOCAL_V6_NODE_ROOT/bin/node \
  "$_local_v6_script_dir/verify_local_v6_dependencies.mjs" --compact)"; then
  echo "activate_local_v6: exact Aztec 6.0.0 dependencies are not active" >&2
  return 1 2>/dev/null || exit 1
fi

export AZTEC_NODE_VERSION=6.0.0
echo "LOCAL_V6_RUNTIME_ACTIVE node=$(node --version) aztec=$AZTEC_NODE_VERSION"
unset _local_v6_runtime_json _local_v6_script_dir _local_v6_repo_root
return 0 2>/dev/null || exit 0
