#!/usr/bin/env bash
set -Eeuo pipefail

EXPECTED_CORE_COMMIT="9f61d2e5f9640f207b71b607a4d6e53dd8ccb277"
CORE_DIR="${1:-${EVECHAIN_CORE_DIR:-}}"

if [[ -z "$CORE_DIR" ]]; then
  echo "usage: $0 /path/to/official-Evechain-core-checkout" >&2
  exit 2
fi
if [[ ! -d "$CORE_DIR/.git" ]]; then
  echo "Core source checkout is not a Git repository: $CORE_DIR" >&2
  exit 1
fi

remote_url="$(git -C "$CORE_DIR" remote get-url origin)"
case "$remote_url" in
  https://github.com/Evechain/core|https://github.com/Evechain/core.git|git@github.com:Evechain/core|git@github.com:Evechain/core.git)
    ;;
  *)
    echo "Core source origin is not https://github.com/Evechain/core: $remote_url" >&2
    exit 1
    ;;
esac

actual_commit="$(git -C "$CORE_DIR" rev-parse HEAD)"
if [[ "$actual_commit" != "$EXPECTED_CORE_COMMIT" ]]; then
  echo "Core source commit mismatch: expected $EXPECTED_CORE_COMMIT, found $actual_commit" >&2
  exit 1
fi

printf 'Verified official Evechain/core source at %s\n' "$actual_commit"
