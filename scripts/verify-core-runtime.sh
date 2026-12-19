#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORE_DIR="${EVECHAIN_CORE_DIR:-}"
export CARGO_INCREMENTAL=0
CARGO_BIN="${CARGO_BIN:-}"
if [[ -z "$CARGO_BIN" ]]; then
  CARGO_BIN="$(command -v cargo || true)"
fi
if [[ -z "$CARGO_BIN" && -x /home/codespace/.cargo/bin/cargo ]]; then
  CARGO_BIN="/home/codespace/.cargo/bin/cargo"
fi
if [[ -z "$CARGO_BIN" || ! -x "$CARGO_BIN" ]]; then
  echo "Cargo is required for Core runtime verification" >&2
  exit 1
fi
if [[ ! -f "$CORE_DIR/Cargo.toml" ]]; then
  echo "EVECHAIN_CORE_DIR must point to an accessible Evechain Core checkout" >&2
  exit 1
fi

bash "$ROOT/scripts/verify-core-source.sh" "$CORE_DIR"
cd "$CORE_DIR"
"$CARGO_BIN" build --locked --release -p evechain-node -p evechain-cli
"$CARGO_BIN" test --locked -p evechain-core --test drain_and_wallet_policy
"$CARGO_BIN" test --locked -p evechain-consensus
"$CARGO_BIN" test --locked -p evechain-storage
"$CARGO_BIN" test --locked -p evechain-node
"$CARGO_BIN" test --locked -p evechain-api
