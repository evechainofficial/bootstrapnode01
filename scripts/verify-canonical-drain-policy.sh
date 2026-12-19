#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORE_DIR="${EVECHAIN_CORE_DIR:-}"
CARGO_BIN="${CARGO_BIN:-}"
if [[ -z "$CARGO_BIN" ]]; then
  CARGO_BIN="$(command -v cargo || true)"
fi
if [[ -z "$CARGO_BIN" && -x /home/codespace/.cargo/bin/cargo ]]; then
  CARGO_BIN="/home/codespace/.cargo/bin/cargo"
fi
if [[ -z "$CARGO_BIN" || ! -x "$CARGO_BIN" ]]; then
  echo "Cargo is required for canonical drain policy verification" >&2
  exit 1
fi
if [[ ! -f "$CORE_DIR/Cargo.toml" ]]; then
  echo "EVECHAIN_CORE_DIR must point to an accessible Evechain Core checkout" >&2
  exit 1
fi
bash "$ROOT/scripts/verify-core-source.sh" "$CORE_DIR"

TEMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TEMP_DIR"' EXIT
mkdir -p "$TEMP_DIR/src"
cat >"$TEMP_DIR/Cargo.toml" <<EOF
[package]
name = "verify-canonical-beta-drain"
version = "0.1.0"
edition = "2021"

[dependencies]
evechain-core = { path = "$CORE_DIR/crates/evechain-core" }
evechain-types = { path = "$CORE_DIR/crates/evechain-types" }
EOF

cat >"$TEMP_DIR/src/main.rs" <<'RS'
use evechain_core::drain::compute_scope_drain;
use evechain_types::{
    DrainPolicy, ScopeDrainRate, TransferScope, WalletEntity, WalletReceivePolicy,
};

fn wallet(id: &str, region: &str, space: &str) -> WalletEntity {
    WalletEntity {
        wallet_id: id.to_string(),
        name: id.to_string(),
        region_id: region.to_string(),
        space_id: space.to_string(),
        ghost: false,
        owner_pubkey: "00".repeat(32),
        authorized_keys: Default::default(),
        approval_threshold: 1,
        receive_policy: WalletReceivePolicy::Open,
        created_at_ms: 1,
        version: 1,
    }
}

fn main() {
    let policy = DrainPolicy::new(
        ScopeDrainRate::ConfiguredBps(0),
        ScopeDrainRate::ConfiguredBps(10),
        ScopeDrainRate::ConfiguredBps(20),
        ScopeDrainRate::ConfiguredBps(30),
    )
    .unwrap();
    let a = wallet("wal_a", "reg_1", "spc_1");
    let same = wallet("wal_a", "reg_1", "spc_1");
    let diff_wallet = wallet("wal_b", "reg_1", "spc_1");
    let diff_region = wallet("wal_c", "reg_2", "spc_1");
    let diff_space = wallet("wal_d", "reg_3", "spc_2");
    let expected = [
        (TransferScope::SameWallet, 0, 0, 10_000),
        (TransferScope::DifferentWalletsSameRegion, 10, 10, 9_990),
        (TransferScope::DifferentRegionsSameSpace, 20, 20, 9_980),
        (TransferScope::DifferentSpaces, 30, 30, 9_970),
    ];
    let destinations = [&same, &diff_wallet, &diff_region, &diff_space];
    for (index, destination) in destinations.iter().enumerate() {
        let (scope, bps, fee, net) =
            compute_scope_drain(&policy, &a, destination, 10_000).unwrap();
        assert_eq!((scope, bps, fee, net), expected[index]);
    }
    println!("canonical Beta drain policy verified by Evechain Core runtime");
}
RS

"$CARGO_BIN" run --manifest-path "$TEMP_DIR/Cargo.toml" --quiet
