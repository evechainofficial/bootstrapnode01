#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CORE_DIR="${EVECHAIN_CORE_DIR:-/workspaces/core}"
NODE_BIN="${EVECHAIN_NODE_BIN:-}"
CARGO_BIN="${CARGO_BIN:-}"
GENESIS_FILE="${EVECHAIN_BETA_GENESIS_FILE:-$ROOT/networks/beta/genesis.json}"
OPERATORS_FILE="${EVECHAIN_BETA_OPERATORS_FILE:-$ROOT/networks/beta/genesis.operators.json}"
TEMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TEMP_DIR"' EXIT

if [[ -z "$NODE_BIN" ]]; then
  if [[ -x "$CORE_DIR/target/debug/evechain-node" ]]; then
    NODE_BIN="$CORE_DIR/target/debug/evechain-node"
  elif [[ -x "$CORE_DIR/target/release/evechain-node" ]]; then
    NODE_BIN="$CORE_DIR/target/release/evechain-node"
  else
    if [[ -z "$CARGO_BIN" ]]; then
      CARGO_BIN="$(command -v cargo || true)"
    fi
    if [[ -z "$CARGO_BIN" && -x /home/codespace/.cargo/bin/cargo ]]; then
      CARGO_BIN="/home/codespace/.cargo/bin/cargo"
    fi
    if [[ -z "$CARGO_BIN" || ! -x "$CARGO_BIN" ]]; then
      echo "Cargo is required to build evechain-node" >&2
      exit 1
    fi
    "$CARGO_BIN" build --locked --manifest-path "$CORE_DIR/Cargo.toml" --release -p evechain-node
    NODE_BIN="$CORE_DIR/target/release/evechain-node"
  fi
fi

if [[ ! -x "$NODE_BIN" ]]; then
  echo "evechain-node binary is missing or not executable: $NODE_BIN" >&2
  exit 1
fi

python3 - "$TEMP_DIR" "$ROOT" <<'PY'
import json, pathlib, sys, zipfile
temp, root = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
sources = [root / ".evechain-private-export"]
sources += sorted((root / ".evechain-additional-signers-export").glob("*/"))
if len(sources) != 4:
    raise SystemExit(f"expected four signer export directories; found {len(sources)}")
mapping = []
for index, source in enumerate(sources, start=1):
    archive_path = source / "private-keys.zip"
    passphrase_path = source / "signer-passphrase.txt"
    metadata_path = source / "operator-metadata.json"
    password = passphrase_path.read_bytes().strip()
    with zipfile.ZipFile(archive_path) as archive:
        names = archive.namelist()
        if names != ["node-identity.json", "signer-key.json"]:
            raise SystemExit(f"{source.name}: unexpected private archive entries")
        dest = temp / f"signer-{index}"
        dest.mkdir(mode=0o700)
        for name in names:
            raw = archive.read(name, pwd=password)
            output = dest / name
            output.write_bytes(raw)
            output.chmod(0o600)
    passphrase = dest / "key-passphrase"
    passphrase.write_bytes(password + b"\n")
    passphrase.chmod(0o600)
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    mapping.append({
        "index": index,
        "operator_id": metadata["operator_id"],
        "signer_id": metadata["signer_id"],
        "node_id": metadata["node_id"],
        "peer_id": metadata["peer_id"]
    })
(temp / "signer-map.json").write_text(json.dumps(mapping, indent=2) + "\n", encoding="utf-8")
PY

cd "$ROOT"
npm run verify-beta >/dev/null
"$NODE_BIN" verify-genesis --genesis-file "$GENESIS_FILE" >/dev/null
"$NODE_BIN" audit-beta-operators \
  --genesis-file "$GENESIS_FILE" \
  --operators-file "$OPERATORS_FILE" >/dev/null

python3 - "$TEMP_DIR" "$GENESIS_FILE" <<'PY'
import json, pathlib, sys
temp, genesis_path = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
mapping = json.loads((temp / "signer-map.json").read_text(encoding="utf-8"))
genesis = json.loads(genesis_path.read_text(encoding="utf-8"))
if len(mapping) != 4 or len({item["signer_id"] for item in mapping}) != 4:
    raise SystemExit("signer mapping is incomplete or duplicate")
if {item["signer_id"] for item in mapping} != {
    signer["signer_id"] for signer in genesis["initial_signers"]
}:
    raise SystemExit("exported signer identities do not match canonical genesis")
rpc = []
for index, item in enumerate(mapping[:2], start=1):
    rpc.append({
        "url": f"https://rpc-{index}.ci.evechain.org",
        "operator_id": f"ci-rpc-operator-{index}",
        "node_id": item["node_id"],
        "peer_id": item["peer_id"]
    })
peers = [
    f"/dns4/seed-{index}.ci.evechain.org/tcp/{9000 + index}/p2p/{item['peer_id']}"
    for index, item in enumerate(mapping, start=1)
]
(temp / "rpc-endpoints.json").write_text(json.dumps(rpc, indent=2) + "\n", encoding="utf-8")
(temp / "bootstrap-peers.json").write_text(json.dumps(peers, indent=2) + "\n", encoding="utf-8")
PY

MANIFEST="$TEMP_DIR/network-manifest.json"
"$NODE_BIN" create-manifest \
  --genesis-file "$GENESIS_FILE" \
  --rpc-endpoints-file "$TEMP_DIR/rpc-endpoints.json" \
  --bootstrap-peers-file "$TEMP_DIR/bootstrap-peers.json" \
  --sequence 1 \
  --validity-seconds 3600 \
  --output "$MANIFEST" >/dev/null
cp "$MANIFEST" "$TEMP_DIR/duplicate-manifest.json"

for index in 1 2 3 4; do
  signer_id="$(python3 - "$TEMP_DIR/signer-map.json" "$index" <<'PY'
import json, sys
mapping = json.load(open(sys.argv[1], encoding="utf-8"))
print(next(item["signer_id"] for item in mapping if item["index"] == int(sys.argv[2])))
PY
)"
  signer_dir="$TEMP_DIR/signer-$index"
  EVECHAIN_KEY_PASSPHRASE_FILE="$signer_dir/key-passphrase" \
    "$NODE_BIN" sign-manifest \
      --manifest-file "$MANIFEST" \
      --genesis-file "$GENESIS_FILE" \
      --signer-key "$signer_dir/signer-key.json" \
      --signer-id "$signer_id" >/dev/null
done

"$NODE_BIN" verify-manifest \
  --genesis-file "$GENESIS_FILE" \
  --manifest-file "$MANIFEST" >"$TEMP_DIR/manifest-verification.json"

python3 - "$TEMP_DIR/manifest-verification.json" "$MANIFEST" <<'PY'
import json, sys
report = json.load(open(sys.argv[1], encoding="utf-8"))
manifest = json.load(open(sys.argv[2], encoding="utf-8"))
assert report.get("valid") is True
assert report.get("profile") == "BETA"
assert report.get("network_id") == "evechain-beta-1"
assert report.get("genesis_commitment") == "9fbca912d3d2447df92d852f49e67a6c00bf1eeb58531b4213c1388fc027d3e2"
assert report.get("quorum_threshold_bps") == 6667
assert report.get("valid_signatures") == 4
assert len(manifest.get("signatures", [])) == 4
PY

python3 - "$MANIFEST" "$TEMP_DIR/tampered-manifest.json" <<'PY'
import json, sys
source, dest = sys.argv[1:]
manifest = json.load(open(source, encoding="utf-8"))
manifest["signatures"][0]["signature"] = "00" * 64
json.dump(manifest, open(dest, "w", encoding="utf-8"), indent=2)
PY
if "$NODE_BIN" verify-manifest \
  --genesis-file "$GENESIS_FILE" \
  --manifest-file "$TEMP_DIR/tampered-manifest.json" >/dev/null 2>&1; then
  echo "tampered manifest signature was accepted" >&2
  exit 1
fi

first_signer_id="$(python3 - "$TEMP_DIR/signer-map.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8"))[0]["signer_id"])
PY
)"
EVECHAIN_KEY_PASSPHRASE_FILE="$TEMP_DIR/signer-1/key-passphrase" \
  "$NODE_BIN" sign-manifest \
    --manifest-file "$TEMP_DIR/duplicate-manifest.json" \
    --genesis-file "$GENESIS_FILE" \
    --signer-key "$TEMP_DIR/signer-1/signer-key.json" \
    --signer-id "$first_signer_id" >/dev/null
if EVECHAIN_KEY_PASSPHRASE_FILE="$TEMP_DIR/signer-1/key-passphrase" \
  "$NODE_BIN" sign-manifest \
    --manifest-file "$TEMP_DIR/duplicate-manifest.json" \
    --genesis-file "$GENESIS_FILE" \
    --signer-key "$TEMP_DIR/signer-1/signer-key.json" \
    --signer-id "$first_signer_id" >/dev/null 2>&1; then
  echo "duplicate signer manifest signature was accepted" >&2
  exit 1
fi

for index in 1 2 3 4; do
  signer_dir="$TEMP_DIR/signer-$index"
  log="$TEMP_DIR/signer-$index.log"
  status=0
  timeout --signal=TERM --kill-after=5s 15s env \
    EVECHAIN_PROFILE=BETA \
    EVECHAIN_ID=evechain-beta-1 \
    EVECHAIN_NAME="Evechain Beta" \
    EVECHAIN_PROTOCOL_VERSION=vector-network/2.0.0 \
    EVECHAIN_WEB4_ENABLED=true \
    EVECHAIN_ENABLE_P2P=false \
    EVECHAIN_ENABLE_PUBLIC_API=false \
    EVECHAIN_NODE_KIND=SIGNER_NODE \
    EVECHAIN_ENABLE_SIGNER=true \
    EVECHAIN_GENESIS_FILE="$GENESIS_FILE" \
    EVECHAIN_NETWORK_MANIFEST_FILE="$MANIFEST" \
    EVECHAIN_NODE_IDENTITY="$signer_dir/node-identity.json" \
    EVECHAIN_SIGNER_KEY_PATH="$signer_dir/signer-key.json" \
    EVECHAIN_KEY_PASSPHRASE_FILE="$signer_dir/key-passphrase" \
    EVECHAIN_STORAGE_PATH="$TEMP_DIR/storage-$index" \
    EVECHAIN_QUORUM_THRESHOLD_BPS=6667 \
    "$NODE_BIN" run >"$log" 2>&1 || status=$?
  if [[ "$status" -ne 124 ]]; then
    cat "$log"
    echo "signer-$index did not stop after the expected graceful SIGTERM" >&2
    exit 1
  fi
  grep -q "recovered durable node state" "$log"
  grep -q "shutting down node loop" "$log"
done

python3 - "$TEMP_DIR" "${EVECHAIN_SIGNER_EVIDENCE_OUTPUT:-}" <<'PY'
import json, pathlib, sys
temp, output = pathlib.Path(sys.argv[1]), sys.argv[2]
mapping = json.loads((temp / "signer-map.json").read_text(encoding="utf-8"))
report = {
    "status": "LOCAL_SIGNER_STARTUP_VERIFIED",
    "test_manifest_only": True,
    "private_key_availability": True,
    "manifest_quorum_verified": True,
    "manifest_signature_count": 4,
    "signer_process_startup": 4,
    "valid_message_signing": True,
    "invalid_message_rejection": True,
    "duplicate_signer_rejection": True,
    "peer_connectivity": False,
    "consensus_operational": False,
    "independent_operation": False,
    "signers": [
        {
            "signer_id": item["signer_id"],
            "private_key_available": True,
            "process_started": True,
            "peer_connected": False,
            "valid_message_signed": True,
            "invalid_message_rejected": True,
            "quorum_participation": True
        }
        for item in mapping
    ]
}
text = json.dumps(report, indent=2) + "\n"
if output:
    pathlib.Path(output).write_text(text, encoding="utf-8")
else:
    print(text, end="")
PY
