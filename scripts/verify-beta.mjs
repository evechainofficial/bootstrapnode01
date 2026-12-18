import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  blake3Hex,
  canonicalJsonBytes,
  computeTrustedSignerSetHash,
  verifyNetworkManifestDocument
} from "../lib/beta-manifest.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const CANONICAL_GENESIS_COMMITMENT =
  "9fbca912d3d2447df92d852f49e67a6c00bf1eeb58531b4213c1388fc027d3e2";
const CANONICAL_SIGNER_SET_HASH =
  "722d0a22240af5ef72be78933bb2f301543cd1729b1b0e0664f8d08b9a7eb9a1";
const CANONICAL_DRAIN_POLICY = {
  policy_version: 1,
  same_wallet: { status: "CONFIGURED_BPS", bps: 0 },
  different_wallets_same_region: { status: "CONFIGURED_BPS", bps: 10 },
  different_regions_same_space: { status: "CONFIGURED_BPS", bps: 20 },
  different_spaces: { status: "CONFIGURED_BPS", bps: 30 }
};

function readJson(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}

function requiredString(value, path) {
  const result = path.split(".").reduce((current, key) => current?.[key], value);
  if (typeof result !== "string" || !result.trim()) {
    throw new Error(`operator metadata is missing ${path}`);
  }
  return result;
}

function containsSecretMaterial(value) {
  if (Array.isArray(value)) return value.some(containsSecretMaterial);
  if (!value || typeof value !== "object") return false;
  return Object.entries(value).some(([key, child]) => {
    const normalized = key.toLowerCase();
    return normalized.includes("private") ||
      normalized.includes("secret") ||
      normalized.includes("passphrase") ||
      normalized.includes("ciphertext") ||
      containsSecretMaterial(child);
  });
}

function hexBytes(value) {
  if (typeof value !== "string" || value.length % 2 !== 0 || !/^[a-f0-9]+$/i.test(value)) {
    throw new Error("invalid hexadecimal value");
  }
  return Uint8Array.from(value.match(/.{2}/g), byte => Number.parseInt(byte, 16));
}

function encodeBase58(bytes) {
  const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  let value = 0n;
  for (const byte of bytes) value = value * 256n + BigInt(byte);
  let encoded = "";
  while (value > 0n) {
    encoded = alphabet[Number(value % 58n)] + encoded;
    value /= 58n;
  }
  for (const byte of bytes) {
    if (byte !== 0) break;
    encoded = "1" + encoded;
  }
  return encoded;
}

function deriveNodeId(publicKeyHex) {
  const input = new TextEncoder().encode(`vnetwork/node-id-v1:${publicKeyHex}`);
  return `nod_${blake3Hex(input).slice(0, 24)}`;
}

function derivePeerId(publicKeyHex) {
  const key = hexBytes(publicKeyHex);
  if (key.length !== 32) throw new Error("node public key must be 32 bytes");
  const protobuf = Uint8Array.from([0x08, 0x01, 0x12, 0x20, ...key]);
  const identityMultihash = Uint8Array.from([0x00, protobuf.length, ...protobuf]);
  return encodeBase58(identityMultihash);
}

function validHexLength(value, length) {
  try {
    return hexBytes(value).length === length;
  } catch {
    return false;
  }
}

function safeDerivedNodeId(publicKeyHex) {
  try {
    return deriveNodeId(publicKeyHex);
  } catch {
    return null;
  }
}

function safeDerivedPeerId(publicKeyHex) {
  try {
    return derivePeerId(publicKeyHex);
  } catch {
    return null;
  }
}

async function verifyEd25519(publicKeyHex, signatureHex, payload) {
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      hexBytes(publicKeyHex),
      { name: "Ed25519" },
      false,
      ["verify"]
    );
    return await crypto.subtle.verify(
      { name: "Ed25519" },
      key,
      hexBytes(signatureHex),
      payload
    );
  } catch {
    return false;
  }
}

function exactJson(value, expected) {
  return JSON.stringify(value) === JSON.stringify(expected);
}

function unique(set, value) {
  if (set.has(value)) return false;
  set.add(value);
  return true;
}

export function verifyTrustedGenesis(genesis) {
  if (genesis.profile !== "BETA" ||
      genesis.network_id !== "evechain-beta-1" ||
      genesis.protocol_version !== "vector-network/2.0.0" ||
      genesis.genesis_epoch !== 1 ||
      genesis.initial_signers?.length !== 4 ||
      genesis.consensus_parameters?.quorum_threshold_bps !== 6667 ||
      !exactJson(genesis.drain_policy, CANONICAL_DRAIN_POLICY)) {
    throw new Error("canonical Beta genesis policy mismatch");
  }
  const commitmentGenesis = {
    ...genesis,
    initial_signers: [...genesis.initial_signers].sort((left, right) =>
      left.signer_id.localeCompare(right.signer_id)
    )
  };
  const commitment = blake3Hex(canonicalJsonBytes(commitmentGenesis));
  if (commitment !== CANONICAL_GENESIS_COMMITMENT) {
    throw new Error("canonical Beta genesis commitment mismatch");
  }
  const signerSetHash = computeTrustedSignerSetHash(genesis.initial_signers);
  if (signerSetHash !== CANONICAL_SIGNER_SET_HASH) {
    throw new Error("canonical Beta signer-set hash mismatch");
  }
  return { commitment, signerSetHash };
}

function metadataFiles(root) {
  const files = [join(root, ".evechain-private-export/operator-metadata.json")];
  const additionalRoot = join(root, ".evechain-additional-signers-export");
  for (const operator of readdirSync(additionalRoot, { withFileTypes: true })) {
    if (operator.isDirectory()) {
      files.push(join(additionalRoot, operator.name, "operator-metadata.json"));
    }
  }
  return files.sort();
}

function metadataRecord(metadata) {
  return {
    operator_id: requiredString(metadata, "operator_id"),
    node_id: requiredString(metadata, "node_id"),
    peer_id: requiredString(metadata, "peer_id"),
    signer_id: requiredString(metadata, "signer_id"),
    node_public_key_hex: requiredString(metadata, "node_metadata.public_key_hex"),
    signer_public_key_hex: requiredString(metadata, "signer_metadata.public_key_hex"),
    operator_signature: requiredString(metadata, "operator_signature"),
    weight: metadata.weight
  };
}

export async function auditBetaOperatorRegistry(
  genesis,
  registry,
  publicMetadataFiles = metadataFiles(ROOT)
) {
  const trusted = verifyTrustedGenesis(genesis);
  if (containsSecretMaterial(registry)) {
    throw new Error("operator registry contains private or secret material");
  }
  const records = registry.operators;
  if (registry.format_version !== 1 ||
      registry.profile !== "BETA" ||
      registry.network_id !== genesis.network_id ||
      registry.genesis_commitment !== trusted.commitment ||
      !Array.isArray(records) ||
      records.length !== 4) {
    throw new Error("operator registry identity or signer count mismatch");
  }

  const metadataByOperator = new Map();
  for (const path of publicMetadataFiles) {
    const metadata = readJson(path);
    if (containsSecretMaterial(metadata) || metadata.public_metadata_version !== 1) {
      throw new Error(`invalid public operator metadata: ${path}`);
    }
    const record = metadataRecord(metadata);
    if (metadataByOperator.has(record.operator_id)) {
      throw new Error(`duplicate operator metadata: ${record.operator_id}`);
    }
    metadataByOperator.set(record.operator_id, record);
  }
  if (metadataByOperator.size !== records.length) {
    throw new Error("public metadata operator count does not match the signer registry");
  }

  const signerIds = new Set();
  const signerPublicKeys = new Set();
  const nodeIds = new Set();
  const nodePublicKeys = new Set();
  const peerIds = new Set();
  const operatorIds = new Set();
  const reports = [];

  for (const record of records) {
    const operatorId = requiredString(record, "operator_id");
    const signerId = requiredString(record, "signer_id");
    const nodeId = requiredString(record, "node_id");
    const peerId = requiredString(record, "peer_id");
    const nodePublicKey = requiredString(record, "node_public_key_hex");
    const signerPublicKey = requiredString(record, "signer_public_key_hex");
    const operatorSignature = requiredString(record, "operator_signature");
    const weight = record.weight;
    const payload = canonicalJsonBytes({
      domain: "evechain/operator-metadata/v1",
      public_metadata_version: 1,
      operator_id: operatorId,
      node_id: nodeId,
      peer_id: peerId,
      signer_id: signerId,
      node_public_key_hex: nodePublicKey.toLowerCase(),
      signer_public_key_hex: signerPublicKey.toLowerCase(),
      weight
    });
    const metadata = metadataByOperator.get(operatorId);
    const metadataMatches = metadata &&
      JSON.stringify({
        operator_id: metadata.operator_id,
        node_id: metadata.node_id,
        peer_id: metadata.peer_id,
        signer_id: metadata.signer_id,
        node_public_key_hex: metadata.node_public_key_hex,
        signer_public_key_hex: metadata.signer_public_key_hex,
        operator_signature: metadata.operator_signature,
        weight: metadata.weight
      }) === JSON.stringify({
        operator_id: operatorId,
        node_id: nodeId,
        peer_id: peerId,
        signer_id: signerId,
        node_public_key_hex: nodePublicKey,
        signer_public_key_hex: signerPublicKey,
        operator_signature: operatorSignature,
        weight
      });
    if (!metadataMatches) {
      throw new Error(`public metadata mismatch for ${operatorId}`);
    }
    const signer = genesis.initial_signers.find(candidate => candidate.signer_id === signerId);
    const checks = {
      genesis_signer_identity_matches: Boolean(signer &&
        signer.node_id === nodeId &&
        signer.signer_pubkey_hex.toLowerCase() === signerPublicKey.toLowerCase() &&
        signer.weight === weight &&
        signer.active &&
        signer.joined_epoch === genesis.genesis_epoch),
      node_id_matches_node_public_key: safeDerivedNodeId(nodePublicKey) === nodeId,
      node_id_unique: unique(nodeIds, nodeId),
      node_public_key_unique: unique(nodePublicKeys, nodePublicKey.toLowerCase()),
      node_public_key_valid: validHexLength(nodePublicKey, 32),
      node_signer_public_keys_distinct: nodePublicKey.toLowerCase() !== signerPublicKey.toLowerCase(),
      operator_id_unique: unique(operatorIds, operatorId),
      operator_metadata_signature_valid: await verifyEd25519(
        nodePublicKey,
        operatorSignature,
        payload
      ),
      peer_id_matches_node_public_key: safeDerivedPeerId(nodePublicKey) === peerId,
      peer_id_unique: unique(peerIds, peerId),
      signer_id_matches_public_key: signerId === `signer_${signerPublicKey.slice(0, 16)}`,
      signer_id_unique: unique(signerIds, signerId),
      signer_public_key_matches_genesis: Boolean(signer &&
        signer.signer_pubkey_hex.toLowerCase() === signerPublicKey.toLowerCase()),
      signer_public_key_unique: unique(signerPublicKeys, signerPublicKey.toLowerCase())
    };
    const valid = Object.values(checks).every(value => value === true);
    reports.push({
      checks,
      node_configuration: "NOT_PROVIDED",
      node_id: nodeId,
      node_public_key_hex: nodePublicKey,
      operator_control: "NOT_ESTABLISHED",
      operator_id: operatorId,
      peer_id: peerId,
      signer_id: signerId,
      signer_process: "NOT_VERIFIED",
      signer_public_key_hex: signerPublicKey,
      signing_key_process_access: "NOT_VERIFIED",
      valid,
      weight
    });
  }

  return {
    genesis_commitment: trusted.commitment,
    independent_operator_control: "NOT_ESTABLISHED",
    infrastructure_independence: "NOT_VERIFIED",
    network_id: genesis.network_id,
    process_independence: "NOT_VERIFIED",
    profile: genesis.profile,
    quorum_threshold_bps: genesis.consensus_parameters.quorum_threshold_bps,
    signer_count: reports.length,
    signer_set_hash: trusted.signerSetHash,
    signers: reports,
    valid: reports.every(report => report.valid)
  };
}

function parseArgs(argv) {
  const args = {};
  for (let index = 0; index < argv.length; index += 1) {
    if (!argv[index].startsWith("--")) continue;
    const key = argv[index].slice(2);
    const value = argv[index + 1];
    if (value === undefined || value.startsWith("--")) {
      throw new Error(`missing value for --${key}`);
    }
    args[key] = value;
    index += 1;
  }
  return args;
}

export async function main(argv = process.argv.slice(2)) {
  const args = parseArgs(argv);
  const genesisPath = resolve(args["genesis-file"] || "networks/beta/genesis.json");
  const registryPath = resolve(args["operators-file"] || "networks/beta/genesis.operators.json");
  const genesis = readJson(genesisPath);
  const registry = readJson(registryPath);
  const audit = await auditBetaOperatorRegistry(genesis, registry);
  if (!audit.valid) throw new Error("Beta operator registry audit failed");

  const manifestPath = args["manifest-file"];
  let manifestVerification = null;
  if (manifestPath) {
    for (const key of [
      "manifest-hash",
      "manifest-sequence",
      "manifest-previous-hash"
    ]) {
      if (!Object.hasOwn(args, key)) {
        throw new Error(`missing independent manifest pin: --${key}`);
      }
    }
    const manifest = readJson(resolve(manifestPath));
    manifestVerification = await verifyNetworkManifestDocument(manifest, {
      hash: args["manifest-hash"],
      sequence: args["manifest-sequence"],
      previousManifestHash: args["manifest-previous-hash"]
    }, {
      nowMs: Date.now(),
      identity: {
        profile: genesis.profile,
        networkId: genesis.network_id,
        genesisCommitment: audit.genesis_commitment,
        protocolVersion: genesis.protocol_version,
        signerEpoch: genesis.genesis_epoch,
        quorumThresholdBps: genesis.consensus_parameters.quorum_threshold_bps,
        signerSetHash: audit.signer_set_hash,
        signers: genesis.initial_signers
      },
      trustedSigners: genesis.initial_signers
    });
  }

  const readiness = {
    genesis_valid: true,
    operator_registry_valid: true,
    manifest_status: manifestVerification ? "VERIFIED" : "NOT_PUBLISHED",
    ready: false,
    remaining_launch_requirements: [
      "publish a quorum-signed NetworkManifest",
      "verify independent RPC provider health and synchronization",
      "provide evidence of independent operator custody and infrastructure"
    ]
  };
  if (args["audit-output"]) {
    writeFileSync(args["audit-output"], `${JSON.stringify(audit, null, 2)}\n`);
  }
  if (args["readiness-output"]) {
    writeFileSync(args["readiness-output"], `${JSON.stringify(readiness, null, 2)}\n`);
  }
  if (!args["audit-output"] && !args["readiness-output"]) {
    process.stdout.write(`${JSON.stringify({ audit, readiness }, null, 2)}\n`);
  }
  return { audit, readiness };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(error => {
    console.error(error instanceof Error ? error.message : error);
    process.exitCode = 1;
  });
}
