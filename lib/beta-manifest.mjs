import { blake3 } from "@noble/hashes/blake3.js";

export const TRUSTED_BETA_IDENTITY = Object.freeze({
  profile: "BETA",
  networkId: "evechain-beta-1",
  genesisCommitment: "9fbca912d3d2447df92d852f49e67a6c00bf1eeb58531b4213c1388fc027d3e2",
  protocolVersion: "vector-network/2.0.0",
  signerEpoch: 1,
  quorumThresholdBps: 6667,
  signerSetHash: "722d0a22240af5ef72be78933bb2f301543cd1729b1b0e0664f8d08b9a7eb9a1",
  signers: Object.freeze([
    Object.freeze({
      signer_id: "signer_6dc0efaf075c662c",
      node_id: "nod_739c99783884102321214b5a",
      signer_pubkey_hex: "6dc0efaf075c662c0599c0d602d49db5f31ee74fb92f05ecb5e5f64ab5c6a7fd",
      weight: 100,
      active: true,
      joined_epoch: 1
    }),
    Object.freeze({
      signer_id: "signer_280fea6271daf58f",
      node_id: "nod_798742fb3fba576c0605a3c5",
      signer_pubkey_hex: "280fea6271daf58fe0d1a9260d91e2f754b0026cb581a5ff1c4daf267821c1ab",
      weight: 100,
      active: true,
      joined_epoch: 1
    }),
    Object.freeze({
      signer_id: "signer_b79bacaa1de497d2",
      node_id: "nod_d847679e1532b52a4ecf0f89",
      signer_pubkey_hex: "b79bacaa1de497d2ce6ec145c58485cb3571f4c92ed2bb1fed25b2bb7cb11d60",
      weight: 100,
      active: true,
      joined_epoch: 1
    }),
    Object.freeze({
      signer_id: "signer_ff6162ac2693c473",
      node_id: "nod_92d7c2aa2ca893cd6c624bb2",
      signer_pubkey_hex: "ff6162ac2693c473c77bcb2a81abd85e6160634373dd347f74500db83cc28dbf",
      weight: 100,
      active: true,
      joined_epoch: 1
    })
  ])
});

const MANIFEST_FIELDS = Object.freeze([
  "manifest_version",
  "profile",
  "network_id",
  "genesis_commitment",
  "protocol_version",
  "signer_epoch",
  "signer_set_hash",
  "quorum_threshold_bps",
  "sequence",
  "previous_manifest_hash",
  "issued_at_ms",
  "expires_at_ms",
  "rpc_endpoints",
  "bootstrap_peers",
  "signatures"
]);
const ENDPOINT_FIELDS = Object.freeze(["url", "operator_id", "node_id", "peer_id"]);
const SIGNATURE_FIELDS = Object.freeze(["signer_id", "signature"]);
const MAX_MANIFEST_BYTES = 2 * 1024 * 1024;
const MAX_PROVIDER_RESPONSE_BYTES = 64 * 1024;

export class BetaManifestVerificationError extends Error {
  constructor(code) {
    super(code);
    this.name = "BetaManifestVerificationError";
    this.code = code;
  }
}

function sortedJsonValue(value) {
  if (Array.isArray(value)) return value.map(sortedJsonValue);
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.keys(value).sort().map(key => [key, sortedJsonValue(value[key])])
    );
  }
  return value;
}

export function canonicalJsonBytes(value) {
  return new TextEncoder().encode(JSON.stringify(sortedJsonValue(value)));
}

export function blake3Hex(bytes) {
  return Array.from(blake3(bytes), byte => byte.toString(16).padStart(2, "0")).join("");
}

export function computeTrustedSignerSetHash(signers = TRUSTED_BETA_IDENTITY.signers) {
  const sorted = [...signers].sort((a, b) =>
    a.signer_id < b.signer_id ? -1 : a.signer_id > b.signer_id ? 1 : 0
  );
  return blake3Hex(canonicalJsonBytes(sorted));
}

function requireExactKeys(value, expectedKeys, code) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new BetaManifestVerificationError(code);
  }
  const actual = Object.keys(value).sort();
  const expected = [...expectedKeys].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    throw new BetaManifestVerificationError(code);
  }
}

function isHex(value, length) {
  return typeof value === "string" && value.length === length && /^[a-f0-9]+$/i.test(value);
}

function validPublicDnsName(host) {
  const normalized = String(host || "").toLowerCase().replace(/\.$/, "");
  if (!normalized || normalized.length > 253 ||
      normalized === "localhost" ||
      [".localhost", ".local", ".internal", ".test", ".example", ".invalid"]
        .some(suffix => normalized.endsWith(suffix)) ||
      ["example.com", "example.net", "example.org"]
        .some(domain => normalized === domain || normalized.endsWith(`.${domain}`)) ||
      /^\d{1,3}(?:\.\d{1,3}){3}$/.test(normalized) ||
      normalized.includes(":")) return false;
  return normalized.split(".").every(label =>
    label.length > 0 && label.length <= 63 &&
    /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
  );
}

function parseBase58(value) {
  const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  if (typeof value !== "string" || value.length < 32 || value.length > 64) return null;
  let number = 0n;
  for (const character of value) {
    const digit = alphabet.indexOf(character);
    if (digit < 0) return null;
    number = number * 58n + BigInt(digit);
  }
  const bytes = [];
  while (number > 0n) {
    bytes.push(Number(number & 255n));
    number >>= 8n;
  }
  bytes.reverse();
  for (let index = 0; index < value.length && value[index] === "1"; index += 1) bytes.unshift(0);
  return Uint8Array.from(bytes);
}

function validPeerId(value) {
  const bytes = parseBase58(value);
  if (!bytes || bytes.length < 3) return false;
  let offset = 0;
  let code = 0;
  let shift = 0;
  while (offset < bytes.length && shift < 35) {
    const byte = bytes[offset++];
    code |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) break;
    shift += 7;
  }
  let length = 0;
  shift = 0;
  while (offset < bytes.length && shift < 35) {
    const byte = bytes[offset++];
    length |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) break;
    shift += 7;
  }
  return offset + length === bytes.length && ((code === 0 && length > 0) || (code === 0x12 && length === 32));
}

export function bootstrapPeerIdentity(peer) {
  if (typeof peer !== "string" || peer.length > 512 || /[\u0000-\u001f\u007f]/.test(peer)) return null;
  const match = peer.match(/^\/(dns4|ip4)\/([^/]+)\/tcp\/([1-9]\d{0,4})\/p2p\/([^/]+)$/);
  if (!match) return null;
  const [, protocol, host, portText, peerId] = match;
  const port = Number(portText);
  if (!Number.isInteger(port) || port > 65535 || !validPeerId(peerId)) return null;
  if (protocol === "dns4" && !validPublicDnsName(host)) return null;
  if (protocol === "ip4") {
    const octets = host.split(".").map(Number);
    if (octets.length !== 4 || octets.some(value => !Number.isInteger(value) || value < 0 || value > 255)) return null;
    const [a, b] = octets;
    if (a === 0 || a === 10 || a === 127 || a >= 224 ||
        (a === 169 && b === 254) ||
        (a === 172 && b >= 16 && b <= 31) ||
        (a === 192 && b === 168) ||
        (a === 192 && octets[2] === 0) ||
        (a === 192 && b === 0 && octets[2] === 2) ||
        (a === 198 && (b === 18 || b === 19 || b === 51)) ||
        (a === 203 && b === 0 && octets[2] === 113)) return null;
  }
  return peerId;
}

function validRpcUrl(value) {
  try {
    const url = new URL(value);
    return url.protocol === "https:" &&
      !url.username && !url.password && !url.search && !url.hash &&
      (url.pathname === "/" || url.pathname === "") &&
      validPublicDnsName(url.hostname);
  } catch {
    return false;
  }
}

function typedManifest(manifest) {
  requireExactKeys(manifest, MANIFEST_FIELDS, "MANIFEST_SHAPE_INVALID");
  if (!Array.isArray(manifest.rpc_endpoints) || !Array.isArray(manifest.bootstrap_peers) ||
      !Array.isArray(manifest.signatures)) {
    throw new BetaManifestVerificationError("MANIFEST_SHAPE_INVALID");
  }
  for (const endpoint of manifest.rpc_endpoints) {
    requireExactKeys(endpoint, ENDPOINT_FIELDS, "MANIFEST_RPC_SHAPE_INVALID");
  }
  for (const signature of manifest.signatures) {
    requireExactKeys(signature, SIGNATURE_FIELDS, "MANIFEST_SIGNATURE_SHAPE_INVALID");
  }
  return Object.fromEntries(MANIFEST_FIELDS.map(field => [field, manifest[field]]));
}

function hexBytes(value) {
  if (!isHex(value, value.length) || value.length % 2 !== 0) {
    throw new BetaManifestVerificationError("MANIFEST_SIGNATURE_ENCODING_INVALID");
  }
  return Uint8Array.from(value.match(/.{2}/g), byte => Number.parseInt(byte, 16));
}

async function verifyEd25519(publicKeyHex, signatureHex, payload) {
  try {
    const publicKey = await crypto.subtle.importKey(
      "raw",
      hexBytes(publicKeyHex),
      { name: "Ed25519" },
      false,
      ["verify"]
    );
    return await crypto.subtle.verify(
      { name: "Ed25519" },
      publicKey,
      hexBytes(signatureHex),
      payload
    );
  } catch {
    return false;
  }
}

function validateEndpointRecords(endpoints, bootstrapPeers) {
  if (!Array.isArray(endpoints) || endpoints.length < 2) {
    throw new BetaManifestVerificationError("MANIFEST_RPC_PROVIDER_COUNT_INVALID");
  }
  const urls = new Set();
  const nodes = new Set();
  const peers = new Set();
  const operators = new Set();
  for (const endpoint of endpoints) {
    if (!validRpcUrl(endpoint.url) ||
        [endpoint.operator_id, endpoint.node_id, endpoint.peer_id].some(value =>
          typeof value !== "string" || !value.trim() || value.trim() !== value || /[\u0000-\u001f\u007f]/.test(value)
        ) ||
        !validPeerId(endpoint.peer_id)) {
      throw new BetaManifestVerificationError("MANIFEST_RPC_ENDPOINT_INVALID");
    }
    const url = new URL(endpoint.url).origin.toLowerCase();
    if (urls.has(url) || nodes.has(endpoint.node_id) ||
        peers.has(endpoint.peer_id) || operators.has(endpoint.operator_id)) {
      throw new BetaManifestVerificationError("MANIFEST_RPC_PROVIDER_DUPLICATE");
    }
    urls.add(url);
    nodes.add(endpoint.node_id);
    peers.add(endpoint.peer_id);
    operators.add(endpoint.operator_id);
  }
  const bootstrapPeerIds = Array.isArray(bootstrapPeers)
    ? bootstrapPeers.map(bootstrapPeerIdentity)
    : [];
  if (!Array.isArray(bootstrapPeers) || bootstrapPeers.length < 2 ||
      bootstrapPeerIds.some(peerId => !peerId) ||
      new Set(bootstrapPeerIds).size !== bootstrapPeerIds.length) {
    throw new BetaManifestVerificationError("MANIFEST_BOOTSTRAP_PEER_INVALID");
  }
}

export async function verifyNetworkManifestDocument(
  input,
  pins,
  {
    nowMs = Date.now(),
    identity = TRUSTED_BETA_IDENTITY,
    trustedSigners = identity.signers
  } = {}
) {
  const manifest = typedManifest(input);
  const signerSetHash = computeTrustedSignerSetHash(trustedSigners);
  if (signerSetHash !== identity.signerSetHash ||
      manifest.manifest_version !== 2 ||
      manifest.profile !== identity.profile ||
      manifest.network_id !== identity.networkId ||
      manifest.genesis_commitment !== identity.genesisCommitment ||
      manifest.protocol_version !== identity.protocolVersion ||
      manifest.signer_epoch !== identity.signerEpoch ||
      manifest.signer_set_hash !== signerSetHash ||
      manifest.quorum_threshold_bps !== identity.quorumThresholdBps) {
    throw new BetaManifestVerificationError("MANIFEST_TRUST_IDENTITY_MISMATCH");
  }
  if (!Number.isSafeInteger(manifest.sequence) || manifest.sequence < 1 ||
      String(manifest.sequence) !== String(pins.sequence) ||
      !Number.isSafeInteger(manifest.issued_at_ms) || manifest.issued_at_ms > nowMs ||
      !Number.isSafeInteger(manifest.expires_at_ms) || manifest.expires_at_ms <= nowMs ||
      manifest.expires_at_ms <= manifest.issued_at_ms ||
      manifest.expires_at_ms - manifest.issued_at_ms > 31 * 24 * 60 * 60 * 1000) {
    throw new BetaManifestVerificationError("MANIFEST_SEQUENCE_OR_EXPIRY_INVALID");
  }
  if (manifest.sequence === 1) {
    if (manifest.previous_manifest_hash !== null ||
        (pins.previousManifestHash && pins.previousManifestHash !== "")) {
      throw new BetaManifestVerificationError("MANIFEST_PREVIOUS_HASH_MISMATCH");
    }
  } else if (!isHex(manifest.previous_manifest_hash, 64) ||
      !isHex(pins.previousManifestHash, 64) ||
      manifest.previous_manifest_hash.toLowerCase() !== pins.previousManifestHash.toLowerCase()) {
    throw new BetaManifestVerificationError("MANIFEST_PREVIOUS_HASH_MISMATCH");
  }
  validateEndpointRecords(manifest.rpc_endpoints, manifest.bootstrap_peers);

  const manifestHash = blake3Hex(canonicalJsonBytes(manifest));
  if (!isHex(pins.hash, 64) || manifestHash !== pins.hash.toLowerCase()) {
    throw new BetaManifestVerificationError("MANIFEST_HASH_MISMATCH");
  }

  const unsigned = { ...manifest, signatures: [] };
  const payload = canonicalJsonBytes({
    domain: "evechain/network-manifest/v2",
    manifest: unsigned
  });
  const activeSigners = trustedSigners.filter(signer => signer.active);
  const signerById = new Map(activeSigners.map(signer => [signer.signer_id, signer]));
  const seen = new Set();
  let signedWeight = 0;
  for (const signature of manifest.signatures) {
    if (typeof signature.signer_id !== "string" || seen.has(signature.signer_id)) {
      throw new BetaManifestVerificationError("MANIFEST_DUPLICATE_SIGNER");
    }
    seen.add(signature.signer_id);
    const signer = signerById.get(signature.signer_id);
    if (!signer || !isHex(signature.signature, 128) ||
        !(await verifyEd25519(signer.signer_pubkey_hex, signature.signature, payload))) {
      throw new BetaManifestVerificationError("MANIFEST_SIGNATURE_INVALID");
    }
    signedWeight += signer.weight;
  }
  const totalWeight = activeSigners.reduce((sum, signer) => sum + signer.weight, 0);
  if (totalWeight <= 0 ||
      signedWeight * 10_000 < totalWeight * manifest.quorum_threshold_bps) {
    throw new BetaManifestVerificationError("MANIFEST_QUORUM_MISSING");
  }
  return {
    status: "VERIFIED",
    manifestHash,
    sequence: manifest.sequence,
    signedWeight,
    totalWeight,
    quorumThresholdBps: manifest.quorum_threshold_bps,
    signerIds: [...seen].sort(),
    rpcProviders: manifest.rpc_endpoints.map(endpoint => ({
      operatorId: endpoint.operator_id,
      nodeId: endpoint.node_id,
      peerId: endpoint.peer_id
    })),
    bootstrapPeers: manifest.bootstrap_peers,
    expiresAtMs: manifest.expires_at_ms
  };
}

async function readBoundedBody(response, maximumBytes) {
  const reader = response.body?.getReader();
  if (!reader) throw new BetaManifestVerificationError("MANIFEST_RESPONSE_EMPTY");
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maximumBytes) {
      await reader.cancel();
      throw new BetaManifestVerificationError("MANIFEST_RESPONSE_TOO_LARGE");
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

async function fetchJson(fetchImpl, url, maximumBytes) {
  let response;
  try {
    response = await fetchImpl(url, {
      method: "GET",
      redirect: "error",
      cache: "no-store",
      signal: AbortSignal.timeout(10_000)
    });
  } catch {
    throw new BetaManifestVerificationError("BETA_PROVIDER_UNREACHABLE");
  }
  if (!response.ok) throw new BetaManifestVerificationError("BETA_PROVIDER_UNHEALTHY");
  const length = Number(response.headers.get("content-length"));
  if (Number.isFinite(length) && length > maximumBytes) {
    throw new BetaManifestVerificationError("BETA_PROVIDER_RESPONSE_TOO_LARGE");
  }
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(
      await readBoundedBody(response, maximumBytes)
    ));
  } catch (error) {
    if (error instanceof BetaManifestVerificationError) throw error;
    throw new BetaManifestVerificationError("BETA_PROVIDER_RESPONSE_INVALID");
  }
}

async function verifyProviderHealth(endpoint, manifest, fetchImpl, identity) {
  const base = endpoint.url.replace(/\/$/, "");
  const [ready, info] = await Promise.all([
    fetchJson(fetchImpl, `${base}/readyz`, MAX_PROVIDER_RESPONSE_BYTES),
    fetchJson(fetchImpl, `${base}/v1/network/info`, MAX_PROVIDER_RESPONSE_BYTES)
  ]);
  if (ready.ready !== true || ready.network_id !== identity.networkId ||
      !Number.isSafeInteger(ready.height) || ready.height < 1 ||
      !Number.isSafeInteger(ready.connected_peers) || ready.connected_peers < 1 ||
      ready.node_id !== endpoint.node_id ||
      info.profile !== identity.profile ||
      info.network_id !== identity.networkId ||
      info.genesis_commitment !== identity.genesisCommitment ||
      info.protocol_version !== identity.protocolVersion ||
      info.epoch !== identity.signerEpoch ||
      info.quorum_threshold_bps !== identity.quorumThresholdBps ||
      info.signer_count !== identity.signers.length ||
      info.node_id !== endpoint.node_id || info.peer_id !== endpoint.peer_id ||
      !Array.isArray(info.bootstrap_peers) ||
      info.bootstrap_peers.length !== manifest.bootstrap_peers.length ||
      info.bootstrap_peers.some((peer, index) => peer !== manifest.bootstrap_peers[index])) {
    throw new BetaManifestVerificationError("BETA_PROVIDER_IDENTITY_OR_SYNC_INVALID");
  }
  return {
    operatorId: endpoint.operator_id,
    nodeId: endpoint.node_id,
    peerId: endpoint.peer_id,
    ready: true,
    height: ready.height,
    connectedPeers: ready.connected_peers
  };
}

export async function verifyPinnedBetaManifest(
  config,
  {
    fetchImpl = globalThis.fetch,
    nowMs = Date.now(),
    identity = TRUSTED_BETA_IDENTITY,
    trustedSigners = identity.signers
  } = {}
) {
  if (typeof fetchImpl !== "function") {
    throw new BetaManifestVerificationError("BETA_MANIFEST_FETCH_UNAVAILABLE");
  }
  let response;
  try {
    response = await fetchImpl(config.manifestUrl, {
      method: "GET",
      redirect: "error",
      cache: "no-store",
      signal: AbortSignal.timeout(10_000)
    });
  } catch {
    throw new BetaManifestVerificationError("BETA_MANIFEST_FETCH_FAILED");
  }
  if (!response.ok) throw new BetaManifestVerificationError("BETA_MANIFEST_FETCH_FAILED");
  const contentLength = Number(response.headers.get("content-length"));
  if (Number.isFinite(contentLength) && contentLength > MAX_MANIFEST_BYTES) {
    throw new BetaManifestVerificationError("BETA_MANIFEST_TOO_LARGE");
  }
  let manifest;
  try {
    manifest = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(
      await readBoundedBody(response, MAX_MANIFEST_BYTES)
    ));
  } catch (error) {
    if (error instanceof BetaManifestVerificationError) throw error;
    throw new BetaManifestVerificationError("BETA_MANIFEST_INVALID_JSON");
  }

  const verification = await verifyNetworkManifestDocument(manifest, {
    hash: config.manifestHash,
    sequence: config.manifestSequence,
    previousManifestHash: config.manifestPreviousHash
  }, { nowMs, identity, trustedSigners });
  const providerHealth = await Promise.all(
    manifest.rpc_endpoints.map(endpoint =>
      verifyProviderHealth(endpoint, manifest, fetchImpl, identity)
    )
  );
  const heights = providerHealth.map(provider => provider.height);
  if (Math.max(...heights) - Math.min(...heights) > 1) {
    throw new BetaManifestVerificationError("BETA_RPC_PROVIDER_SYNC_MISMATCH");
  }
  return { ...verification, providerHealth, providersSynchronized: true };
}
