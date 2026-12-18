import { generateKeyPairSync, sign } from "node:crypto";
import {
  blake3Hex,
  canonicalJsonBytes,
  computeTrustedSignerSetHash,
  TRUSTED_BETA_IDENTITY
} from "../../lib/beta-manifest.mjs";

const peerIds = [
  "12D3KooWFYyUtRTbWjUfBbvXRXSgtEep2siEyiAfVoqgkY1To9vt",
  "12D3KooWHhPDzoS2SyXL3QaQoWDL38DGX6dLSzrqsaYZRr7oFhpP"
];

export function makeSignedManifestFixture({ signerCount = 3, sequence = 1 } = {}) {
  const keys = Array.from({ length: 4 }, () => {
    const pair = generateKeyPairSync("ed25519");
    const publicKeyHex = pair.publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("hex");
    return { publicKeyHex, privateKey: pair.privateKey };
  });
  const signers = keys.map((key, index) => ({
    signer_id: `test_signer_${index + 1}`,
    node_id: `test_node_${index + 1}`,
    signer_pubkey_hex: key.publicKeyHex,
    weight: 100,
    active: true,
    joined_epoch: 1
  }));
  const identity = {
    ...TRUSTED_BETA_IDENTITY,
    signers,
    signerSetHash: computeTrustedSignerSetHash(signers)
  };
  const nowMs = 1_900_000_000_000;
  const manifest = {
    manifest_version: 2,
    profile: identity.profile,
    network_id: identity.networkId,
    genesis_commitment: identity.genesisCommitment,
    protocol_version: identity.protocolVersion,
    signer_epoch: identity.signerEpoch,
    signer_set_hash: identity.signerSetHash,
    quorum_threshold_bps: identity.quorumThresholdBps,
    sequence,
    previous_manifest_hash: sequence === 1 ? null : "a".repeat(64),
    issued_at_ms: nowMs - 1000,
    expires_at_ms: nowMs + 86_400_000,
    rpc_endpoints: [
      {
        url: "https://rpc-a.evechain.org",
        operator_id: "provider-a",
        node_id: "provider-node-a",
        peer_id: peerIds[0]
      },
      {
        url: "https://rpc-b.evechain.org",
        operator_id: "provider-b",
        node_id: "provider-node-b",
        peer_id: peerIds[1]
      }
    ],
    bootstrap_peers: [
      `/dns4/seed-a.evechain.org/tcp/9000/p2p/${peerIds[0]}`,
      `/dns4/seed-b.evechain.org/tcp/9000/p2p/${peerIds[1]}`
    ],
    signatures: []
  };
  const payload = canonicalJsonBytes({
    domain: "evechain/network-manifest/v2",
    manifest: { ...manifest, signatures: [] }
  });
  manifest.signatures = keys.slice(0, signerCount).map((key, index) => ({
    signer_id: signers[index].signer_id,
    signature: sign(null, payload, key.privateKey).toString("hex")
  })).sort((left, right) => left.signer_id < right.signer_id ? -1 : 1);
  const manifestHash = blake3Hex(canonicalJsonBytes(manifest));
  const config = {
    manifestUrl: "https://artifacts.evechain.org/beta/network-manifest.json",
    manifestHash,
    manifestSequence: String(sequence),
    manifestPreviousHash: sequence === 1 ? "" : "a".repeat(64)
  };
  return { manifest, identity, config, nowMs };
}

export function healthyProviderFetch(manifest, { outage = false } = {}) {
  return async input => {
    const url = new URL(input);
    if (url.pathname === "/beta/network-manifest.json") {
      return new Response(JSON.stringify(manifest), {
        status: outage ? 503 : 200,
        headers: { "content-type": "application/json" }
      });
    }
    if (outage) return new Response("unavailable", { status: 503 });
    const endpoint = manifest.rpc_endpoints.find(candidate => candidate.url === url.origin);
    if (!endpoint) return new Response("not found", { status: 404 });
    const common = {
      node_id: endpoint.node_id,
      network_id: manifest.network_id,
      profile: manifest.profile,
      protocol_version: manifest.protocol_version,
      genesis_commitment: manifest.genesis_commitment,
      epoch: manifest.signer_epoch,
      quorum_threshold_bps: manifest.quorum_threshold_bps,
      signer_count: 4,
      peer_id: endpoint.peer_id,
      bootstrap_peers: manifest.bootstrap_peers
    };
    const body = url.pathname === "/readyz"
      ? { ready: true, network_id: common.network_id, node_id: common.node_id, height: 100, connected_peers: 2 }
      : common;
    return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
  };
}
