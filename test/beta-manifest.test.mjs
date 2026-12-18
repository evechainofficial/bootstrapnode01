import test from "node:test";
import assert from "node:assert/strict";
import {
  BetaManifestVerificationError,
  blake3Hex,
  canonicalJsonBytes,
  computeTrustedSignerSetHash,
  TRUSTED_BETA_IDENTITY,
  verifyNetworkManifestDocument,
  verifyPinnedBetaManifest
} from "../lib/beta-manifest.mjs";
import {
  healthyProviderFetch,
  makeSignedManifestFixture
} from "./helpers/beta-manifest-fixture.mjs";

function refreshHash(fixture) {
  fixture.config.manifestHash = blake3Hex(canonicalJsonBytes(fixture.manifest));
}

async function assertVerificationCode(promise, code) {
  await assert.rejects(promise, error =>
    error instanceof BetaManifestVerificationError && error.code === code
  );
}

function verifyDocument(fixture, overrides = {}) {
  return verifyNetworkManifestDocument(fixture.manifest, {
    hash: fixture.config.manifestHash,
    sequence: fixture.config.manifestSequence,
    previousManifestHash: fixture.config.manifestPreviousHash,
    ...overrides
  }, {
    identity: fixture.identity,
    trustedSigners: fixture.identity.signers,
    nowMs: fixture.nowMs
  });
}

test("the Node trust anchors reproduce Core's committed four-signer set hash", () => {
  assert.equal(TRUSTED_BETA_IDENTITY.signers.length, 4);
  assert.equal(computeTrustedSignerSetHash(), TRUSTED_BETA_IDENTITY.signerSetHash);
});

test("canonical BLAKE3 serialization matches Core's NetworkManifest vector", () => {
  const manifest = {
    manifest_version: 2,
    profile: "BETA",
    network_id: "evechain-beta-1",
    genesis_commitment: "9fbca912d3d2447df92d852f49e67a6c00bf1eeb58531b4213c1388fc027d3e2",
    protocol_version: "vector-network/2.0.0",
    signer_epoch: 1,
    signer_set_hash: "722d0a22240af5ef72be78933bb2f301543cd1729b1b0e0664f8d08b9a7eb9a1",
    quorum_threshold_bps: 6667,
    sequence: 1,
    previous_manifest_hash: null,
    issued_at_ms: 1000,
    expires_at_ms: 86_401_000,
    rpc_endpoints: [
      {
        url: "https://rpc-a.evechain.org",
        operator_id: "provider-a",
        node_id: "rpc-node-a",
        peer_id: "12D3KooWFYyUtRTbWjUfBbvXRXSgtEep2siEyiAfVoqgkY1To9vt"
      },
      {
        url: "https://rpc-b.evechain.org",
        operator_id: "provider-b",
        node_id: "rpc-node-b",
        peer_id: "12D3KooWHhPDzoS2SyXL3QaQoWDL38DGX6dLSzrqsaYZRr7oFhpP"
      }
    ],
    bootstrap_peers: [
      "/dns4/seed-a.evechain.org/tcp/9000/p2p/12D3KooWFYyUtRTbWjUfBbvXRXSgtEep2siEyiAfVoqgkY1To9vt",
      "/dns4/seed-b.evechain.org/tcp/9000/p2p/12D3KooWHhPDzoS2SyXL3QaQoWDL38DGX6dLSzrqsaYZRr7oFhpP"
    ],
    signatures: []
  };
  assert.equal(
    blake3Hex(canonicalJsonBytes(manifest)),
    "29edefa2a7d4b237a35e7517b9f1f6db7b76b574fb0e23459799491892633f2e"
  );
});

test("verifies canonical NetworkManifest v2 BLAKE3, identity, Ed25519 quorum and endpoints", async () => {
  const fixture = makeSignedManifestFixture();
  const report = await verifyDocument(fixture);
  assert.equal(report.status, "VERIFIED");
  assert.equal(report.manifestHash, fixture.config.manifestHash);
  assert.equal(report.sequence, 1);
  assert.equal(report.signedWeight, 300);
  assert.equal(report.totalWeight, 400);
  assert.equal(report.rpcProviders.length, 2);
  assert.equal(report.bootstrapPeers.length, 2);
});

test("rejects insufficient, duplicate and invalid manifest signatures", async () => {
  const insufficient = makeSignedManifestFixture({ signerCount: 2 });
  await assertVerificationCode(verifyDocument(insufficient), "MANIFEST_QUORUM_MISSING");

  const duplicate = makeSignedManifestFixture();
  duplicate.manifest.signatures[1] = { ...duplicate.manifest.signatures[0] };
  refreshHash(duplicate);
  await assertVerificationCode(verifyDocument(duplicate), "MANIFEST_DUPLICATE_SIGNER");

  const invalid = makeSignedManifestFixture();
  invalid.manifest.signatures[0].signature = "00".repeat(64);
  refreshHash(invalid);
  await assertVerificationCode(verifyDocument(invalid), "MANIFEST_SIGNATURE_INVALID");
});

test("rejects altered identity, signer-set hash, expiry and sequence pins", async () => {
  const wrongGenesis = makeSignedManifestFixture();
  wrongGenesis.manifest.genesis_commitment = "0".repeat(64);
  await assertVerificationCode(verifyDocument(wrongGenesis), "MANIFEST_TRUST_IDENTITY_MISMATCH");

  const wrongNetwork = makeSignedManifestFixture();
  wrongNetwork.manifest.network_id = "another-network";
  await assertVerificationCode(verifyDocument(wrongNetwork), "MANIFEST_TRUST_IDENTITY_MISMATCH");

  const wrongSignerSet = makeSignedManifestFixture();
  wrongSignerSet.manifest.signer_set_hash = "0".repeat(64);
  await assertVerificationCode(verifyDocument(wrongSignerSet), "MANIFEST_TRUST_IDENTITY_MISMATCH");

  const wrongProtocol = makeSignedManifestFixture();
  wrongProtocol.manifest.protocol_version = "vector-network/1.0.0";
  await assertVerificationCode(verifyDocument(wrongProtocol), "MANIFEST_TRUST_IDENTITY_MISMATCH");

  const wrongEpoch = makeSignedManifestFixture();
  wrongEpoch.manifest.signer_epoch = 2;
  await assertVerificationCode(verifyDocument(wrongEpoch), "MANIFEST_TRUST_IDENTITY_MISMATCH");

  const wrongQuorum = makeSignedManifestFixture();
  wrongQuorum.manifest.quorum_threshold_bps = 6666;
  await assertVerificationCode(verifyDocument(wrongQuorum), "MANIFEST_TRUST_IDENTITY_MISMATCH");

  const expired = makeSignedManifestFixture();
  expired.manifest.expires_at_ms = expired.nowMs;
  await assertVerificationCode(verifyDocument(expired), "MANIFEST_SEQUENCE_OR_EXPIRY_INVALID");

  const wrongSequence = makeSignedManifestFixture();
  await assertVerificationCode(
    verifyDocument(wrongSequence, { sequence: "2" }),
    "MANIFEST_SEQUENCE_OR_EXPIRY_INVALID"
  );

  const rollback = makeSignedManifestFixture({ sequence: 2 });
  await assertVerificationCode(
    verifyDocument(rollback, { sequence: "1" }),
    "MANIFEST_SEQUENCE_OR_EXPIRY_INVALID"
  );

  const sequenceGap = makeSignedManifestFixture({ sequence: 3 });
  await assertVerificationCode(
    verifyDocument(sequenceGap, { sequence: "2" }),
    "MANIFEST_SEQUENCE_OR_EXPIRY_INVALID"
  );
});

test("rejects previous-manifest linkage, RPC URLs, duplicate providers and bootstrap peers", async () => {
  const sequenceOnePrevious = makeSignedManifestFixture();
  sequenceOnePrevious.manifest.previous_manifest_hash = "a".repeat(64);
  await assertVerificationCode(
    verifyDocument(sequenceOnePrevious),
    "MANIFEST_PREVIOUS_HASH_MISMATCH"
  );

  const previous = makeSignedManifestFixture({ sequence: 2 });
  await assertVerificationCode(
    verifyDocument(previous, { previousManifestHash: "b".repeat(64) }),
    "MANIFEST_PREVIOUS_HASH_MISMATCH"
  );

  const invalidUrl = makeSignedManifestFixture();
  invalidUrl.manifest.rpc_endpoints[0].url = "http://rpc-a.evechain.org";
  await assertVerificationCode(verifyDocument(invalidUrl), "MANIFEST_RPC_ENDPOINT_INVALID");

  const duplicateProvider = makeSignedManifestFixture();
  duplicateProvider.manifest.rpc_endpoints[1].operator_id =
    duplicateProvider.manifest.rpc_endpoints[0].operator_id;
  await assertVerificationCode(verifyDocument(duplicateProvider), "MANIFEST_RPC_PROVIDER_DUPLICATE");

  const invalidPeer = makeSignedManifestFixture();
  invalidPeer.manifest.bootstrap_peers[0] = "/dns4/localhost/tcp/9000/p2p/not-a-peer";
  await assertVerificationCode(verifyDocument(invalidPeer), "MANIFEST_BOOTSTRAP_PEER_INVALID");

  const placeholderProvider = makeSignedManifestFixture();
  placeholderProvider.manifest.rpc_endpoints[0].url = "https://rpc-a.example.org";
  await assertVerificationCode(
    verifyDocument(placeholderProvider),
    "MANIFEST_RPC_ENDPOINT_INVALID"
  );

  const placeholderBootstrap = makeSignedManifestFixture();
  placeholderBootstrap.manifest.bootstrap_peers[0] =
    placeholderBootstrap.manifest.bootstrap_peers[0].replace("seed-a.evechain.org", "seed-a.example.org");
  await assertVerificationCode(
    verifyDocument(placeholderBootstrap),
    "MANIFEST_BOOTSTRAP_PEER_INVALID"
  );

  const duplicateBootstrapIdentity = makeSignedManifestFixture();
  duplicateBootstrapIdentity.manifest.bootstrap_peers[1] =
    duplicateBootstrapIdentity.manifest.bootstrap_peers[1].replace(
      duplicateBootstrapIdentity.manifest.rpc_endpoints[1].peer_id,
      duplicateBootstrapIdentity.manifest.rpc_endpoints[0].peer_id
    );
  await assertVerificationCode(
    verifyDocument(duplicateBootstrapIdentity),
    "MANIFEST_BOOTSTRAP_PEER_INVALID"
  );

  const malformedEndpoint = makeSignedManifestFixture();
  malformedEndpoint.manifest.rpc_endpoints[0] = {
    url: "https://rpc-a.evechain.org",
    operator_id: "provider-a"
  };
  await assertVerificationCode(
    verifyDocument(malformedEndpoint),
    "MANIFEST_RPC_SHAPE_INVALID"
  );

  const malformedSignature = makeSignedManifestFixture();
  malformedSignature.manifest.signatures[0] = {
    signer_id: malformedSignature.manifest.signatures[0].signer_id
  };
  await assertVerificationCode(
    verifyDocument(malformedSignature),
    "MANIFEST_SIGNATURE_SHAPE_INVALID"
  );
});

test("rejects a manifest whose pinned BLAKE3 hash does not match", async () => {
  const fixture = makeSignedManifestFixture();
  await assertVerificationCode(
    verifyDocument(fixture, { hash: "0".repeat(64) }),
    "MANIFEST_HASH_MISMATCH"
  );
});

test("fails closed on manifest/provider outage and recovers after providers return healthy", async () => {
  const fixture = makeSignedManifestFixture();
  await assertVerificationCode(
    verifyPinnedBetaManifest(fixture.config, {
      fetchImpl: healthyProviderFetch(fixture.manifest, { outage: true }),
      nowMs: fixture.nowMs,
      identity: fixture.identity,
      trustedSigners: fixture.identity.signers
    }),
    "BETA_MANIFEST_FETCH_FAILED"
  );
  const result = await verifyPinnedBetaManifest(fixture.config, {
    fetchImpl: healthyProviderFetch(fixture.manifest),
    nowMs: fixture.nowMs,
    identity: fixture.identity,
    trustedSigners: fixture.identity.signers
  });
  assert.equal(result.status, "VERIFIED");
  assert.equal(result.providersSynchronized, true);
  assert.ok(result.providerHealth.every(provider => provider.ready && provider.connectedPeers > 0));
});

test("rejects reachable RPC providers that report a different Beta identity or height", async () => {
  const fixture = makeSignedManifestFixture();
  const fetchImpl = healthyProviderFetch(fixture.manifest);
  const mismatched = async input => {
    const url = new URL(input);
    if (url.hostname === "rpc-b.evechain.org" && url.pathname === "/v1/network/info") {
      return new Response(JSON.stringify({
        profile: "BETA",
        network_id: "another-network"
      }), { status: 200 });
    }
    return fetchImpl(input);
  };
  await assertVerificationCode(
    verifyPinnedBetaManifest(fixture.config, {
      fetchImpl: mismatched,
      nowMs: fixture.nowMs,
      identity: fixture.identity,
      trustedSigners: fixture.identity.signers
    }),
    "BETA_PROVIDER_IDENTITY_OR_SYNC_INVALID"
  );
});
