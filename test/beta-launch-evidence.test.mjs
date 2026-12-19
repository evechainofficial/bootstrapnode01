import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import {
  canonicalActivationAuthorizationBytes,
  canonicalAttestationBytes,
  canonicalCertificateDigest,
  canonicalExternalConfirmationBytes,
  canonicalProviderInfrastructureBytes,
  computeConsensusParametersHash,
  verifyActivationAuthorization,
  verifyConsensusCertificate,
  verifyExternalActivationConfirmation,
  verifyOperatorIndependenceAttestations
} from "../lib/beta-launch-evidence.mjs";
import {
  canonicalJsonBytes,
  computeTrustedSignerSetHash
} from "../lib/beta-manifest.mjs";

function makeKeys(count) {
  return Array.from({ length: count }, () => {
    const pair = generateKeyPairSync("ed25519");
    const publicKeyHex = pair.publicKey.export({
      type: "spki",
      format: "der"
    }).subarray(-32).toString("hex");
    return { ...pair, publicKeyHex };
  });
}

function signedCertificate() {
  const keys = makeKeys(4);
  const genesis = {
    network_id: "evechain-beta-1",
    protocol_version: "vector-network/2.0.0",
    genesis_commitment: "9f".repeat(32),
    genesis_epoch: 1,
    consensus_parameters: {
      consensus_algorithm_version: 1,
      signer_fault_assumption: "BFT_ONE_THIRD_F",
      initial_region_auth_ratio_bps: 0,
      quorum_threshold_bps: 6667
    },
    initial_signers: keys.map((key, index) => ({
      signer_id: `signer_${index + 1}`,
      node_id: `node_${index + 1}`,
      signer_pubkey_hex: key.publicKeyHex,
      weight: 100,
      active: true,
      joined_epoch: 1
    }))
  };
  const trustedGenesis = {
    commitment: genesis.genesis_commitment,
    signerSetHash: computeTrustedSignerSetHash(genesis.initial_signers)
  };
  const proposalDigest = "ab".repeat(32);
  const base = {
    proposal_id: `prop_10_${proposalDigest}`,
    proposal_digest: proposalDigest,
    network_id: genesis.network_id,
    genesis_commitment: genesis.genesis_commitment,
    protocol_version: genesis.protocol_version,
    height: 10,
    round: 2,
    epoch: 1,
    signer_set_hash: trustedGenesis.signerSetHash,
    consensus_parameters_hash: computeConsensusParametersHash(genesis),
    parent_commitment: "de".repeat(32),
    pre_state_root: "ef".repeat(32),
    post_state_root: "12".repeat(32),
    operation_scope: "ledger",
    support_phase: "COMMIT"
  };
  const supports = keys.map((key, index) => {
    const support = {
      ...base,
      approve: true,
      timestamp_ms: 1_900_000_000_000 + index,
      signer_id: genesis.initial_signers[index].signer_id,
      signer_pubkey_hex: key.publicKeyHex,
      signature: ""
    };
    const signingBytes = canonicalJsonBytes({
      approve: support.approve,
      consensus_parameters_hash: support.consensus_parameters_hash,
      domain: "vnetwork/consensus-support/v1",
      epoch: support.epoch,
      genesis_commitment: support.genesis_commitment,
      height: support.height,
      network_id: support.network_id,
      operation_scope: support.operation_scope,
      parent_commitment: support.parent_commitment,
      post_state_root: support.post_state_root,
      pre_state_root: support.pre_state_root,
      proposal_digest: support.proposal_digest,
      proposal_id: support.proposal_id,
      protocol_version: support.protocol_version,
      round: support.round,
      timestamp_ms: support.timestamp_ms,
      signer_id: support.signer_id,
      signer_pubkey_hex: support.signer_pubkey_hex,
      signer_set_hash: support.signer_set_hash,
      support_phase: support.support_phase
    });
    support.signature = sign(null, signingBytes, key.privateKey).toString("hex");
    return support;
  });
  const certificate = {
    certificate_id: "",
    ...base,
    ordered_event_ids: ["event_10"],
    event_hashes: ["34".repeat(32)],
    total_weight: 400,
    approving_weight: 400,
    quorum_threshold_bps: 6667,
    supports,
    finalized_at_ms: 1_900_000_000_100
  };
  const digest = canonicalCertificateDigest(certificate);
  certificate.certificate_id = `qc_${certificate.height}_${digest.slice(0, 32)}`;
  return { certificate, genesis, trustedGenesis };
}

test("Core-format certificate evidence verifies every signer signature and quorum", () => {
  const { certificate, genesis, trustedGenesis } = signedCertificate();
  const verified = verifyConsensusCertificate(certificate, {
    genesis,
    trustedGenesis,
    committedHeight: 10,
    committedStateRoot: certificate.post_state_root
  });
  assert.equal(verified.certificate_id, certificate.certificate_id);
  assert.equal(verified.verified_weight, 400);
  assert.equal(verified.verified_signers.length, 4);
});

test("a valid three-signer certificate proves weighted quorum without requiring four signatures", () => {
  const { certificate, genesis, trustedGenesis } = signedCertificate();
  certificate.supports = certificate.supports.slice(0, 3);
  certificate.approving_weight = 300;
  const digest = canonicalCertificateDigest(certificate);
  certificate.certificate_id = `qc_${certificate.height}_${digest.slice(0, 32)}`;
  const verified = verifyConsensusCertificate(certificate, {
    genesis,
    trustedGenesis,
    committedHeight: 10,
    committedStateRoot: certificate.post_state_root
  });
  assert.equal(verified.verified_weight, 300);
  assert.equal(verified.verified_signers.length, 3);
});

test("certificate counts and invalid signatures cannot substitute for verified quorum evidence", () => {
  const { certificate, genesis, trustedGenesis } = signedCertificate();
  certificate.supports[0].signature = "00".repeat(64);
  assert.throws(() => verifyConsensusCertificate(certificate, {
    genesis,
    trustedGenesis,
    committedHeight: 10,
    committedStateRoot: certificate.post_state_root
  }), /signature is invalid/);
});

test("operator independence evidence requires signed, distinct infrastructure attestations", () => {
  const keys = makeKeys(8);
  const peerIds = [
    "12D3KooWFYyUtRTbWjUfBbvXRXSgtEep2siEyiAfVoqgkY1To9vt",
    "12D3KooWHhPDzoS2SyXL3QaQoWDL38DGX6dLSzrqsaYZRr7oFhpP",
    "12D3KooWBWn6KaBHkffSAHWDjZbxFFEcCqAYyQBNcdA7Kd1BmHF7",
    "12D3KooWAmD2PdhKw1Qz293isv8hSQ9BMv3Ho5SkJygHvkBcrShA"
  ];
  const operators = keys.slice(0, 4).map((key, index) => ({
    operator_id: `operator_${index + 1}`,
    signer_id: `signer_${index + 1}`,
    node_id: `node_${index + 1}`,
    peer_id: peerIds[index],
    node_public_key_hex: key.publicKeyHex
  }));
  const registry = { operators };
  const providerKeys = keys.slice(4).map((key, index) => ({
    key_id: `provider_key_${index + 1}`,
    public_key_hex: key.publicKeyHex
  }));
  const nowMs = 1_900_000_000_000;
  const attestations = operators.map((operator, index) => {
    const infrastructure = {
      provider_key_id: providerKeys[index].key_id,
      resource_id: `resource_${index + 1}`,
      host_id: `host_${index + 1}`,
      fault_domain_id: `failure-domain_${index + 1}`,
      provider_account_id: `provider-account_${index + 1}`,
      region: `region_${index + 1}`,
      issued_at_ms: nowMs - 1000,
      signature: ""
    };
    infrastructure.signature = sign(
      null,
      canonicalProviderInfrastructureBytes(infrastructure),
      keys[index + 4].privateKey
    ).toString("hex");
    const attestation = {
      operator_id: operator.operator_id,
      signer_id: operator.signer_id,
      node_id: operator.node_id,
      peer_id: operator.peer_id,
      public_p2p_address: `/dns4/signer-${index + 1}.ops.evechain.org/tcp/9000/p2p/${operator.peer_id}`,
      host_id: `host_${index + 1}`,
      fault_domain_id: `failure-domain_${index + 1}`,
      provider_account_id: `provider-account_${index + 1}`,
      region: `region_${index + 1}`,
      key_custody_method: "hardware-security-module",
      infrastructure,
      issued_at_ms: nowMs - 1000,
      signature: ""
    };
    attestation.signature = sign(
      null,
      canonicalAttestationBytes(attestation),
      keys[index].privateKey
    ).toString("hex");
    return attestation;
  });
  assert.equal(
    verifyOperatorIndependenceAttestations(
      { version: 1, attestations },
      registry,
      { nowMs, providerKeys }
    ).length,
    4
  );
  attestations[3].fault_domain_id = attestations[0].fault_domain_id;
  assert.throws(() => verifyOperatorIndependenceAttestations(
    { version: 1, attestations },
    registry,
    { nowMs, providerKeys }
  ), /shares fault_domain_id/);
});

test("unchecked independence booleans are not operator attestations", () => {
  const registry = { operators: [] };
  assert.throws(() => verifyOperatorIndependenceAttestations({
    operators: Array.from({ length: 4 }, () => ({
      operator_control: true,
      infrastructure_independence: true,
      key_custody: true,
      process_independence: true
    }))
  }, registry), /signed operator attestations are missing/);
});

test("activation requires all canonical signer approvals and a pinned external verifier", () => {
  const keys = makeKeys(4);
  const genesis = {
    network_id: "evechain-beta-1",
    initial_signers: keys.map((key, index) => ({
      signer_id: `signer_${index + 1}`,
      signer_pubkey_hex: key.publicKeyHex
    }))
  };
  const manifestHash = "ab".repeat(32);
  const nowMs = 1_900_000_000_000;
  const authorization = {
    version: 1,
    network_id: genesis.network_id,
    genesis_commitment: "9f".repeat(32),
    manifest_hash: manifestHash,
    manifest_sequence: 1,
    previous_manifest_hash: null,
    authorized_at_ms: nowMs - 1000,
    decision: "ACTIVATE",
    signatures: []
  };
  authorization.signatures = keys.map((key, index) => {
    const unsigned = { ...authorization, signatures: [] };
    const signature = sign(
      null,
      canonicalActivationAuthorizationBytes(unsigned),
      key.privateKey
    ).toString("hex");
    return { signer_id: genesis.initial_signers[index].signer_id, signature };
  });
  assert.equal(verifyActivationAuthorization(authorization, {
    genesis,
    genesisCommitment: authorization.genesis_commitment,
    manifestHash,
    manifestSequence: 1,
    previousManifestHash: null,
    nowMs
  }).signers.length, 4);
  assert.throws(() => verifyActivationAuthorization({
    ...authorization,
    signatures: authorization.signatures.slice(0, 3)
  }, {
    genesis,
    genesisCommitment: authorization.genesis_commitment,
    manifestHash,
    manifestSequence: 1,
    previousManifestHash: null,
    nowMs
  }), /requires all four/);

  const verifier = makeKeys(1)[0];
  const confirmation = {
    version: 1,
    verifier_id: "independent-monitor",
    network_id: genesis.network_id,
    genesis_commitment: authorization.genesis_commitment,
    manifest_hash: manifestHash,
    manifest_sequence: 1,
    committed_height: 10,
    latest_certificate_id: "qc_10_" + "cd".repeat(16),
    verified_at_ms: nowMs - 500,
    result: "ACTIVE AND VERIFIED",
    signature: ""
  };
  confirmation.signature = sign(
    null,
    canonicalExternalConfirmationBytes(confirmation),
    verifier.privateKey
  ).toString("hex");
  assert.equal(verifyExternalActivationConfirmation(confirmation, {
    publicKeyHex: verifier.publicKeyHex,
    genesis,
    genesisCommitment: authorization.genesis_commitment,
    manifestHash,
    manifestSequence: 1,
    committedHeight: 10,
    latestCertificateId: confirmation.latest_certificate_id,
    nowMs
  }).verifier_id, "independent-monitor");
  assert.throws(() => verifyExternalActivationConfirmation(confirmation, {
    publicKeyHex: makeKeys(1)[0].publicKeyHex,
    genesis,
    genesisCommitment: authorization.genesis_commitment,
    manifestHash,
    manifestSequence: 1,
    committedHeight: 10,
    latestCertificateId: confirmation.latest_certificate_id,
    nowMs
  }), /signature is invalid/);
});
