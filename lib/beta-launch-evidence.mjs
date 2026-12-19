import { createPublicKey, verify as verifySignature } from "node:crypto";
import {
  bootstrapPeerIdentity,
  blake3Hex,
  canonicalJsonBytes
} from "./beta-manifest.mjs";

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const SUPPORT_DOMAIN = "vnetwork/consensus-support/v1";
const CERTIFICATE_DOMAIN = "vnetwork/quorum-certificate/v1";
const CONSENSUS_PARAMETERS_DOMAIN = "vnetwork/consensus-params/v1";
const ATTESTATION_DOMAIN = "evechain/beta-infrastructure-attestation/v1";
const PROVIDER_INFRASTRUCTURE_DOMAIN = "evechain/beta-provider-infrastructure-attestation/v1";
const ACTIVATION_AUTHORIZATION_DOMAIN = "evechain/beta-activation-authorization/v1";
const EXTERNAL_CONFIRMATION_DOMAIN = "evechain/beta-external-activation-confirmation/v1";
const MAX_ATTESTATION_AGE_MS = 90 * 24 * 60 * 60 * 1000;

export function publicP2pHost(address, expectedPeerId) {
  const match = typeof address === "string"
    ? address.match(/^\/(?:dns4|ip4)\/([^/]+)\/tcp\/[1-9]\d{0,4}(?:\/p2p\/[^/]+)?$/)
    : null;
  const parsedPeerId = match?.[0].includes("/p2p/")
    ? bootstrapPeerIdentity(address)
    : null;
  return match && (match[0].includes("/p2p/")
    ? parsedPeerId !== null && (!expectedPeerId || parsedPeerId === expectedPeerId)
    : true)
    ? match[1]
    : null;
}

function requireEvidence(condition, message) {
  if (!condition) throw new Error(message);
}

function requireExactKeys(value, expectedKeys, label) {
  requireEvidence(value && typeof value === "object" && !Array.isArray(value),
    `${label} is malformed`);
  const actual = Object.keys(value).sort();
  const expected = [...expectedKeys].sort();
  requireEvidence(actual.length === expected.length &&
      actual.every((key, index) => key === expected[index]),
    `${label} has an unexpected document shape`);
}

function validHex(value, length) {
  return typeof value === "string" &&
    value.length === length &&
    /^[a-f\d]+$/i.test(value);
}

function publicKeyFromHex(publicKeyHex) {
  requireEvidence(validHex(publicKeyHex, 64), "invalid Ed25519 public key");
  return createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(publicKeyHex, "hex")]),
    format: "der",
    type: "spki"
  });
}

function verifyEd25519(publicKeyHex, message, signatureHex) {
  requireEvidence(validHex(signatureHex, 128), "invalid Ed25519 signature encoding");
  return verifySignature(
    null,
    Buffer.from(message),
    publicKeyFromHex(publicKeyHex),
    Buffer.from(signatureHex, "hex")
  );
}

function certificateDigest(certificate) {
  const supportSignatures = certificate.supports.map(support => [
    support.signer_id,
    support.signer_pubkey_hex.toLowerCase(),
    support.signature
  ]).sort(([leftId, leftKey], [rightId, rightKey]) =>
    leftId < rightId ? -1 : leftId > rightId ? 1 :
      leftKey < rightKey ? -1 : leftKey > rightKey ? 1 : 0
  );
  const payload = {
    approving_weight: certificate.approving_weight,
    consensus_parameters_hash: certificate.consensus_parameters_hash,
    domain: CERTIFICATE_DOMAIN,
    epoch: certificate.epoch,
    event_hashes: certificate.event_hashes,
    finalized_at_ms: certificate.finalized_at_ms,
    genesis_commitment: certificate.genesis_commitment,
    height: certificate.height,
    network_id: certificate.network_id,
    operation_scope: certificate.operation_scope,
    ordered_event_ids: certificate.ordered_event_ids,
    parent_commitment: certificate.parent_commitment,
    post_state_root: certificate.post_state_root,
    pre_state_root: certificate.pre_state_root,
    proposal_digest: certificate.proposal_digest,
    proposal_id: certificate.proposal_id,
    protocol_version: certificate.protocol_version,
    quorum_threshold_bps: certificate.quorum_threshold_bps,
    round: certificate.round,
    total_weight: certificate.total_weight,
    signer_set_hash: certificate.signer_set_hash,
    support_phase: certificate.support_phase,
    support_signatures: supportSignatures
  };
  return blake3Hex(canonicalJsonBytes(payload));
}

function supportSigningBytes(support) {
  return canonicalJsonBytes({
    approve: support.approve,
    consensus_parameters_hash: support.consensus_parameters_hash,
    domain: SUPPORT_DOMAIN,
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
}

export function verifyConsensusCertificate(certificate, {
  genesis,
  trustedGenesis,
  committedHeight,
  committedStateRoot
}) {
  requireEvidence(certificate && typeof certificate === "object", "certificate is missing");
  requireEvidence(Number.isSafeInteger(certificate.height) && certificate.height > 0,
    "certificate height is not a nonzero committed height");
  requireEvidence(certificate.height === committedHeight,
    "latest quorum certificate height does not match the committed network height");
  requireEvidence(certificate.post_state_root === committedStateRoot,
    "latest quorum certificate state root does not match committed network state");
  requireEvidence(
    certificate.network_id === genesis.network_id &&
    certificate.genesis_commitment === trustedGenesis.commitment &&
      certificate.protocol_version === genesis.protocol_version &&
      certificate.epoch === genesis.genesis_epoch &&
    certificate.signer_set_hash === trustedGenesis.signerSetHash &&
    certificate.consensus_parameters_hash === computeConsensusParametersHash(genesis) &&
      certificate.quorum_threshold_bps === genesis.consensus_parameters.quorum_threshold_bps,
    "certificate is not bound to the canonical Beta identity and signer set"
  );
  requireEvidence(certificate.support_phase === "COMMIT",
    "certificate is not a committed proposal certificate");
  requireEvidence(validHex(certificate.proposal_digest, 64) &&
      certificate.proposal_id === `prop_${certificate.height}_${certificate.proposal_digest}`,
    "certificate proposal binding is invalid");
  requireEvidence(Array.isArray(certificate.supports) &&
      Array.isArray(certificate.event_hashes) &&
      Array.isArray(certificate.ordered_event_ids) &&
      certificate.event_hashes.length === certificate.ordered_event_ids.length,
    "certificate event commitment data is incomplete");
  requireEvidence(
    certificate.total_weight === 400 &&
      certificate.quorum_threshold_bps === 6667 &&
      certificate.supports.length >= 3,
    "certificate does not contain enough canonical signer supports"
  );

  const expectedSigners = new Map(genesis.initial_signers.map(signer => [
    signer.signer_id,
    signer
  ]));
  const seenSigners = new Set();
  const seenKeys = new Set();
  let verifiedWeight = 0;
  for (const support of certificate.supports) {
    const expected = expectedSigners.get(support.signer_id);
    requireEvidence(expected && !seenSigners.has(support.signer_id),
      "certificate has an unknown or duplicate signer");
    seenSigners.add(support.signer_id);
    requireEvidence(support.approve === true &&
        support.signer_pubkey_hex.toLowerCase() === expected.signer_pubkey_hex.toLowerCase() &&
        !seenKeys.has(support.signer_pubkey_hex.toLowerCase()),
      "certificate support does not match a unique canonical signer");
    seenKeys.add(support.signer_pubkey_hex.toLowerCase());
    for (const field of [
      "proposal_id", "proposal_digest", "network_id", "genesis_commitment",
      "protocol_version", "height", "round", "epoch", "signer_set_hash",
      "consensus_parameters_hash", "parent_commitment", "pre_state_root",
      "post_state_root", "operation_scope", "support_phase"
    ]) {
      requireEvidence(support[field] === certificate[field],
        `certificate support ${field} does not match its proposal`);
    }
    requireEvidence(verifyEd25519(
      expected.signer_pubkey_hex,
      supportSigningBytes(support),
      support.signature
    ), `certificate support signature is invalid for ${support.signer_id}`);
    verifiedWeight += expected.weight;
  }

  requireEvidence(verifiedWeight === certificate.approving_weight &&
      verifiedWeight * 10_000 >= certificate.total_weight * certificate.quorum_threshold_bps,
    "certificate signatures do not prove the configured weighted quorum");
  const digest = certificateDigest(certificate);
  requireEvidence(certificate.certificate_id === `qc_${certificate.height}_${digest.slice(0, 32)}`,
    "certificate ID does not match the canonical Core certificate digest");
  return {
    certificate_id: certificate.certificate_id,
    height: certificate.height,
    proposal_id: certificate.proposal_id,
    verified_signers: [...seenSigners].sort(),
    verified_weight: verifiedWeight,
    total_weight: certificate.total_weight
  };
}

export function verifyOperatorIndependenceAttestations(evidence, registry, {
  providerKeys = [],
  nowMs = Date.now()
} = {}) {
  requireEvidence(evidence?.version === 1 && Array.isArray(evidence.attestations),
    "signed operator attestations are missing");
  requireEvidence(evidence.attestations.length === 4,
    "exactly four signed operator attestations are required");
  requireEvidence(Array.isArray(providerKeys) && providerKeys.length === 4,
    "four separately pinned infrastructure-provider trust keys are required");
  providerKeys.forEach(key =>
    requireExactKeys(key, ["key_id", "public_key_hex"], "infrastructure-provider trust key")
  );
  requireEvidence(new Set(providerKeys.map(key => key.key_id)).size === 4,
    "infrastructure-provider trust keys must have distinct IDs");
  providerKeys.forEach(key => publicKeyFromHex(key.public_key_hex));
  const providerPublicKeys = providerKeys.map(key => key.public_key_hex.toLowerCase());
  const operatorPublicKeys = registry.operators.map(operator =>
    operator.node_public_key_hex.toLowerCase()
  );
  requireEvidence(new Set(providerPublicKeys).size === 4 &&
      providerPublicKeys.every(key => !operatorPublicKeys.includes(key)),
    "infrastructure-provider keys must be distinct from each other and operator node keys");
  const operators = new Map(registry.operators.map(operator => [
    operator.operator_id,
    operator
  ]));
  const seenOperators = new Set();
  const uniqueFields = [
    "host_id",
    "fault_domain_id",
    "provider_account_id"
  ];
  const seen = Object.fromEntries(uniqueFields.map(field => [field, new Set()]));
  const seenP2pHosts = new Set();
  const providerKeyMap = new Map(providerKeys.map(key => [key.key_id, key.public_key_hex]));
  const seenProviderKeys = new Set();
  const seenResourceIds = new Set();
  const verifiedAttestations = [];
  for (const attestation of evidence.attestations) {
    requireExactKeys(attestation, [
      "operator_id", "signer_id", "node_id", "peer_id", "public_p2p_address",
      "host_id", "fault_domain_id", "provider_account_id", "region",
      "key_custody_method", "infrastructure", "issued_at_ms", "signature"
    ], "operator infrastructure attestation");
    const operator = operators.get(attestation.operator_id);
    requireEvidence(operator && !seenOperators.has(attestation.operator_id),
      "operator attestation has an unknown or duplicate operator");
    seenOperators.add(attestation.operator_id);
    requireEvidence(attestation.signer_id === operator.signer_id &&
        attestation.node_id === operator.node_id &&
        attestation.peer_id === operator.peer_id,
      `operator attestation identity mismatch for ${attestation.operator_id}`);
    const p2pHost = publicP2pHost(attestation.public_p2p_address, operator.peer_id);
    requireEvidence(p2pHost,
      `operator attestation has an invalid public P2P multiaddress for ${attestation.operator_id}`);
    requireEvidence(!seenP2pHosts.has(p2pHost),
      "operator infrastructure shares a public P2P host with another signer");
    seenP2pHosts.add(p2pHost);
    for (const field of [...uniqueFields, "region", "key_custody_method"]) {
      const value = attestation[field];
      requireEvidence(typeof value === "string" && value.trim() === value &&
          value.length >= 3 && value.length <= 256,
        `operator attestation is missing valid ${field}`);
      if (uniqueFields.includes(field)) {
        requireEvidence(!seen[field].has(value),
          `operator infrastructure shares ${field} with another signer`);
        seen[field].add(value);
      }
    }
    requireEvidence(Number.isSafeInteger(attestation.issued_at_ms) &&
        attestation.issued_at_ms <= nowMs &&
        nowMs - attestation.issued_at_ms <= MAX_ATTESTATION_AGE_MS,
      `operator attestation is stale or has an invalid timestamp for ${attestation.operator_id}`);
    const infrastructure = attestation.infrastructure;
    requireExactKeys(infrastructure, [
      "provider_key_id", "resource_id", "host_id", "fault_domain_id",
      "provider_account_id", "region", "issued_at_ms", "signature"
    ], "provider infrastructure attestation");
    const providerKey = providerKeyMap.get(infrastructure.provider_key_id);
    requireEvidence(providerKey && !seenProviderKeys.has(infrastructure.provider_key_id),
      "provider infrastructure key is untrusted or reused");
    seenProviderKeys.add(infrastructure.provider_key_id);
    for (const field of [
      "host_id", "fault_domain_id", "provider_account_id", "region"
    ]) {
      requireEvidence(infrastructure[field] === attestation[field],
        `provider infrastructure attestation does not confirm ${field}`);
    }
    requireEvidence(typeof infrastructure.resource_id === "string" &&
        infrastructure.resource_id.trim() === infrastructure.resource_id &&
        infrastructure.resource_id.length >= 3 &&
        infrastructure.resource_id.length <= 256,
      "provider infrastructure attestation has an invalid resource ID");
    requireEvidence(!seenResourceIds.has(infrastructure.resource_id),
      "provider infrastructure attestation reuses a resource ID");
    seenResourceIds.add(infrastructure.resource_id);
    requireEvidence(Number.isSafeInteger(infrastructure.issued_at_ms) &&
        infrastructure.issued_at_ms <= nowMs &&
        nowMs - infrastructure.issued_at_ms <= MAX_ATTESTATION_AGE_MS,
      "provider infrastructure attestation is stale or has an invalid timestamp");
    const providerPayload = { ...infrastructure };
    delete providerPayload.signature;
    requireEvidence(verifyEd25519(
      providerKey,
      canonicalJsonBytes({
        domain: PROVIDER_INFRASTRUCTURE_DOMAIN,
        ...providerPayload
      }),
      infrastructure.signature
    ), `provider infrastructure signature is invalid for ${attestation.operator_id}`);
    const payload = { ...attestation };
    delete payload.signature;
    requireEvidence(verifyEd25519(
      operator.node_public_key_hex,
      canonicalJsonBytes({ domain: ATTESTATION_DOMAIN, ...payload }),
      attestation.signature
    ), `operator attestation signature is invalid for ${attestation.operator_id}`);
    verifiedAttestations.push(attestation);
  }
  return verifiedAttestations.sort((left, right) =>
    left.operator_id < right.operator_id ? -1 : left.operator_id > right.operator_id ? 1 : 0
  );
}

export function verifyActivationAuthorization(document, {
  genesis,
  genesisCommitment,
  manifestHash,
  manifestSequence,
  previousManifestHash,
  nowMs = Date.now()
}) {
  requireExactKeys(document, [
    "version", "network_id", "genesis_commitment", "manifest_hash",
    "manifest_sequence", "previous_manifest_hash", "authorized_at_ms",
    "decision", "signatures"
  ], "activation authorization");
  requireEvidence(document.version === 1 &&
      document.network_id === genesis.network_id &&
      document.genesis_commitment === genesisCommitment &&
      document.manifest_hash === manifestHash &&
      document.manifest_sequence === manifestSequence &&
      document.previous_manifest_hash === previousManifestHash &&
      document.decision === "ACTIVATE" &&
      Number.isSafeInteger(document.authorized_at_ms) &&
      document.authorized_at_ms <= nowMs &&
      nowMs - document.authorized_at_ms <= 7 * 24 * 60 * 60 * 1000,
    "activation authorization is stale or not bound to the verified production manifest");
  requireEvidence(Array.isArray(document.signatures) &&
      document.signatures.length === genesis.initial_signers.length,
    "activation authorization requires all four canonical signer signatures");
  const payload = { ...document };
  delete payload.signatures;
  const expected = new Map(genesis.initial_signers.map(signer => [
    signer.signer_id,
    signer
  ]));
  const signed = new Set();
  for (const entry of document.signatures) {
    requireExactKeys(entry, ["signer_id", "signature"], "activation signature");
    const signer = expected.get(entry.signer_id);
    requireEvidence(signer && !signed.has(entry.signer_id),
      "activation authorization contains an unknown or duplicate signer");
    requireEvidence(verifyEd25519(
      signer.signer_pubkey_hex,
      canonicalJsonBytes({ domain: ACTIVATION_AUTHORIZATION_DOMAIN, ...payload }),
      entry.signature
    ), `activation authorization signature is invalid for ${entry.signer_id}`);
    signed.add(entry.signer_id);
  }
  requireEvidence(signed.size === expected.size,
    "activation authorization is missing a canonical signer signature");
  return {
    authorized_at_ms: document.authorized_at_ms,
    signers: [...signed].sort()
  };
}

export function verifyExternalActivationConfirmation(document, {
  publicKeyHex,
  genesis,
  genesisCommitment,
  manifestHash,
  manifestSequence,
  committedHeight,
  latestCertificateId,
  nowMs = Date.now()
}) {
  requireExactKeys(document, [
    "version", "verifier_id", "network_id", "genesis_commitment",
    "manifest_hash", "manifest_sequence", "committed_height",
    "latest_certificate_id", "verified_at_ms", "result", "signature"
  ], "external activation confirmation");
  requireEvidence(typeof document.verifier_id === "string" &&
      document.verifier_id.trim() === document.verifier_id &&
      document.verifier_id.length >= 3 &&
      document.version === 1 &&
      document.network_id === genesis.network_id &&
      document.genesis_commitment === genesisCommitment &&
      document.manifest_hash === manifestHash &&
      document.manifest_sequence === manifestSequence &&
      document.committed_height === committedHeight &&
      document.latest_certificate_id === latestCertificateId &&
      document.result === "ACTIVE AND VERIFIED" &&
      Number.isSafeInteger(document.verified_at_ms) &&
      document.verified_at_ms <= nowMs &&
      nowMs - document.verified_at_ms <= 24 * 60 * 60 * 1000,
    "external confirmation is stale or does not bind to the verified live network");
  const payload = { ...document };
  delete payload.signature;
  requireEvidence(verifyEd25519(
    publicKeyHex,
    canonicalJsonBytes({ domain: EXTERNAL_CONFIRMATION_DOMAIN, ...payload }),
    document.signature
  ), "external activation confirmation signature is invalid for the configured trust key");
  return {
    verifier_id: document.verifier_id,
    verified_at_ms: document.verified_at_ms,
    latest_certificate_id: document.latest_certificate_id,
    committed_height: document.committed_height
  };
}

export function canonicalAttestationBytes(attestation) {
  const payload = { ...attestation };
  delete payload.signature;
  return canonicalJsonBytes({ domain: ATTESTATION_DOMAIN, ...payload });
}

export function canonicalActivationAuthorizationBytes(document) {
  const payload = { ...document };
  delete payload.signatures;
  return canonicalJsonBytes({ domain: ACTIVATION_AUTHORIZATION_DOMAIN, ...payload });
}

export function canonicalProviderInfrastructureBytes(infrastructure) {
  const payload = { ...infrastructure };
  delete payload.signature;
  return canonicalJsonBytes({ domain: PROVIDER_INFRASTRUCTURE_DOMAIN, ...payload });
}

export function canonicalExternalConfirmationBytes(document) {
  const payload = { ...document };
  delete payload.signature;
  return canonicalJsonBytes({ domain: EXTERNAL_CONFIRMATION_DOMAIN, ...payload });
}

export function computeConsensusParametersHash(genesis) {
  const parameters = genesis.consensus_parameters;
  return blake3Hex(canonicalJsonBytes({
    consensus_algorithm_version: parameters.consensus_algorithm_version,
    domain: CONSENSUS_PARAMETERS_DOMAIN,
    initial_region_auth_ratio_bps: parameters.initial_region_auth_ratio_bps,
    quorum_threshold_bps: parameters.quorum_threshold_bps,
    signer_fault_assumption: parameters.signer_fault_assumption
  }));
}

export function canonicalCertificateDigest(certificate) {
  return certificateDigest(certificate);
}
