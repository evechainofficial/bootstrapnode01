import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { lookup } from "node:dns/promises";
import { resolve } from "node:path";
import {
  auditBetaOperatorRegistry,
  verifyTrustedGenesis
} from "./verify-beta.mjs";
import {
  BetaManifestVerificationError,
  verifyNetworkManifestDocument
} from "../lib/beta-manifest.mjs";
import {
  verifyActivationAuthorization,
  publicP2pHost,
  verifyConsensusCertificate,
  verifyExternalActivationConfirmation,
  verifyOperatorIndependenceAttestations
} from "../lib/beta-launch-evidence.mjs";

export const CANONICAL_DRAIN_POLICY = Object.freeze({
  policy_version: 1,
  same_wallet: { status: "CONFIGURED_BPS", bps: 0 },
  different_wallets_same_region: { status: "CONFIGURED_BPS", bps: 10 },
  different_regions_same_space: { status: "CONFIGURED_BPS", bps: 20 },
  different_spaces: { status: "CONFIGURED_BPS", bps: 30 }
});

function readJson(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}

function parseCsv(value) {
  return String(value || "")
    .split(",")
    .map(item => item.trim())
    .filter(Boolean);
}

function validPublicRpcUrl(value) {
  try {
    const url = new URL(value);
    const host = url.hostname.toLowerCase().replace(/\.$/, "");
    return url.protocol === "https:" &&
      !url.username &&
      !url.password &&
      !url.search &&
      !url.hash &&
      (url.pathname === "/" || url.pathname === "") &&
      host &&
      host !== "localhost" &&
      !host.endsWith(".localhost") &&
      !host.endsWith(".local") &&
      !host.endsWith(".internal") &&
      !host.endsWith(".test") &&
      !host.endsWith(".example") &&
      !host.endsWith(".invalid") &&
      host !== "example.com" &&
      host !== "example.net" &&
      host !== "example.org" &&
      !host.endsWith(".example.com") &&
      !host.endsWith(".example.net") &&
      !host.endsWith(".example.org") &&
      !/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) &&
      !host.includes(":");
  } catch {
    return false;
  }
}

function exactJson(value, expected) {
  return JSON.stringify(value) === JSON.stringify(expected);
}

function publicIpv4(value) {
  const octets = value.split(".").map(Number);
  if (octets.length !== 4 || octets.some(octet =>
    !Number.isInteger(octet) || octet < 0 || octet > 255
  )) return false;
  const [a, b, c] = octets;
  return !(a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0) ||
    (a === 192 && b === 168) ||
    (a === 192 && b === 88 && c === 99) ||
    (a === 192 && b === 0 && c === 2) ||
    (a === 198 && (b === 18 || b === 19 || b === 51)) ||
    (a === 203 && b === 0 && c === 113));
}

async function fetchJson(fetchImpl, url, timeoutMs = 10_000) {
  const response = await fetchImpl(url, {
    method: "GET",
    redirect: "error",
    cache: "no-store",
    signal: AbortSignal.timeout(timeoutMs)
  });
  if (!response.ok) throw new Error(`HTTP ${response.status} from ${url}`);
  return response.json();
}

function runtimeIdentityMatches(info, genesis, {
  requireSignerCount = true,
  requireQuorum = true
} = {}) {
  return info?.profile === genesis.profile &&
    info?.network_id === genesis.network_id &&
    info?.protocol_version === genesis.protocol_version &&
    info?.genesis_commitment === verifyTrustedGenesis(genesis).commitment &&
    info?.epoch === genesis.genesis_epoch &&
    (!requireQuorum ||
      info?.quorum_threshold_bps === genesis.consensus_parameters.quorum_threshold_bps) &&
    (!requireSignerCount ||
      info?.signer_count === genesis.initial_signers.length);
}

function canonicalSignerMembershipMatches(consensus, genesis) {
  const trusted = verifyTrustedGenesis(genesis);
  const expected = new Map(genesis.initial_signers.map(signer => [
    signer.signer_id,
    signer
  ]));
  const signers = consensus?.signers;
  return consensus?.profile === genesis.profile &&
    consensus?.network_id === genesis.network_id &&
    consensus?.genesis_commitment === trusted.commitment &&
    consensus?.signer_set_hash === trusted.signerSetHash &&
    consensus?.quorum_threshold_bps === 6667 &&
    consensus?.required_weight === 267 &&
    consensus?.total_active_weight === 400 &&
    Array.isArray(signers) &&
    signers.length === 4 &&
    signers.every(signer => {
      const expectedSigner = expected.get(signer.signer_id);
      return expectedSigner &&
        signer.node_id === expectedSigner.node_id &&
        signer.signer_pubkey_hex === expectedSigner.signer_pubkey_hex &&
        signer.weight === expectedSigner.weight &&
        signer.active === expectedSigner.active &&
        signer.joined_epoch === expectedSigner.joined_epoch;
    });
}

function rpcMatchesSignedManifest(report, manifest) {
  if (!manifest || !Array.isArray(manifest.rpc_endpoints) ||
      !Array.isArray(manifest.bootstrap_peers)) return false;
  const endpoint = manifest.rpc_endpoints.find(candidate => candidate.url === report.url);
  if (!endpoint || endpoint.node_id !== report.info?.node_id ||
      endpoint.peer_id !== report.info?.peer_id ||
      report.info?.public_api_url !== endpoint.url) return false;
  const actualPeers = report.info?.bootstrap_peers;
  return Array.isArray(actualPeers) &&
    actualPeers.length === manifest.bootstrap_peers.length &&
    [...actualPeers].sort().every((peer, index) =>
      peer === [...manifest.bootstrap_peers].sort()[index]
    );
}

export async function launchVerification(
  env = {},
  {
    fetchImpl = globalThis.fetch,
    lookupImpl = lookup,
    nowMs = Date.now()
  } = {}
) {
  const errors = [];
  const genesisPath = resolve(env.EVECHAIN_BETA_GENESIS_FILE || "networks/beta/genesis.json");
  const registryPath = resolve(env.EVECHAIN_BETA_OPERATORS_FILE || "networks/beta/genesis.operators.json");
  const genesis = readJson(genesisPath);
  const registry = readJson(registryPath);
  const trusted = verifyTrustedGenesis(genesis);
  const rpcUrls = parseCsv(env.EVECHAIN_BETA_RPC_URLS);
  let implementationComplete = false;
  let audit = null;
  try {
    audit = await auditBetaOperatorRegistry(genesis, registry);
    implementationComplete = audit.valid;
  } catch (error) {
    errors.push(error instanceof Error ? error.message : String(error));
  }

  let manifestQuorumVerified = false;
  let manifestVerification = null;
  let manifestDocument = null;
  const manifestPath = env.EVECHAIN_BETA_MANIFEST_FILE;
  const manifestHash = env.EVECHAIN_BETA_MANIFEST_HASH;
  const manifestSequence = env.EVECHAIN_BETA_MANIFEST_SEQUENCE;
  const manifestPreviousHash = env.EVECHAIN_BETA_MANIFEST_PREVIOUS_HASH;
  if (manifestPath && manifestHash && manifestSequence && manifestPreviousHash !== undefined) {
    try {
      manifestDocument = readJson(resolve(manifestPath));
      manifestVerification = await verifyNetworkManifestDocument(manifestDocument, {
        hash: manifestHash,
        sequence: manifestSequence,
        previousManifestHash: manifestPreviousHash
      }, {
        nowMs,
        identity: {
          profile: genesis.profile,
          networkId: genesis.network_id,
          genesisCommitment: trusted.commitment,
          protocolVersion: genesis.protocol_version,
          signerEpoch: genesis.genesis_epoch,
          quorumThresholdBps: genesis.consensus_parameters.quorum_threshold_bps,
          signerSetHash: trusted.signerSetHash,
          signers: genesis.initial_signers
        },
        trustedSigners: genesis.initial_signers
      });
      manifestQuorumVerified = manifestVerification.status === "VERIFIED";
      const endpoints = manifestDocument.rpc_endpoints;
      const manifestUrls = endpoints.map(endpoint => endpoint.url);
      const signatureIds = manifestDocument.signatures.map(signature => signature.signer_id);
      const expectedSignerIds = genesis.initial_signers.map(signer => signer.signer_id);
      if (manifestDocument.signatures.length !== genesis.initial_signers.length ||
          new Set(signatureIds).size !== signatureIds.length ||
          expectedSignerIds.some(signerId => !signatureIds.includes(signerId))) {
        manifestQuorumVerified = false;
        errors.push("production manifest must contain valid signatures from all four canonical signers");
      }
      if (new Set(manifestUrls).size !== manifestUrls.length ||
          manifestUrls.length < 2 ||
          manifestUrls.some(url => !rpcUrls.includes(url)) ||
          rpcUrls.some(url => !manifestUrls.includes(url)) ||
          new Set(endpoints.map(endpoint => endpoint.operator_id)).size !== endpoints.length ||
          new Set(endpoints.map(endpoint => endpoint.node_id)).size !== endpoints.length ||
          new Set(endpoints.map(endpoint => endpoint.peer_id)).size !== endpoints.length) {
        manifestQuorumVerified = false;
        errors.push("manifest RPC endpoints are not the distinct operator-approved RPCs being checked");
      }
    } catch (error) {
      errors.push(error instanceof BetaManifestVerificationError
        ? error.code
        : error instanceof Error ? error.message : String(error));
    }
  }

  const rpcUrlsValid = rpcUrls.length >= 2 &&
    new Set(rpcUrls).size === rpcUrls.length &&
    rpcUrls.every(validPublicRpcUrl);
  const rpcReports = [];
  let rpcHealthy = false;
  let rpcDnsVerified = false;
  let networkSynchronized = false;
  let runtimeDrainPolicyVerified = false;
  let consensusOperational = false;
  let peerConnectivityVerified = false;
  let certificateEvidence = [];
  const connectedSignerIds = new Set();
  const connectedSignerHosts = new Map();

  if (rpcUrlsValid && typeof fetchImpl === "function") {
    try {
      const addresses = await Promise.all(rpcUrls.map(url =>
        lookupImpl(new URL(url).hostname, { all: true, verbatim: true })
      ));
      rpcDnsVerified = addresses.every(records =>
        Array.isArray(records) &&
        records.length > 0 &&
        records.every(record => record.family === 4 && publicIpv4(record.address))
      );
      if (!rpcDnsVerified) {
        throw new Error("one or more RPC DNS names do not resolve exclusively to public IPv4 addresses");
      }
      for (const baseUrl of rpcUrls) {
        const base = baseUrl.replace(/\/$/, "");
        const [health, ready, info, status, consensus, certificates, explorer] = await Promise.all([
          fetchJson(fetchImpl, `${base}/healthz`),
          fetchJson(fetchImpl, `${base}/readyz`),
          fetchJson(fetchImpl, `${base}/v1/network/info`),
          fetchJson(fetchImpl, `${base}/v1/network/status`),
          fetchJson(fetchImpl, `${base}/v1/consensus/status`),
          fetchJson(fetchImpl, `${base}/v1/consensus/certificates`),
          fetchJson(fetchImpl, `${base}/v1/explorer/network`)
        ]);
        rpcReports.push({
          url: base,
          health,
          ready,
          info,
          status,
          consensus,
          certificates,
          explorer
        });
      }
      rpcHealthy = rpcReports.every(report =>
        report.health?.healthy === true &&
        report.health?.api_enabled === true &&
        report.health?.p2p_enabled === true &&
        report.health?.storage_ok === true &&
        report.health?.wal_consistency_ok === true &&
        report.health?.equivocation_store_ok === true &&
        report.health?.node_id === report.info?.node_id &&
        report.health?.peer_id === report.info?.peer_id &&
        report.health?.network_id === genesis.network_id &&
        report.health?.profile === genesis.profile &&
        report.ready?.ready === true &&
        report.ready?.storage_ok === true &&
        report.ready?.wal_consistency_ok === true &&
        report.ready?.equivocation_store_ok === true &&
        runtimeIdentityMatches(report.info, genesis) &&
        rpcMatchesSignedManifest(report, manifestDocument) &&
        runtimeIdentityMatches(report.status, genesis, {
          requireSignerCount: false,
          requireQuorum: false
        }) &&
        runtimeIdentityMatches(report.consensus, genesis, {
          requireSignerCount: false
        })
      );
      const heights = rpcReports.map(report => report.info.height);
      networkSynchronized = heights.every(Number.isSafeInteger) &&
        heights.every(height => height > 0) &&
        Math.max(...heights) - Math.min(...heights) <= 1 &&
        rpcReports.every(report =>
          report.status.height === report.info.height &&
          report.consensus.height === report.info.height &&
          report.status.connected_peers > 0 &&
          report.status.active_signers === genesis.initial_signers.length &&
          report.status.required_quorum_weight === 267 &&
          report.status.total_signer_weight === 400 &&
          report.explorer.network_info?.height === report.info.height &&
          report.explorer.status?.height === report.status.height
        );
      runtimeDrainPolicyVerified = rpcReports.every(report =>
        exactJson(report.info.drain_policy, CANONICAL_DRAIN_POLICY) &&
        exactJson(report.explorer.drain_policy, CANONICAL_DRAIN_POLICY)
      );
      consensusOperational = rpcReports.every(report =>
        canonicalSignerMembershipMatches(report.consensus, genesis) &&
        Number.isSafeInteger(report.consensus.proposals_committed) &&
        report.consensus.proposals_committed > 0 &&
        Number.isSafeInteger(report.consensus.certificate_count) &&
        report.consensus.certificate_count > 0 &&
        report.certificates?.count === report.consensus.certificate_count &&
        Array.isArray(report.certificates?.certificates) &&
        report.certificates.certificates.length === report.certificates.count &&
        Array.isArray(report.explorer.certificates) &&
        report.explorer.certificates.length === report.certificates.count
      );
      for (const report of rpcReports) {
        const peers = report.explorer.peers?.connected_p2p_peers;
        if (!Array.isArray(peers)) continue;
        for (const peer of peers) {
          if (peer.connected !== true) continue;
          const operator = registry.operators.find(candidate =>
            candidate.node_id === peer.node_id &&
            candidate.peer_id === peer.peer_id
          );
          if (operator) {
            connectedSignerIds.add(operator.signer_id);
            const hosts = connectedSignerHosts.get(operator.signer_id) || new Set();
            for (const address of Array.isArray(peer.addresses) ? peer.addresses : []) {
              const host = publicP2pHost(address, peer.peer_id);
              if (host) hosts.add(host);
            }
            connectedSignerHosts.set(operator.signer_id, hosts);
          }
        }
      }
      peerConnectivityVerified = genesis.initial_signers.every(signer =>
        connectedSignerIds.has(signer.signer_id) &&
        (connectedSignerHosts.get(signer.signer_id)?.size || 0) > 0
      );
      if (consensusOperational && networkSynchronized) {
        const reports = rpcReports.map(report => {
          const certificates = report.certificates.certificates;
          const latest = certificates.find(certificate =>
            certificate.height === report.info.height
          );
          const explorerLatest = report.explorer.certificates.find(certificate =>
            certificate.certificate_id === latest?.certificate_id
          );
          if (!latest || !explorerLatest ||
              JSON.stringify(latest) !== JSON.stringify(explorerLatest)) {
            throw new Error("latest committed quorum certificate is absent or differs in Explorer API data");
          }
          const recent = [...certificates]
            .sort((left, right) => left.height - right.height)
            .slice(-20);
          const verifiedCertificates = recent.map(certificate =>
            verifyConsensusCertificate(certificate, {
              genesis,
              trustedGenesis: trusted,
              committedHeight: certificate.height,
              committedStateRoot: certificate.post_state_root
            })
          );
          const signerMessages = new Set(verifiedCertificates.flatMap(certificate =>
            certificate.verified_signers
          ));
          if (signerMessages.size !== genesis.initial_signers.length) {
            throw new Error("recent verified quorum certificates do not prove signed consensus messages from all four canonical signers");
          }
          const verifiedLatest = verifiedCertificates.find(certificate =>
            certificate.certificate_id === latest.certificate_id
          );
          if (!verifiedLatest) {
            throw new Error("latest committed certificate was not cryptographically verified");
          }
          return {
            ...verifiedLatest,
            recent_verified_certificate_count: verifiedCertificates.length,
            signers_with_verified_messages: [...signerMessages].sort()
          };
        });
        certificateEvidence = reports;
        consensusOperational = reports.length === rpcReports.length &&
          reports.every(report =>
            report.signers_with_verified_messages.length === genesis.initial_signers.length
          );
      }
    } catch (error) {
      errors.push(error instanceof Error ? error.message : String(error));
    }
  }

  const signersOperational = peerConnectivityVerified && consensusOperational &&
    certificateEvidence.length === rpcReports.length;
  let independentOperationVerified = false;
  const independenceEvidencePath = env.EVECHAIN_BETA_INDEPENDENCE_EVIDENCE_FILE;
  const infrastructureTrustKeysPath = env.EVECHAIN_BETA_INFRASTRUCTURE_TRUST_KEYS_FILE;
  if (independenceEvidencePath && existsSync(independenceEvidencePath) &&
      infrastructureTrustKeysPath && existsSync(infrastructureTrustKeysPath)) {
    try {
      const trustKeysDocument = readJson(infrastructureTrustKeysPath);
      const signedAttestations = verifyOperatorIndependenceAttestations(
        readJson(independenceEvidencePath),
        registry,
        {
          nowMs,
          providerKeys: trustKeysDocument.keys
        }
      );
      independentOperationVerified =
        signedAttestations.length === registry.operators.length &&
        peerConnectivityVerified &&
        signedAttestations.every(attestation =>
          connectedSignerHosts.get(attestation.signer_id)?.has(
            publicP2pHost(attestation.public_p2p_address, attestation.peer_id)
          )
        );
    } catch (error) {
      errors.push(error instanceof Error ? error.message : String(error));
    }
  } else {
    errors.push("missing signed operator attestations or separately pinned infrastructure-provider trust keys");
  }

  let activationAuthorizationEvidence = null;
  const activationAuthorizationPath = env.EVECHAIN_BETA_ACTIVATION_AUTHORIZATION_FILE;
  if (activationAuthorizationPath && manifestVerification?.status === "VERIFIED") {
    try {
      activationAuthorizationEvidence = verifyActivationAuthorization(
        readJson(activationAuthorizationPath),
        {
          genesis,
          genesisCommitment: trusted.commitment,
          manifestHash: manifestVerification.manifestHash,
          manifestSequence: manifestVerification.sequence,
          previousManifestHash: manifestDocument.previous_manifest_hash,
          nowMs
        }
      );
    } catch (error) {
      errors.push(error instanceof Error ? error.message : String(error));
    }
  } else {
    errors.push("missing four-signer activation authorization bound to the verified manifest");
  }

  const infrastructureProvisioned = rpcHealthy && rpcUrlsValid &&
    rpcDnsVerified && manifestQuorumVerified && peerConnectivityVerified;
  const mandatory = [
    implementationComplete,
    infrastructureProvisioned,
    signersOperational,
    manifestQuorumVerified,
    rpcHealthy,
    networkSynchronized,
    independentOperationVerified,
    runtimeDrainPolicyVerified,
    consensusOperational
  ];
  const allMandatory = mandatory.every(Boolean);
  const activationAuthorized = allMandatory && activationAuthorizationEvidence !== null;
  let externalConfirmationEvidence = null;
  const externalConfirmationPath = env.EVECHAIN_BETA_EXTERNAL_CONFIRMATION_FILE;
  const externalVerifierPublicKey = env.EVECHAIN_BETA_EXTERNAL_VERIFIER_PUBKEY_HEX;
  if (externalConfirmationPath && externalVerifierPublicKey &&
      manifestVerification?.status === "VERIFIED" && certificateEvidence.length > 0) {
    try {
      const latestCertificate = certificateEvidence.reduce((latest, certificate) =>
        certificate.height > latest.height ? certificate : latest
      );
      externalConfirmationEvidence = verifyExternalActivationConfirmation(
        readJson(externalConfirmationPath),
        {
          publicKeyHex: externalVerifierPublicKey,
          genesis,
          genesisCommitment: trusted.commitment,
          manifestHash: manifestVerification.manifestHash,
          manifestSequence: manifestVerification.sequence,
          committedHeight: latestCertificate.height,
          latestCertificateId: latestCertificate.certificate_id,
          nowMs
        }
      );
    } catch (error) {
      errors.push(error instanceof Error ? error.message : String(error));
    }
  } else {
    errors.push("missing external confirmation or configured trusted verifier public key");
  }
  const activationConfirmed = allMandatory && activationAuthorized &&
    externalConfirmationEvidence !== null;
  const betaActive = allMandatory && activationAuthorized && activationConfirmed;
  const readyForActivation = allMandatory && activationAuthorized;
  const networkStatus = betaActive
    ? "ACTIVE AND VERIFIED"
    : readyForActivation
      ? "READY FOR ACTIVATION"
      : "NOT ACTIVE";

  const missing = [];
  if (!implementationComplete) missing.push("implementation_complete");
  if (!infrastructureProvisioned) missing.push("infrastructure_provisioned");
  if (!signersOperational) missing.push("signers_operational");
  if (!manifestQuorumVerified) missing.push("manifest_quorum_verified");
  if (!rpcHealthy) missing.push("rpc_healthy");
  if (!networkSynchronized) missing.push("network_synchronized");
  if (!independentOperationVerified) missing.push("independent_operation_verified");
  if (!runtimeDrainPolicyVerified) missing.push("runtime_drain_policy_verified");
  if (!consensusOperational) missing.push("consensus_operational");
  if (!peerConnectivityVerified) missing.push("peer_connectivity_verified");
  if (!activationAuthorized) missing.push("activation_authorized");
  if (!activationConfirmed) missing.push("activation_confirmed");

  return {
    network_status: networkStatus,
    implementation_complete: implementationComplete,
    infrastructure_provisioned: infrastructureProvisioned,
    signers_operational: signersOperational,
    manifest_quorum_verified: manifestQuorumVerified,
    rpc_healthy: rpcHealthy,
    rpc_dns_public: rpcDnsVerified,
    network_synchronized: networkSynchronized,
    independent_operation_verified: independentOperationVerified,
    runtime_drain_policy_verified: runtimeDrainPolicyVerified,
    consensus_operational: consensusOperational,
    peer_connectivity_verified: peerConnectivityVerified,
    verified_quorum_certificates: certificateEvidence,
    activation_authorized: activationAuthorized,
    activation_confirmed: activationConfirmed,
    activation_authorization: activationAuthorizationEvidence,
    external_confirmation: externalConfirmationEvidence,
    beta_active: betaActive,
    ready_for_activation: readyForActivation,
    missing,
    errors,
    rpc_reports: rpcReports,
    manifest_verification: manifestVerification
  };
}

function parseArgs(argv) {
  const args = { strict: false, requireNotActive: false };
  for (const arg of argv) {
    if (arg === "--strict") args.strict = true;
    if (arg === "--require-not-active") args.requireNotActive = true;
    if (arg.startsWith("--output=")) args.output = arg.slice("--output=".length);
  }
  return args;
}

export async function main(argv = process.argv.slice(2), env = process.env) {
  const args = parseArgs(argv);
  const report = await launchVerification(env);
  const text = `${JSON.stringify(report, null, 2)}\n`;
  if (args.output) writeFileSync(args.output, text);
  else process.stdout.write(text);
  if (args.strict && report.network_status !== "ACTIVE AND VERIFIED") {
    process.exitCode = 1;
  }
  if (args.requireNotActive && report.network_status !== "NOT ACTIVE") {
    process.exitCode = 1;
  }
  return report;
}

if (process.argv[1] && resolve(process.argv[1]) === resolve("scripts/launch-verification.mjs")) {
  main().catch(error => {
    console.error(error instanceof Error ? error.message : error);
    process.exitCode = 1;
  });
}
