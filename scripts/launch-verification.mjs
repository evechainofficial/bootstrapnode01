import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  auditBetaOperatorRegistry,
  verifyTrustedGenesis
} from "./verify-beta.mjs";
import {
  BetaManifestVerificationError,
  verifyNetworkManifestDocument
} from "../lib/beta-manifest.mjs";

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

function validSignerEvidence(evidence, genesis) {
  const signers = evidence?.signers;
  if (!Array.isArray(signers) || signers.length !== 4) return false;
  const expectedIds = new Set(genesis.initial_signers.map(signer => signer.signer_id));
  const seen = new Set();
  return signers.every(signer => {
    if (!expectedIds.has(signer.signer_id) || seen.has(signer.signer_id)) return false;
    seen.add(signer.signer_id);
    return signer.private_key_available === true &&
      signer.process_started === true &&
      signer.peer_connected === true &&
      signer.valid_message_signed === true &&
      signer.invalid_message_rejected === true &&
      signer.quorum_participation === true;
  });
}

function validIndependenceEvidence(evidence, registry) {
  const operators = evidence?.operators;
  if (!Array.isArray(operators) || operators.length !== 4) return false;
  const expectedIds = new Set(registry.operators.map(operator => operator.operator_id));
  const seen = new Set();
  return operators.every(operator => {
    if (!expectedIds.has(operator.operator_id) || seen.has(operator.operator_id)) return false;
    seen.add(operator.operator_id);
    return operator.operator_control === true &&
      operator.infrastructure_independence === true &&
      operator.key_custody === true &&
      operator.process_independence === true;
  });
}

function runtimeIdentityMatches(info, genesis, requireSignerCount = true) {
  return info?.profile === genesis.profile &&
    info?.network_id === genesis.network_id &&
    info?.protocol_version === genesis.protocol_version &&
    info?.genesis_commitment === verifyTrustedGenesis(genesis).commitment &&
    info?.epoch === genesis.genesis_epoch &&
    info?.quorum_threshold_bps === genesis.consensus_parameters.quorum_threshold_bps &&
    (!requireSignerCount ||
      info?.signer_count === genesis.initial_signers.length);
}

function isConsensusOperational(consensus, genesis) {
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
    }) &&
    Number.isSafeInteger(consensus?.certificate_count) &&
    consensus.certificate_count > 0 &&
    Number.isSafeInteger(consensus?.proposals_committed) &&
    consensus.proposals_committed > 0;
}

export async function launchVerification(
  env = {},
  {
    fetchImpl = globalThis.fetch,
    nowMs = Date.now()
  } = {}
) {
  const errors = [];
  const genesisPath = resolve(env.EVECHAIN_BETA_GENESIS_FILE || "networks/beta/genesis.json");
  const registryPath = resolve(env.EVECHAIN_BETA_OPERATORS_FILE || "networks/beta/genesis.operators.json");
  const genesis = readJson(genesisPath);
  const registry = readJson(registryPath);
  const trusted = verifyTrustedGenesis(genesis);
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
  const manifestPath = env.EVECHAIN_BETA_MANIFEST_FILE;
  const manifestHash = env.EVECHAIN_BETA_MANIFEST_HASH;
  const manifestSequence = env.EVECHAIN_BETA_MANIFEST_SEQUENCE;
  const manifestPreviousHash = env.EVECHAIN_BETA_MANIFEST_PREVIOUS_HASH;
  if (manifestPath && manifestHash && manifestSequence && manifestPreviousHash !== undefined) {
    try {
      const manifest = readJson(resolve(manifestPath));
      manifestVerification = await verifyNetworkManifestDocument(manifest, {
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
    } catch (error) {
      errors.push(error instanceof BetaManifestVerificationError
        ? error.code
        : error instanceof Error ? error.message : String(error));
    }
  }

  const rpcUrls = parseCsv(env.EVECHAIN_BETA_RPC_URLS);
  const rpcUrlsValid = rpcUrls.length >= 2 &&
    new Set(rpcUrls).size === rpcUrls.length &&
    rpcUrls.every(validPublicRpcUrl);
  const rpcReports = [];
  let rpcHealthy = false;
  let networkSynchronized = false;
  let runtimeDrainPolicyVerified = false;
  let consensusOperational = false;

  if (rpcUrlsValid && typeof fetchImpl === "function") {
    try {
      for (const baseUrl of rpcUrls) {
        const base = baseUrl.replace(/\/$/, "");
        const [health, ready, info, status, consensus, explorer] = await Promise.all([
          fetchJson(fetchImpl, `${base}/healthz`),
          fetchJson(fetchImpl, `${base}/readyz`),
          fetchJson(fetchImpl, `${base}/v1/network/info`),
          fetchJson(fetchImpl, `${base}/v1/network/status`),
          fetchJson(fetchImpl, `${base}/v1/consensus/status`),
          fetchJson(fetchImpl, `${base}/v1/explorer/network`)
        ]);
        rpcReports.push({
          url: base,
          health,
          ready,
          info,
          status,
          consensus,
          explorer
        });
      }
      rpcHealthy = rpcReports.every(report =>
        report.health?.healthy === true &&
        report.health?.storage_ok === true &&
        report.health?.wal_consistency_ok === true &&
        report.health?.equivocation_store_ok === true &&
        report.ready?.ready === true &&
        report.ready?.storage_ok === true &&
        report.ready?.wal_consistency_ok === true &&
        report.ready?.equivocation_store_ok === true &&
        runtimeIdentityMatches(report.info, genesis) &&
        runtimeIdentityMatches(report.status, genesis, false) &&
        runtimeIdentityMatches(report.consensus, genesis, false)
      );
      const heights = rpcReports.map(report => report.info.height);
      networkSynchronized = heights.every(Number.isSafeInteger) &&
        heights.every(height => height > 0) &&
        Math.max(...heights) - Math.min(...heights) <= 1 &&
        rpcReports.every(report => report.status.height === report.info.height);
      runtimeDrainPolicyVerified = rpcReports.every(report =>
        exactJson(report.info.drain_policy, CANONICAL_DRAIN_POLICY) &&
        exactJson(report.explorer.drain_policy, CANONICAL_DRAIN_POLICY)
      );
      consensusOperational = rpcReports.every(report =>
        isConsensusOperational(report.consensus, genesis)
      );
    } catch (error) {
      errors.push(error instanceof Error ? error.message : String(error));
    }
  }

  let signersOperational = false;
  const signerEvidencePath = env.EVECHAIN_BETA_SIGNER_EVIDENCE_FILE;
  if (signerEvidencePath && existsSync(signerEvidencePath)) {
    try {
      signersOperational = validSignerEvidence(readJson(signerEvidencePath), genesis);
    } catch (error) {
      errors.push(error instanceof Error ? error.message : String(error));
    }
  }

  let independentOperationVerified = false;
  const independenceEvidencePath = env.EVECHAIN_BETA_INDEPENDENCE_EVIDENCE_FILE;
  if (independenceEvidencePath && existsSync(independenceEvidencePath)) {
    try {
      independentOperationVerified = validIndependenceEvidence(
        readJson(independenceEvidencePath),
        registry
      );
    } catch (error) {
      errors.push(error instanceof Error ? error.message : String(error));
    }
  }

  const infrastructureProvisioned = rpcHealthy && rpcUrlsValid;
  const activationAuthorized = env.EVECHAIN_BETA_ACTIVATION_AUTHORIZED === "true";
  const activationConfirmed = env.EVECHAIN_BETA_ACTIVATION_CONFIRMED === "true";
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
  if (!activationAuthorized) missing.push("activation_authorized");
  if (!activationConfirmed) missing.push("activation_confirmed");

  return {
    network_status: networkStatus,
    implementation_complete: implementationComplete,
    infrastructure_provisioned: infrastructureProvisioned,
    signers_operational: signersOperational,
    manifest_quorum_verified: manifestQuorumVerified,
    rpc_healthy: rpcHealthy,
    network_synchronized: networkSynchronized,
    independent_operation_verified: independentOperationVerified,
    runtime_drain_policy_verified: runtimeDrainPolicyVerified,
    consensus_operational: consensusOperational,
    activation_authorized: activationAuthorized,
    activation_confirmed: activationConfirmed,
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
