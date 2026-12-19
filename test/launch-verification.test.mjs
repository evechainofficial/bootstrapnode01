import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { launchVerification } from "../scripts/launch-verification.mjs";
import { CANONICAL_DRAIN_POLICY } from "../scripts/launch-verification.mjs";

function response(body) {
  return new Response(JSON.stringify(body), {
    status: 200,
    headers: { "content-type": "application/json" }
  });
}

const publicLookup = async () => [{ address: "1.1.1.1", family: 4 }];

function healthyFetch({ wrongDrain = false, noConsensus = false, height = 10 } = {}) {
  return async input => {
    const url = new URL(input);
    const base = {
      profile: "BETA",
      network_id: "evechain-beta-1",
      protocol_version: "vector-network/2.0.0",
      genesis_commitment: "9fbca912d3d2447df92d852f49e67a6c00bf1eeb58531b4213c1388fc027d3e2",
      epoch: 1,
      quorum_threshold_bps: 6667,
      signer_count: 4,
      height,
      node_id: "rpc-node",
      peer_id: "12D3KooWFYyUtRTbWjUfBbvXRXSgtEep2siEyiAfVoqgkY1To9vt",
      bootstrap_peers: [],
      state_root: "a".repeat(64),
      drain_policy: wrongDrain
        ? { ...CANONICAL_DRAIN_POLICY, different_spaces: { status: "CONFIGURED_BPS", bps: 31 } }
        : CANONICAL_DRAIN_POLICY
    };
    if (url.pathname === "/healthz") {
      return response({
        healthy: true,
        storage_ok: true,
        wal_consistency_ok: true,
        equivocation_store_ok: true
      });
    }
    if (url.pathname === "/readyz") {
      return response({
        ready: true,
        storage_ok: true,
        wal_consistency_ok: true,
        equivocation_store_ok: true
      });
    }
    if (url.pathname === "/v1/network/info") return response(base);
    if (url.pathname === "/v1/network/status") return response({ ...base, height });
    if (url.pathname === "/v1/consensus/status") {
      return response({
        ...base,
        required_weight: 267,
        total_active_weight: 400,
        signer_set_hash: "722d0a22240af5ef72be78933bb2f301543cd1729b1b0e0664f8d08b9a7eb9a1",
        signers: [
          {
            signer_id: "signer_6dc0efaf075c662c",
            node_id: "nod_739c99783884102321214b5a",
            signer_pubkey_hex: "6dc0efaf075c662c0599c0d602d49db5f31ee74fb92f05ecb5e5f64ab5c6a7fd",
            weight: 100,
            active: true,
            joined_epoch: 1
          },
          {
            signer_id: "signer_280fea6271daf58f",
            node_id: "nod_798742fb3fba576c0605a3c5",
            signer_pubkey_hex: "280fea6271daf58fe0d1a9260d91e2f754b0026cb581a5ff1c4daf267821c1ab",
            weight: 100,
            active: true,
            joined_epoch: 1
          },
          {
            signer_id: "signer_b79bacaa1de497d2",
            node_id: "nod_d847679e1532b52a4ecf0f89",
            signer_pubkey_hex: "b79bacaa1de497d2ce6ec145c58485cb3571f4c92ed2bb1fed25b2bb7cb11d60",
            weight: 100,
            active: true,
            joined_epoch: 1
          },
          {
            signer_id: "signer_ff6162ac2693c473",
            node_id: "nod_92d7c2aa2ca893cd6c624bb2",
            signer_pubkey_hex: "ff6162ac2693c473c77bcb2a81abd85e6160634373dd347f74500db83cc28dbf",
            weight: 100,
            active: true,
            joined_epoch: 1
          }
        ],
        certificate_count: noConsensus ? 0 : 1,
        proposals_committed: noConsensus ? 0 : 1
      });
    }
    if (url.pathname === "/v1/consensus/certificates") {
      return response({ count: 0, certificates: [] });
    }
    if (url.pathname === "/v1/explorer/network") {
      return response({
        drain_policy: base.drain_policy,
        network_info: base,
        status: { ...base },
        certificates: [],
        peers: { connected_p2p_peers: [] }
      });
    }
    return new Response("not found", { status: 404 });
  };
}

test("launch verification fails closed without actual network evidence", async () => {
  const report = await launchVerification({});
  assert.equal(report.network_status, "NOT ACTIVE");
  assert.equal(report.implementation_complete, true);
  assert.equal(report.infrastructure_provisioned, false);
  assert.equal(report.beta_active, false);
});

test("runtime drain policy mismatch prevents network readiness", async () => {
  const report = await launchVerification({
    EVECHAIN_BETA_RPC_URLS: "https://rpc-a.evechain.org,https://rpc-b.evechain.org"
  }, {
    fetchImpl: healthyFetch({ wrongDrain: true }),
    lookupImpl: publicLookup
  });

  assert.equal(report.rpc_healthy, false);
  assert.equal(report.runtime_drain_policy_verified, false);
  assert.equal(report.network_status, "NOT ACTIVE");
});

test("unsafe or duplicate RPC URLs prevent infrastructure readiness", async () => {
  const unsafe = await launchVerification({
    EVECHAIN_BETA_RPC_URLS:
      "http://rpc-a.evechain.org,https://rpc-b.evechain.org"
  }, {
    fetchImpl: healthyFetch(),
    lookupImpl: publicLookup
  });
  assert.equal(unsafe.rpc_healthy, false);
  assert.equal(unsafe.infrastructure_provisioned, false);

  const duplicate = await launchVerification({
    EVECHAIN_BETA_RPC_URLS:
      "https://rpc-a.evechain.org,https://rpc-a.evechain.org"
  }, {
    fetchImpl: healthyFetch(),
    lookupImpl: publicLookup
  });
  assert.equal(duplicate.rpc_healthy, false);
  assert.equal(duplicate.infrastructure_provisioned, false);
});

test("missing consensus progress prevents network readiness", async () => {
  const report = await launchVerification({
    EVECHAIN_BETA_RPC_URLS: "https://rpc-a.evechain.org,https://rpc-b.evechain.org"
  }, {
    fetchImpl: healthyFetch({ noConsensus: true }),
    lookupImpl: publicLookup
  });
  assert.equal(report.rpc_healthy, false);
  assert.equal(report.consensus_operational, false);
  assert.equal(report.network_status, "NOT ACTIVE");
});

test("manual signer, independence, and activation booleans are not launch evidence", async () => {
  const directory = mkdtempSync(join(tmpdir(), "evechain-launch-evidence-"));
  try {
    const signerEvidence = join(directory, "signers.json");
    const independenceEvidence = join(directory, "independence.json");
    writeFileSync(signerEvidence, JSON.stringify({
      signers: Array.from({ length: 4 }, (_, index) => ({
        signer_id: `signer_${index}`,
        private_key_available: true,
        process_started: true,
        peer_connected: true,
        valid_message_signed: true,
        invalid_message_rejected: true,
        quorum_participation: true
      }))
    }));
    writeFileSync(independenceEvidence, JSON.stringify({
      operators: Array.from({ length: 4 }, () => ({
        operator_control: true,
        infrastructure_independence: true,
        key_custody: true,
        process_independence: true
      }))
    }));

    const report = await launchVerification({
      EVECHAIN_BETA_RPC_URLS: "https://rpc-a.evechain.org,https://rpc-b.evechain.org",
      EVECHAIN_BETA_SIGNER_EVIDENCE_FILE: signerEvidence,
      EVECHAIN_BETA_INDEPENDENCE_EVIDENCE_FILE: independenceEvidence,
      EVECHAIN_BETA_ACTIVATION_AUTHORIZED: "true",
      EVECHAIN_BETA_ACTIVATION_CONFIRMED: "true"
    }, {
      fetchImpl: healthyFetch(),
      lookupImpl: publicLookup
    });

    assert.equal(report.signers_operational, false);
    assert.equal(report.independent_operation_verified, false);
    assert.equal(report.activation_authorized, false);
    assert.equal(report.activation_confirmed, false);
    assert.equal(report.network_status, "NOT ACTIVE");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});
