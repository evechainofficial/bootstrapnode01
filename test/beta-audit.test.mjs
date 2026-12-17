import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  auditBetaOperatorRegistry,
  verifyTrustedGenesis
} from "../scripts/verify-beta.mjs";

const genesis = JSON.parse(readFileSync("networks/beta/genesis.json", "utf8"));
const registry = JSON.parse(readFileSync("networks/beta/genesis.operators.json", "utf8"));

test("the committed canonical Beta genesis and four signer registry validate", async () => {
  const trusted = verifyTrustedGenesis(genesis);
  assert.equal(trusted.commitment, "9fbca912d3d2447df92d852f49e67a6c00bf1eeb58531b4213c1388fc027d3e2");
  assert.equal(trusted.signerSetHash, "722d0a22240af5ef72be78933bb2f301543cd1729b1b0e0664f8d08b9a7eb9a1");

  const report = await auditBetaOperatorRegistry(genesis, registry);
  assert.equal(report.valid, true);
  assert.equal(report.signer_count, 4);
  assert.ok(report.signers.every(signer =>
    signer.valid &&
    signer.operator_control === "NOT_ESTABLISHED" &&
    signer.signer_process === "NOT_VERIFIED"
  ));
});

test("the signer audit rejects a tampered operator signature", async () => {
  const tampered = structuredClone(registry);
  tampered.operators[0].operator_signature = "00".repeat(64);
  const report = await auditBetaOperatorRegistry(genesis, tampered);
  assert.equal(report.valid, false);
  assert.equal(
    report.signers[0].checks.operator_metadata_signature_valid,
    false
  );
});
