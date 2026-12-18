import test from "node:test";
import assert from "node:assert/strict";
import {
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  auditBetaOperatorRegistry,
  main,
  verifyTrustedGenesis
} from "../scripts/verify-beta.mjs";

const genesis = JSON.parse(readFileSync("networks/beta/genesis.json", "utf8"));
const registry = JSON.parse(readFileSync("networks/beta/genesis.operators.json", "utf8"));
const publicMetadataSources = [
  ".evechain-private-export/operator-metadata.json",
  ".evechain-additional-signers-export/beta-operator-b2a19fdc4b9cb1c0/operator-metadata.json",
  ".evechain-additional-signers-export/beta-operator-c977291f7a1b6926/operator-metadata.json",
  ".evechain-additional-signers-export/beta-operator-e9f6058e80952c98/operator-metadata.json"
];

function writePublicMetadataFiles(tempDir, override) {
  return publicMetadataSources.map((source, index) => {
    const metadata = JSON.parse(readFileSync(source, "utf8"));
    override?.(metadata, index);
    const path = join(tempDir, `metadata-${index}.json`);
    writeFileSync(path, JSON.stringify(metadata));
    return path;
  });
}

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
  const tempDir = mkdtempSync(join(tmpdir(), "beta-audit-signature-"));
  try {
    const files = writePublicMetadataFiles(tempDir, (metadata, index) => {
      if (index === 1) metadata.operator_signature = "00".repeat(64);
    });
    const report = await auditBetaOperatorRegistry(genesis, tampered, files);
    assert.equal(report.valid, false);
    assert.equal(
      report.signers[0].checks.operator_metadata_signature_valid,
      false
    );
  } finally {
    rmSync(tempDir, { recursive: true });
  }
});

test("the canonical drain policy is exact and tampering is rejected", () => {
  assert.deepEqual(genesis.drain_policy, {
    policy_version: 1,
    same_wallet: { status: "CONFIGURED_BPS", bps: 0 },
    different_wallets_same_region: { status: "CONFIGURED_BPS", bps: 10 },
    different_regions_same_space: { status: "CONFIGURED_BPS", bps: 20 },
    different_spaces: { status: "CONFIGURED_BPS", bps: 30 }
  });
  const tampered = structuredClone(genesis);
  tampered.drain_policy.different_spaces.bps = 31;
  assert.throws(
    () => verifyTrustedGenesis(tampered),
    /canonical Beta genesis policy mismatch/
  );
});

test("public metadata signatures and operator count must match the registry", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "beta-audit-"));
  try {
    const files = writePublicMetadataFiles(tempDir, (metadata, index) => {
      if (index === 2) metadata.operator_signature = "00".repeat(64);
    });
    await assert.rejects(
      auditBetaOperatorRegistry(genesis, registry, files),
      /public metadata mismatch/
    );

    const extra = JSON.parse(readFileSync(publicMetadataSources[1], "utf8"));
    extra.operator_id = "extra-operator";
    const extraPath = join(tempDir, "metadata-extra.json");
    writeFileSync(extraPath, JSON.stringify(extra));
    await assert.rejects(
      auditBetaOperatorRegistry(genesis, registry, [...files, extraPath]),
      /operator count/
    );
  } finally {
    rmSync(tempDir, { recursive: true });
  }
});

test("manifest verification requires independent sequence and hash pins", async () => {
  await assert.rejects(
    main(["--manifest-file", "networks/beta/genesis.json"]),
    /missing independent manifest pin/
  );
});
