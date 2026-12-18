# Evechain Core adoption handoff

## Purpose

This package prepares the implementation in
`roqqu975/bootstrapnode01` for review and eventual adoption into
`Evechain/core`. It does not claim that this working repository is owned by,
maintained by, or automatically synchronized with Evechain.

The working repository contains deployment and verification integration.
The official Core repository remains the compatibility reference and the
preferred location for Rust runtime functionality.

## Current status

- Canonical Beta genesis and signer registry are preserved.
- The canonical genesis commitment is
  `9fbca912d3d2447df92d852f49e67a6c00bf1eeb58531b4213c1388fc027d3e2`.
- Four existing signer identities and public keys are validated.
- The canonical drain policy is validated and verified through the accessible
  Core runtime.
- Manifest verification, operator auditing, launch status, and deployment
  templates are implemented.
- No public infrastructure has been provisioned by this work.
- No production manifest has been published.
- No independent operator control or custody has been evidenced.
- Beta remains `NOT ACTIVE`.

## Architecture mapping

### Working repository

| File | Purpose | Adoption location |
| --- | --- | --- |
| `lib/beta-manifest.mjs` | Node-side manifest verification | Evechain Node console/runtime, not Core |
| `scripts/verify-beta.mjs` | Deployment-side canonical genesis and registry audit | Deployment tooling; keep separate from Core |
| `scripts/launch-verification.mjs` | Fail-closed external launch status report | Deployment tooling |
| `scripts/verify-canonical-beta-signers.sh` | Private-key availability, manifest signing, signer startup and invalid-signature checks | Operator or CI-only tooling; never commit secrets |
| `scripts/verify-canonical-drain-policy.sh` | Invokes the accessible Core runtime with canonical values | Adoption test harness |
| `scripts/verify-core-runtime.sh` | Runs official Core runtime, consensus, storage, node and API tests | Maintainer CI/test command |
| `deploy/*` | One-host signer, seed, RPC and manifest overlays | Deployment repository or official deployment docs |
| `networks/beta/*` | Canonical genesis, operator registry, verification and audit artifacts | Core network artifacts, if maintainers confirm they are not already present |

### Accessible official Core architecture

The accessible local Core checkout currently contains:

- `crates/evechain-types/src/network_manifest.rs`
- `crates/evechain-node/src/operator_audit.rs`
- `crates/evechain-node/src/genesis_assembly.rs`
- `crates/evechain-node/src/main.rs`
- `crates/evechain-types/src/token.rs`
- `crates/evechain-core/src/token.rs`
- `crates/evechain-consensus/src/quorum.rs`
- `crates/evechain-consensus/src/membership.rs`
- `crates/evechain-consensus/src/support.rs`
- `crates/evechain-consensus/src/certificate.rs`
- `crates/evechain-storage/src/database.rs`
- `crates/evechain-storage/src/recovery.rs`
- `crates/evechain-node/src/lifecycle.rs`
- `crates/evechain-api/src/routes/network.rs`
- `crates/evechain-api/src/routes/explorer.rs`
- `deploy/docker-compose.beta-signer.yml`
- `deploy/docker-compose.beta-seed.yml`
- `deploy/docker-compose.beta-rpc.yml`
- `deploy/docker-compose.beta-manifest-signer.yml`
- `deploy/docker-compose.beta-manifest-seed.yml`
- `deploy/docker-compose.beta-manifest-rpc.yml`

The accessible local Core checkout also contains commits:

- `de77884eeff943233ba5d37793cf51700bc216b3`
- `da41d521f3223ce3fbc476cefacf48abdde12506`

Maintainers must verify whether those commits are in the official repository
before adopting or cherry-picking anything.

## Required Core integration changes

No source change in this working repository should be copied blindly into
Core. The Core Rust implementation already provides the canonical runtime
components.

Before adoption:

1. Compare the accessible Core checkout with the official `Evechain/core`
   `main`.
2. Confirm the manifest, registry audit, genesis assembly and runtime trust
   changes are present in official Core.
3. If they are absent, review the exact Rust files listed above rather than
   copying the JavaScript verifier into Core.
4. Adopt `lib/beta-manifest.mjs` only into the Evechain Node console/runtime
   where a JavaScript verifier is required.
5. Keep operator metadata and launch orchestration deployment-specific.

## Genesis and signer compatibility

The canonical genesis must remain:

- Profile: `BETA`
- Network ID: `evechain-beta-1`
- Protocol: `vector-network/2.0.0`
- Genesis commitment:
  `9fbca912d3d2447df92d852f49e67a6c00bf1eeb58531b4213c1388fc027d3e2`
- Signer epoch: 1
- Quorum threshold: 6667 bps
- Signer set hash:
  `722d0a22240af5ef72be78933bb2f301543cd1729b1b0e0664f8d08b9a7eb9a1`
- Four signers, each weight 100

Do not regenerate genesis or replace signer identities. The operator registry
must match the genesis signer IDs, node IDs, signer public keys, weights,
node public keys, peer IDs and operator signatures.

## Runtime drain policy

Canonical values:

| Scope | BPS |
| --- | --- |
| Same wallet | 0 |
| Different wallets, same region | 10 |
| Different regions, same space | 20 |
| Different spaces | 30 |

Core runtime integration points:

- `evechain-types/src/token.rs`: `DrainPolicy::rate_for_scope`,
  `DrainPolicy::compute_drain`, fail-closed unconfigured handling.
- `evechain-core/src/token.rs`: `compute_scope_drain` derives the transfer
  scope and applies the runtime policy.
- `evechain-core/src/state.rs`: stores the genesis drain policy.
- `evechain-node/src/config.rs`: rejects configuration conflicts with genesis.

The working repository's `verify-canonical-drain-policy.sh` invokes the
accessible Core runtime and verifies the exact canonical values. It does not
prove that a public network is active.

## Manifest and signature verification

Core's canonical Rust verifier is
`crates/evechain-types/src/network_manifest.rs`.

The verifier must enforce:

- Manifest version 2.
- Canonical profile, network ID, genesis commitment, protocol version,
  signer epoch and signer-set hash.
- Quorum threshold 6667.
- Positive sequence.
- Valid issued/expiry timestamps.
- Sequence 1 predecessor `null`.
- Later sequence with a pinned 64-character predecessor hash.
- Two distinct safe public HTTPS RPC providers.
- Two distinct bootstrap peer identities.
- Exact manifest hash pin.
- Ed25519 signatures against trusted signer public keys.
- 6667-bps weighted quorum.
- Duplicate signer rejection.

The working repository's JavaScript verifier mirrors this behavior for Node
console integration. It must not replace the Rust verifier in Core.

## Tests and CI

Working repository:

```sh
npm ci
npm test
npm run verify-beta
npm run launch-check -- --require-not-active
```

Accessible Core runtime:

```sh
EVECHAIN_CORE_DIR=/path/to/core npm run verify-canonical-drain
EVECHAIN_CORE_DIR=/path/to/core npm run verify-core-runtime
EVECHAIN_CORE_DIR=/path/to/core npm run verify-signers
```

`verify-signers` requires the four private key archives and passphrases to be
present in the working repository's excluded local export directories.
It creates a test-only manifest and does not publish it.

The GitHub Actions workflow must run:

- `npm ci`
- `npm test`
- canonical genesis and registry audit
- exact signer audit comparison
- manifest verification when a tracked manifest is present
- fail-closed launch status with `--require-not-active`
- secret-file tracking checks

## Deployment

Use `deploy/beta-signer-compose.yml`, `beta-seed-compose.yml`,
`beta-rpc-compose.yml`, and the manifest overlays. The templates require:

- A verified Evechain Core node image digest.
- A canonical genesis file.
- A unique node identity per host.
- A unique signer key and passphrase per signer host.
- Persistent storage volumes.
- Public DNS and P2P addresses.
- Public TLS for RPC.
- Restart policies and monitoring.
- Independent operator authorization.

Do not create paid resources or financial commitments without explicit
authorization. Codespaces and GitHub Actions are test environments and do not
provide permanent independent infrastructure.

## Environment variables

Core runtime:

- `EVECHAIN_ID=evechain-beta-1`
- `EVECHAIN_PROFILE=BETA`
- `EVECHAIN_NAME=Evechain Beta`
- `EVECHAIN_PROTOCOL_VERSION=vector-network/2.0.0`
- `EVECHAIN_WEB4_ENABLED=true`
- `EVECHAIN_GENESIS_FILE`
- `EVECHAIN_NETWORK_MANIFEST_FILE`
- `EVECHAIN_NODE_IDENTITY`
- `EVECHAIN_SIGNER_KEY_PATH`
- `EVECHAIN_KEY_PASSPHRASE_FILE`
- `EVECHAIN_STORAGE_PATH`
- `EVECHAIN_QUORUM_THRESHOLD_BPS=6667`
- `EVECHAIN_ENABLE_SIGNER`
- `EVECHAIN_ENABLE_P2P`
- `EVECHAIN_ENABLE_PUBLIC_API`

Launch verification:

- `EVECHAIN_BETA_RPC_URLS`
- `EVECHAIN_BETA_MANIFEST_FILE`
- `EVECHAIN_BETA_MANIFEST_HASH`
- `EVECHAIN_BETA_MANIFEST_SEQUENCE`
- `EVECHAIN_BETA_MANIFEST_PREVIOUS_HASH`
- `EVECHAIN_BETA_SIGNER_EVIDENCE_FILE`
- `EVECHAIN_BETA_INDEPENDENCE_EVIDENCE_FILE`
- `EVECHAIN_BETA_ACTIVATION_AUTHORIZED`
- `EVECHAIN_BETA_ACTIVATION_CONFIRMED`
- `EVECHAIN_SIGNER_EVIDENCE_OUTPUT`

The launch verifier fails closed. Configuration alone does not set a condition
to true.

## Security

- Never commit private key archives or passphrases.
- Keep private key and passphrase files on the corresponding operator host.
- Use strict permissions and encrypted key envelopes.
- Do not print private key material or passphrases.
- Do not place multiple consensus signers under one operator/fault domain.
- Do not fabricate operator attestations or production endpoints.
- Use independent manifest hash, sequence and predecessor pins.
- Require public HTTPS endpoints and reject private, loopback and placeholder
  addresses.
- Require TLS for public RPC.
- Keep signer API ports private unless explicitly approved.

## Migration and rollback

- Never generate a new genesis.
- Never replace signer identities or keys.
- Never change canonical network ID or commitment.
- Use monotonic manifest sequence numbers.
- Sequence 1 requires no predecessor.
- Later sequences require the exact verified predecessor manifest hash.
- If a manifest is invalid, do not replace a previously verified manifest.
- A successor manifest must be signed with the trusted signer quorum and
  independently pinned before publication.
- Rollback is only permitted to a previously verified manifest with a valid
  sequence and predecessor chain.

## Outstanding maintainer decisions

The following cannot be completed without authorized human action:

- Independent operator control and key custody.
- Independent infrastructure and process isolation.
- Public persistent compute.
- Public DNS names and TLS certificates.
- Public RPC endpoint addresses.
- Public bootstrap peer addresses.
- Production manifest signing by all four operators.
- Independent manifest hash, sequence and predecessor approval.
- Activation authorization.
- Official Core adoption and release tagging.

## Exact integration instructions

1. Confirm official Core `main` and the local commit set.
2. Review the Rust manifest verifier and operator audit in Core.
3. Add the JavaScript verifier to the Evechain Node console only if needed.
4. Keep deployment launch verification and signer evidence outside Core.
5. Re-run all working repository tests and official Core tests.
6. Validate the canonical genesis, signer registry and drain policy.
7. Create a production manifest only from operator-approved endpoint data.
8. Obtain genuine signatures from the four existing signer keys.
9. Independently pin manifest hash, sequence and predecessor.
10. Provision independent infrastructure and persistent storage.
11. Verify public RPC, bootstrap, synchronization and consensus.
12. Obtain activation authorization.
13. Execute the activation procedure and verify externally.

Until steps 7-13 are complete, the network status is `NOT ACTIVE`.
