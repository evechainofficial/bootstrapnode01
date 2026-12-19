# Evechain Beta launch readiness handoff

## Status

**Beta is NOT ACTIVE and is not READY FOR ACTIVATION.** This repository now
checks actual Core API schemas and signed consensus evidence, and fails closed
when production evidence is absent. No production RPC URLs, bootstrap peer
addresses, signer exports, or activation evidence were configured here, so no
live network operation was assessed.

## Authoritative Core source

- Repository: `https://github.com/Evechain/core`
- Inspected `main` commit: `9f61d2e5f9640f207b71b607a4d6e53dd8ccb277`
- Exact source checkout is verified by `scripts/verify-core-source.sh`.
- The release node binary built from that commit.
- `evechain-node verify-genesis --genesis-file networks/beta/genesis.json`
  passed and reported the canonical BETA identity, commitment, four signers,
  signer-set hash, and 6667-bps quorum.
- Core exposes health/readiness, network identity/status, consensus status,
  consensus certificates, and Explorer data through the APIs documented in
  `crates/evechain-api/src/server.rs` and implemented by `crates/evechain-node`.
- Core does not provide an `audit-beta-operators` CLI subcommand. The fork's
  `npm run verify-beta` performs the registry/signature audit instead.

## Canonical network preservation

The fork's `genesis.json`, `genesis.operators.json`, and
`genesis-verification.json` are byte-for-byte identical to the artifacts at
the inspected Core commit. The fork does not contain `genesis-ceremony.json`;
Core's published ceremony artifact remains untouched. No genesis, operator
record, signer identity, signature, key, or signer-set commitment was
generated or modified.

- Profile: `BETA`
- Network ID: `evechain-beta-1`
- Protocol: `vector-network/2.0.0`
- Genesis commitment:
  `9fbca912d3d2447df92d852f49e67a6c00bf1eeb58531b4213c1388fc027d3e2`
- Signer epoch: `1`; quorum: `6667` bps
- Signer-set hash:
  `722d0a22240af5ef72be78933bb2f301543cd1729b1b0e0664f8d08b9a7eb9a1`
- Four original signers, each weight `100`
- Drain policy: `0`, `10`, `20`, `30` bps

The locally tracked signer audit is a public-metadata/genesis audit only. It
does not attest that any operator controls a running signer or independent
infrastructure.

## Evidence and launch verification

`scripts/launch-verification.mjs` now follows Core's actual response shapes:

- `/healthz`, `/readyz`, `/v1/network/info`, `/v1/network/status`,
  `/v1/consensus/status`, `/v1/consensus/certificates`, and
  `/v1/explorer/network`.
- Network identity, status, connected peers, signer membership, endpoint
  identity, advertised bootstrap peers, and drain policy are checked against
  canonical data and the pinned quorum-signed manifest.
- Core-format Ed25519 supports, the 6667-bps quorum, proposal/height binding,
  consensus-parameter hash, and canonical BLAKE3 certificate ID are verified.
- Signer evidence must come from authenticated connected peer records and
  recent committed certificates. Recent, individually verified Core
  certificates must collectively show valid signed support from all four
  canonical signers; an individual weighted quorum certificate may contain
  three valid signer supports. A process-start test or a JSON boolean does
  not count.
- Independence files require signatures from each registered operator node
  identity, distinct host/fault-domain/provider-account/public P2P host claims,
  and infrastructure-provider signatures against separately pinned provider
  keys. Those addresses must also be observed on connected peers.
- Activation authorization requires four signatures from the canonical
  signer keys, bound to the exact verified manifest hash, sequence, and
  predecessor. External confirmation is accepted only with a signature from
  the separately pinned trusted verifier public key, bound to the live
  committed height and latest verified certificate.
- Manually set activation booleans are ignored. No activation authorization,
  external confirmation, or trusted verifier key is configured in this
  repository.

The local run reported `NOT ACTIVE`. It found no pinned production manifest,
live RPCs, connected signer peers, verified certificates, or signed operator
infrastructure attestations. No activation authorization or external
verification was supplied.

`scripts/verify-canonical-beta-signers.sh`, when run by an authorized operator
with all four original private exports, creates a temporary test-only
manifest. Its fabricated test endpoints are confined to that temporary
startup test and are never exported as launch evidence. Its only success
output describes local process startup and shutdown. It was not run here:
the four private-key archives and passphrase files are unavailable.

## Deployment source and image

No immutable digest for a published Core node image could be verified in this
session: the package metadata API requires `read:packages`, and an anonymous
GHCR manifest request returned HTTP 401. The official Core source does include
`deploy/Dockerfile.node`, and a release build from the exact inspected commit
succeeded. The Compose templates therefore build that pinned source checkout
and use a commit-labelled local image rather than an unverified `latest` tag.
No production container image was built or deployed; no image digest is
available to report.

The deployment templates now explicitly enable P2P, require at least two
bootstrap peers, use persistent volumes, mount host-held key material
read-only, bind node APIs to host loopback, and configure each RPC API through
its own HTTPS reverse proxy. The templates are one node per host, not a
four-signer single-host topology. Compose CLI validation could not be run in
this environment because Docker Compose was not installed; YAML syntax was
parsed successfully. No infrastructure was provisioned.

## Operator actions still required

1. Each of the four existing signer operators must securely locate their
   original signer/node identity exports and passphrases; do not recreate or
   rotate keys. Keep each operator's material on their own host.
2. Provide four independently operated, persistent signer hosts and approved
   public P2P addresses. Provide at least two reachable bootstrap peers with
   their real Core peer IDs.
3. Provide at least two distinct, operator-approved public HTTPS RPC URLs on
   independently operated hosts, plus public DNS, TLS, firewall access,
   monitoring, and persistent storage.
4. On each host, obtain the exact official Core commit above and run
   `bash scripts/verify-core-source.sh "$EVECHAIN_CORE_DIR"` before building
   or starting its role-specific Compose service.
5. Only after all operators approve the actual endpoint/peer data, create
   and sign a production NetworkManifest v2 using the existing four signer
   keys. Independently pin its hash, sequence, and predecessor; verify it with
   the Core Rust verifier. Never use the temporary test manifest for this.
6. Supply signed operator infrastructure attestations and independently
   verifiable evidence of the actual hosts/fault domains and key custody.
7. Verify all four signer identities and live peer connections, synchronized
   nonzero RPC heights, canonical signer weights, latest quorum certificates,
   committed proposals, and runtime drain policy from live Core endpoints.
8. Configure trusted activation authorization and an external verifier; then
   obtain the required explicit activation approval and independently confirm
   the resulting network status.

Do not treat this Codespace, GitHub Actions, a local Docker network, a running
process, health checks, or passing tests as production infrastructure or
network activation.

## Validation record

- `npm ci`: passed; zero reported vulnerabilities.
- `npm test`: passed after the evidence changes.
- `npm run verify-beta`: passed for canonical genesis/operator registry only.
- `npm run launch-check -- --require-not-active`: passed; status was `NOT ACTIVE`.
- Core `verify-genesis`: passed with the canonical commitment and signer set.
- `verify-canonical-drain-policy.sh` against the pinned Core checkout: passed.
- Core release build: passed.
- Core Rust tests for `evechain-core` drain policy, `evechain-consensus`,
  `evechain-storage`, `evechain-node`, `evechain-api`, and
  `evechain-types`: passed.
- Official Core node release build: passed.
- Docker Compose configuration validation for all three node roles and their
  manifest overlays: passed with a SHA-256-verified Docker Compose binary.
- Signer startup test: not run because the four existing private exports are
  unavailable.
- Public RPCs, bootstrap peers, live peer connectivity, quorum certificates,
  production manifest, operator independence, and activation: not available
  or not verified.
