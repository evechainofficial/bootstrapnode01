# bootstrapnode01

This repository preserves the four public Evechain Beta signer identities and
their canonical genesis commitment. It also contains the focused audit and
manifest verification implementation ported from the earlier Core and Node
workspaces.

The committed signer registry is public metadata only. It does not establish
independent infrastructure, operator custody, or signer-process access. Those
claims require evidence outside this repository.

## Verification

```sh
npm ci
npm test
npm run verify-beta
npm run launch-check -- --require-not-active
```

The verifier checks the canonical genesis commitment, drain policy, quorum,
four-signer set hash, public operator metadata, operator signatures, node and
peer identities, and the committed signer audit. It verifies a published
`networks/beta/network-manifest.json` when one is present.

Beta launch remains pending until a quorum-signed manifest is published,
independent RPC provider health and synchronization are verified, and
independent operator custody and infrastructure are evidenced.

## Launch verification

`npm run launch-check` reports each launch condition separately and fails
closed. It does not mark a condition complete merely because configuration
exists. The current repository status is `NOT ACTIVE`.

The launch verifier requires a quorum-signed manifest with independently
pinned sequence/hash, public RPC DNS, authenticated signer peers, and Core API
evidence including verifiable quorum-certificate signatures and committed
state. Operator independence requires signed attestations bound to observed
public P2P addresses. Four hand-written booleans or a local process-start test
cannot establish launch readiness.

Activation additionally requires a four-signer authorization bound to the
verified manifest and a confirmation signed by a separately pinned external
verifier. No activation booleans are accepted as evidence.

The current deployment templates build through the official Core
`Dockerfile.node` from the exact pinned Core Git commit; they do not pull an
unverified `latest` image. No production image digest is published or
available in this checkout, and no production deployment has been made.

## Core adoption

See [Evechain Core adoption handoff](docs/EVECHAIN_CORE_ADOPTION_HANDOFF.md)
for the architecture mapping, exact Core integration points, deployment
instructions, security requirements, migration/rollback guidance and
outstanding maintainer decisions.