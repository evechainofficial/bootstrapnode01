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

The launch verifier requires actual RPC endpoints for infrastructure,
synchronization, runtime drain policy and consensus checks. It additionally
requires external signer and independence evidence files.

## Core adoption

See [Evechain Core adoption handoff](docs/EVECHAIN_CORE_ADOPTION_HANDOFF.md)
for the architecture mapping, exact Core integration points, deployment
instructions, security requirements, migration/rollback guidance and
outstanding maintainer decisions.