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
```

The verifier checks the canonical genesis commitment, drain policy, quorum,
four-signer set hash, public operator metadata, operator signatures, node and
peer identities, and the committed signer audit. It verifies a published
`networks/beta/network-manifest.json` when one is present.

Beta launch remains pending until a quorum-signed manifest is published,
independent RPC provider health and synchronization are verified, and
independent operator custody and infrastructure are evidenced.