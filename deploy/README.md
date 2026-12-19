# Beta deployment templates

These files are deployment-specific templates for the official Evechain Core
runtime. They are not a competing blockchain implementation.

- `beta-signer-compose.yml`: one signer process per host.
- `beta-seed-compose.yml`: one bootstrap seed per host.
- `beta-rpc-compose.yml`: one full-node RPC process per host.
- `beta-manifest-*.yml`: apply only after an independently pinned,
  quorum-signed NetworkManifest is available.
- `operator.env.example`: private per-operator values; never commit a filled copy.
- `Caddyfile`: public HTTPS reverse-proxy template.

The official Core `main` inspected for these templates is pinned to commit
`9f61d2e5f9640f207b71b607a4d6e53dd8ccb277`. No verified published image
digest was available during this work. Core provides `deploy/Dockerfile.node`,
so operators can build from the exact official source commit instead of
deploying an unverified tag. The generated local tag is only a build label;
the source checkout is the immutable input.

Before any build or deployment:

1. Clone `https://github.com/Evechain/core` and check out the pinned commit.
2. Set `EVECHAIN_CORE_DIR` to that checkout and run
   `bash scripts/verify-core-source.sh "$EVECHAIN_CORE_DIR"`.
3. Configure distinct public P2P multiaddresses, real bootstrap peer IDs, and
   a separately approved HTTPS API URL on each host.
4. Verify the canonical genesis commitment and signer registry.
5. Have each of the four existing signers use its own independently operated
   host and existing identity/key custody. Never copy key material between
   operators or into this repository.
6. Configure public DNS, firewall rules, persistent storage, TLS, and
   monitoring. Bind the node API to host loopback; expose RPC only through
   the intended TLS reverse proxy. Do not proxy a signer's private API.
7. Configure at least two real, reachable bootstrap peers and two distinct
   public RPC providers approved by their operators.
8. Do not apply a manifest overlay until the manifest hash, sequence, and
   predecessor hash have been independently pinned.

Build and run each role on its own authorized host using the corresponding
Compose file. The Compose build uses the official Core Dockerfile and requires
the exact pinned checkout. Do not combine the four signer services on one
host or operator fault domain. Codespaces and GitHub Actions are not
production infrastructure.

The signer startup check is a local process-start/shutdown test only. Its
temporary test manifest and mock addresses are not launch evidence. Network
membership, authenticated P2P connections, signed quorum certificates,
committed state, operator attestations, and activation authorization must be
verified independently from live Core endpoints before any readiness or
activation claim.

## Operator signing and launch sequence

Use the existing canonical genesis and only endpoint data approved by the
operators. Do not copy private key material to a shared host:

1. Each signer operator checks out the pinned Core source on their own host,
   verifies it with `bash scripts/verify-core-source.sh "$EVECHAIN_CORE_DIR"`,
   and keeps their existing key export and passphrase local.
2. The designated manifest coordinator prepares RPC endpoint and bootstrap
   peer JSON files from actual operator-approved values. Create sequence 1
   without a predecessor; create later sequences with the exact previous
   manifest hash:

   ```sh
   "$EVECHAIN_CORE_DIR/target/release/evechain-node" create-manifest \
     --genesis-file /secure/path/genesis.json \
     --rpc-endpoints-file /secure/path/approved-rpc-endpoints.json \
     --bootstrap-peers-file /secure/path/approved-bootstrap-peers.json \
     --sequence "$APPROVED_SEQUENCE" \
     --previous-manifest-hash "$APPROVED_PREVIOUS_HASH" \
     --output /secure/path/network-manifest.json
   ```

   For sequence 1, omit `--previous-manifest-hash`; the predecessor must be
   `null`.
3. Each of the four existing signer operators reviews the same manifest and
   signs it on their own secure host. Use each operator's existing signer ID,
   key file, and protected passphrase file:

   ```sh
   EVECHAIN_KEY_PASSPHRASE_FILE=/secure/path/key-passphrase \
     "$EVECHAIN_CORE_DIR/target/release/evechain-node" sign-manifest \
       --manifest-file /secure/path/network-manifest.json \
       --genesis-file /secure/path/genesis.json \
       --signer-key /secure/path/existing-signer-key.json \
       --signer-id "$EXISTING_SIGNER_ID"
   ```
4. Verify the four-signature result using Core:

   ```sh
   "$EVECHAIN_CORE_DIR/target/release/evechain-node" verify-manifest \
     --genesis-file /secure/path/genesis.json \
     --manifest-file /secure/path/network-manifest.json
   ```

   Independently pin its exact BLAKE3 hash, sequence, and predecessor in the
   launch verifier's protected configuration. Do not apply a manifest overlay
   until every signer has reviewed the endpoint and peer data.
5. On each separate signer, seed, or RPC host, run the matching Compose role
   with its locally protected env file and manifest overlay:

   ```sh
   docker compose --env-file /secure/path/operator.env \
     -f deploy/beta-rpc-compose.yml \
     -f deploy/beta-manifest-rpc.yml up -d --build
   ```

   Use the signer/seed Compose file and matching overlay for those roles.
   Never start four signers on one host. Run the two public RPC endpoints on
   distinct operator-approved hosts; keep each node API on loopback behind
   its own TLS reverse proxy.
6. On a separate verifier host, provide the signed infrastructure
   attestations, manifest pins, RPC URLs, four-signer activation
   authorization, and the trusted external verifier's public-key pin. Run
   `npm run launch-check`. Do not treat a health check, process status, or a
   user-set boolean as activation evidence.

The launch verifier's signed evidence uses canonical JSON (recursively sorted
keys, UTF-8 bytes) and Ed25519. The operator attestation file is
`{"version":1,"attestations":[...]}`; it requires one record per canonical
operator with `operator_id`, `signer_id`, `node_id`, `peer_id`,
`public_p2p_address`, `host_id`, `fault_domain_id`, `provider_account_id`,
`region`, `key_custody_method`, `infrastructure`, `issued_at_ms`, and
`signature`. Each outer record is signed by that operator's existing
registered node identity key under
`evechain/beta-infrastructure-attestation/v1`. `infrastructure` must contain
`provider_key_id`, `resource_id`, `host_id`, `fault_domain_id`,
`provider_account_id`, `region`, `issued_at_ms`, and `signature`. The inner
record must be signed under
`evechain/beta-provider-infrastructure-attestation/v1` by a provider public
key in the separately maintained `EVECHAIN_BETA_INFRASTRUCTURE_TRUST_KEYS_FILE`
(`{"keys":[{"key_id":"...","public_key_hex":"..."}]}`). The four provider
trust keys must be pinned through an independent approval process and must be
distinct; an operator-signed statement alone does not establish a cloud host
or fault domain.

The launch verifier checks recent Core certificates cryptographically and
requires signed support from all four canonical signers across the recent
certificate set. An individual certificate may legitimately satisfy Core's
weighted quorum with three signers; the verifier does not fabricate a
four-signature requirement for each certificate.

The activation authorization document is bound to the exact manifest hash,
sequence, and predecessor and requires all four canonical signer signatures
under `evechain/beta-activation-authorization/v1`. The external confirmation
is bound to the network identity, manifest, current committed height, and
latest verified certificate, and is signed under
`evechain/beta-external-activation-confirmation/v1`. Configure its public key
only after independently verifying and pinning the designated external
monitor's trust key. No such monitor key is currently configured here.

The templates intentionally require external infrastructure and operator
authorization. They do not establish independent operation by themselves.
