# Beta deployment templates

These files are deployment-specific templates for the Evechain Core runtime.
They are not a competing blockchain implementation.

- `beta-signer-compose.yml`: one signer process per host.
- `beta-seed-compose.yml`: one bootstrap seed per host.
- `beta-rpc-compose.yml`: one full-node RPC process per host.
- `beta-manifest-*.yml`: apply only after an independently pinned,
  quorum-signed NetworkManifest is available.
- `operator.env.example`: private per-operator values; never commit a filled copy.
- `Caddyfile`: public HTTPS reverse-proxy template.

Before deployment:

1. Confirm the verified Core image digest and set `EVECHAIN_NODE_IMAGE`.
2. Verify the canonical genesis commitment and signer registry.
3. Prepare one unique node identity and signer key per signer host.
4. Keep private keys and passphrases on the corresponding operator host.
5. Configure public DNS, firewall rules, persistent storage, TLS, and monitoring.
6. Configure at least two public bootstrap peers and two public RPC providers.
7. Do not apply a manifest overlay until the manifest hash, sequence, and
   predecessor hash have been independently pinned.

The templates intentionally require external infrastructure and operator
authorization. They do not establish independent operation by themselves.
