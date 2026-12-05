# ADR-0137: Hosts of an environment and the installation's CA in applications

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** ADR-0052 (application manifest), ADR-0100 (previews with their own hosts),
  ADR-0120 (preview user directories); deploying Manduo, whose manifest names its production
  domains (`manduo.app`, `api.manduo.app`, `id.manduo.app`), to a test installation under
  `*.app.lab`

## Context

Route hosts and the sign-in domain of a `kind: oidc` resource are literal in `opngw.yaml`.
Environments can override replicas, resources, environment variables and secrets, and a preview
moves every host to `pr-<n>-<host>`, but a staging or lab environment cannot serve the
application under another domain. The only way out was a second manifest, which drifts.

## Decision

1. `environments.<name>.hosts` maps domains to other domains:

   ```yaml
   environments:
     production: {}
     lab:
       branch: lab
       hosts:
         manduo.app: manduo.app.lab
   ```

   A route host or sign-in domain equal to a key or under it (`*.` included) is served with that
   suffix replaced: `api.manduo.app` → `api.manduo.app.lab`, `*.manduo.app` →
   `*.manduo.app.lab`, `id.manduo.app` → `id.manduo.app.lab`. The longest key wins. Keys and
   values are domains without wildcards; a key may not map to itself. A host already under the
   value stays as it is, so mapping twice changes nothing (`example.com: staging.example.com`).
   Previews of the environment take its hosts and then their `pr-<n>-` prefix.
2. Environment variables are not rewritten: values like `https://api.manduo.app` are overridden
   explicitly under `environments.<name>.components.<component>.env`, or come from variables.
   Rewriting strings by pattern would also hit values that only look like hosts.
3. A deployment stores its manifest rendered for its environment: the host scalars are replaced
   in the text at the positions the parser reports, so comments and layout stay. Routing,
   certificates, the sign-in client's redirect URIs, the user directory opngw creates and every
   other reader of the deployment see the environment's hosts without knowing about the mapping.
   The application keeps the manifest as written; its environment view maps the URLs itself.
4. Reserved domains are checked for the written hosts and for the hosts every environment moves
   them to.
5. Applications trust the installation's root CA. An installation whose own PKI issues the route
   certificates (the platform ACME directory, ADR-0114: lab and private installations) serves
   hosts that no public trust store knows, so a web component cannot fetch its sign-in
   directory's discovery document or call its own API on a route host. The runner already holds
   the root CA it trusts the control plane with (`--ca`); before it starts an application
   container it copies that PEM to `/etc/opngw-trust/opngw-root-ca.pem` (Docker's archive
   upload, no host path) and sets `NODE_EXTRA_CA_CERTS` to it and `SSL_CERT_DIR` to
   `/etc/opngw-trust:/etc/ssl/certs` (Go reads every file there next to its bundle; OpenSSL keeps
   its hashed default directory). Variables the application sets itself win. Containers with a
   read-only root file system (the generated PostgreSQL) are left alone. Public certificates stay
   trusted as before; the root CA is the installation's own and adds no third party.

## Consequences

- One manifest serves production and a staging or lab installation; the lab environment is
  deployed explicitly (`opngw deploy --env lab`), its `branch` only decides pushes.
- No migration: the mapping lives in the manifest and in the deployments' rendered text.
- Runtimes that read neither variable (Python's `certifi`, Java's trust store) still need the
  application's own setting; `/etc/opngw-trust/opngw-root-ca.pem` is there for it.
- Values that embed hosts (URLs in `env`) still need their own override; the manifest says so
  next to the mapping.
