# Certificates for targets via the internal ACME server

Targets of pools with mTLS (`tls`) need a server certificate from the tenant CA. Instead of copying
it from the console, let the target fetch and renew it with any ACME client (ADR-0014).

## Prerequisites

- `[pki]` with `public_url` in `control.toml`; the CA is set up (console → Nodes).
- The target's name or IP address is a target of a pool of the tenant (e.g. `orders.internal:8443`).
- The target trusts the control plane's TLS certificate (for certbot: `REQUESTS_CA_BUNDLE`).

## Steps

1. Console → tenant → Certificates → *Internal ACME server* → create a binding key. Copy the
   directory URL, key id and HMAC key (shown once).
2. Run your ACME client, e.g. certbot:

   ```sh
   certbot certonly --standalone \
     --server https://control.example.com/acme/<tenant>/directory \
     --eab-kid <key id> --eab-hmac-key <hmac key> \
     -d orders.internal
   ```

   or lego:

   ```sh
   lego --server https://control.example.com/acme/<tenant>/directory \
     --eab --kid <key id> --hmac <hmac key> --email ops@example.com \
     --domains orders.internal --http run
   ```

   Authorizations are granted by policy, so no challenge server is contacted; clients that insist
   on a challenge plugin (`--standalone`, `--http`) never actually use it.
3. Configure the target with the issued certificate and the root CA (console → Certificates) as
   trust anchor for client certificates. Certificates last 30 days; the client's renewal timer
   (e.g. `certbot renew`) renews them.

Deleting the binding key stops new certificates for its accounts; revoke issued certificates on the
certificates page.
