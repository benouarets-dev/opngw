# ADR-0114: Platform ACME directory for installations without a public CA

- **Status:** accepted
- **Date:** 2026-12-05
- **Refs:** ADR-0012 (PKI), ADR-0013 (ACME client), ADR-0014 (internal ACME server for targets),
  ADR-0018 (DNS-01, TLS-ALPN-01), ADR-0056 (consoles through the gateway), lab plan W1/W2

## Context

Public listener certificates (consoles, registry, tenant routes, previews) come from the control
plane's ACME client (ADR-0013/0018), which talks to Let's Encrypt. Installations on a private
network cannot use it: the lab (`opngw.lab`, `app.lab` in a LAN DNS), customers' air-gapped sites
and test installations. Until now they had to turn the consoles off the gateway or put another proxy
with its own CA in front, so the certificate path that production runs (ordering, challenges in the
snapshot, DNS-01 through the tenant's DNS provider, distribution, renewal) went untested there.

The internal ACME server of ADR-0014 does not fit: it is per tenant, needs external account binding
and authorizes by pool policy instead of challenges, and it issues from the tenant mTLS CA that
targets trust for gateway client certificates.

## Decision

- **A platform ACME directory in the control plane** (RFC 8555), on its own TLS listener
  (`[acme_directory] address`, e.g. `0.0.0.0:8446`), at `https://<name>:<port>/acme/platform/`:
  `directory`, `new-nonce` (HEAD/GET), `new-account`, `account/{id}`, `account/{id}/orders`,
  `new-order`, `order/{id}`, `authz/{id}`, `challenge/{authz}/{http-01|dns-01}`, `finalize/{id}`,
  `certificate/{id}`, `revoke-cert`. JWS handling (ES256, ES384, EdDSA, RS256; URL and nonce
  checks, signature before nonce consumption) and the nonce store are shared with ADR-0014.
- **Validation like a public CA.** Every identifier gets an authorization with an HTTP-01 and a
  DNS-01 challenge (wildcards: DNS-01 only). HTTP-01 resolves the name (A/AAAA) and fetches
  `http://<name>/.well-known/acme-challenge/<token>` on port 80 without following redirects
  (8 KiB, 10 s); DNS-01 reads TXT at `_acme-challenge.<name>`. Both use `[acme_directory] resolver`
  (an `ip:port`, without cache) or the system resolver. Up to three attempts two seconds apart; the
  order becomes `ready` when every authorization is valid and `invalid` with the problem document
  when one fails. Only `dns` identifiers; no IP identifiers, no `notBefore`/`notAfter`.
- **Issuer:** a new intermediate `listener` ("opngw public listener CA", P-256, 3 years) under the
  installation's root, created on first use while the root key is online (otherwise the directory
  answers 503 until the root is brought online once). Leaf certificates: profile `server`, names
  only from the order (the CSR only gives the key), `validity_days` (default 30, at most 90), CRL
  and OCSP URLs of the listener CA when `pki.public_url` is set. They are recorded in `certificates`
  (no tenant) and audited like console certificates.
- **Trust model:** clients trust exactly one root, the installation's root CA (platform console →
  PKI, `/api/v1/pki/ca/root`, `sync.ca_out`). The directory's TLS certificate comes from the
  infrastructure CA for `[acme_directory] names` and is renewed like the sync API's; the URLs it
  hands out name the host the client connected to if that is one of `names`, otherwise the first
  name. A private CA is only as trustworthy as the network that validation runs in: the resolver
  and port 80 of the validated names must be the ones the clients use.
- **Policy:** only names at or below `[acme_directory] domains` can be ordered (the operator's
  zones, e.g. `opngw.lab`, `app.lab`), at most 20 identifiers per order.
- **No external account binding.** The control plane's client does not send one, and the
  challenges already prove control of the names – the same model as Let's Encrypt. Accounts are
  open to anyone who reaches the listener; keep it on the private network (the installer binds it
  to loopback unless told otherwise). EAB can be added as an option if a site needs to restrict
  who may order (with `[acme] eab_kid`/`eab_hmac_file` on the client side).
- **Rate limits** (counted in the database, so they survive restarts): `accounts_per_hour` new
  accounts in total (default 50) and `orders_per_hour` per account (default 300); exceeded limits
  answer `rateLimited` with `Retry-After: 3600`.
- **Revocation** (`revokeCert`): signed by the account that ordered the certificate (kid) or with
  the certificate's own key (jwk; EC P-256/P-384, Ed25519, RSA); the CRL and OCSP of the listener
  CA include it. Reasons 0–10 except 7.
- **Same client path:** the control plane's ACME client is unchanged. An installation points
  `[acme] directory` at the platform directory and `ca_bundle` at the root, and everything else –
  account, orders, HTTP-01 through the gateways' snapshot, DNS-01 through the tenant's DNS provider,
  sealed keys, distribution, renewal at two thirds – runs the production code.
- **Installer:** `--acme-directory <url>` and `--acme-ca-bundle <file>` point the client at any
  private ACME CA (the file is copied to `.opngw/config/acme-ca.pem` and mounted as
  `/etc/opngw/acme-ca.pem`); no contact email is required then. `--internal-acme` (with
  `--internal-acme-domains`, `--internal-acme-resolver`, `--internal-acme-bind`) enables
  `[acme_directory]` on `:8446` with the names `control` and the sync host, and points `[acme]` at
  `https://control:8446/acme/platform/directory` with `ca_bundle = "/shared/sync-ca.pem"` (the root
  written by the sync API). Nothing is fetched from public services for it.
- **Storage:** migration 0123 (`platform_acme_accounts`, `platform_acme_orders`,
  `platform_acme_authorizations`); orders and authorizations expire after one hour.

## The lab

TST is installed with `--internal-acme --internal-acme-domains opngw.lab,app.lab
--internal-acme-resolver 10.0.0.10:53 --internal-acme-bind <TST LAN IP>:8446` (no
`--acme-email`). The consoles and registry get certificates through HTTP-01 against the gateway on
port 80, wildcards such as `*.app.lab` through DNS-01 with the Technitium provider (W3). Users trust
one root: TST's root CA. Other clients on the LAN (Caddy on the dev host: `acme_ca
https://control.opngw.lab:8446/acme/platform/directory`, `acme_ca_root` = that root) can use the
same directory. An installation that only needs another CA (the step-ca stopgap) uses
`--acme-directory` and `--acme-ca-bundle` instead.

## Consequences

- Private installations run the full production certificate path, and the lab tests it.
- The root key must be online once for the listener CA; afterwards it can go offline again.
- Not implemented: key change, account update and deactivation, authorization deactivation,
  pre-authorization, ARI, revocation by an account that holds authorizations for all names but did
  not order the certificate, external account binding. Nonces live in the process (as ADR-0014);
  several control plane instances need the shared nonce store of M6.
- Validation from inside the control plane's network namespace: in Docker, port 80 of the host's
  own LAN address must be reachable from the container (hairpin), which it is with the default
  bridge setup.
