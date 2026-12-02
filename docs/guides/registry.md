# Image registry

Every organization has its own image registry on the installation: push and pull with the plain
docker CLI (or any OCI client), and deploy the images with opngw (M18; background: ADR-0077).
Images are named after the organization's slug:

```text
registry.example.com/<organization>/<path>:<tag>      e.g. registry.example.com/acme/shop/api:1.4
```

## With `install.sh`

The installer serves the registry on `registry.<domain>` (`--registry-domain` to change it; the
name needs a DNS record pointing at the server, the certificate comes from opngw's ACME client).
The control plane answers the docker CLI there and forwards every request to the internal
registry that builds and runners use; nothing else is exposed.

Requests may carry 10 GiB and take five minutes to the answer (the gateway's platform route): a
single layer has to be uploaded within that time.

## Who may do what

| Action | Who |
|---|---|
| pull | everyone who sees the organization: its members and the members of any of its tenants |
| push | organization owners and admins; tenant admins, editors and operators of any of its tenants |
| delete | organization owners and admins |

A management token adds its limits: it reaches only the organization of its tenant, and
`registry:pull` pulls, `registry:push` pushes and pulls (and deletes, for owners and admins). Your
current rights always apply, so leaving the organization ends a token's access. A token without
a `registry:*` scope cannot sign in to the registry. An organization
you may not use and one that does not exist look the same.

## Sign in

### In a browser: `opngw registry login`

```sh
opngw registry login registry.example.com
```

The command prints an address and a code (`ABCD-EFGH`) and opens the browser on the tenant
console, where you confirm the code. It then stores a revocable login (a refresh token) where the
docker CLI looks for credentials: in your credential helper (`credsStore` or
`credHelpers` in `~/.docker/config.json`), else as `identitytoken` in `~/.docker/config.json`. No
password is kept. `--no-browser` only prints the address; `--docker-config` (or `DOCKER_CONFIG`)
names another docker configuration directory.

```sh
opngw registry logout registry.example.com    # ends the login and removes it
```

### With a management token: `docker login`

Create a management token in the tenant console (API tokens) with the scope `registry:push` or
`registry:pull`, then:

```sh
printf %s "$OPNGW_TOKEN" | docker login registry.example.com -u ada@example.com --password-stdin
```

The user name is not checked. `docker login` exchanges the token for a login of its own and keeps
only that (the token's limits stay with it, and revoking the token ends the login).

Your logins are listed in the account settings of the tenant console, where you can end them (`GET /api/v1/me/registry-logins`, `DELETE /api/v1/me/registry-logins/{id}`). A login lasts
90 days after its last use; a user keeps at most 50, a new one replaces the least recently used.

## Push and pull

```sh
docker build -t registry.example.com/acme/shop/api:1.4 .
docker push registry.example.com/acme/shop/api:1.4
docker pull registry.example.com/acme/shop/api:1.4
```

Repositories are created by the first push. The console lists an organization's repositories,
their tags with digest, size and creation time, and deletes manifests (owners and admins).
Deleting a manifest removes every tag pointing to it; the storage is freed by the registry's
garbage collection, which opngw does not schedule yet.

`docker search` and `GET /v2/_catalog` are not available: the catalog would list every
organization.

## In a pipeline

Use a management token of a person (or a dedicated account) with `registry:push` and a short
expiry, kept as a secret of the pipeline:

```yaml
# GitHub Actions
- name: Sign in to opngw
  run: printf %s "$OPNGW_TOKEN" | docker login registry.example.com -u ci --password-stdin
  env:
    OPNGW_TOKEN: ${{ secrets.OPNGW_TOKEN }}
- run: |
    docker build -t registry.example.com/acme/shop/api:${GITHUB_SHA} .
    docker push registry.example.com/acme/shop/api:${GITHUB_SHA}
```

Every `docker login` creates a login; old ones make room on their own. Clients that send the
token as basic password to `GET /token` (for example containerd or BuildKit with a configured
password) create none.

## Deploy your images

Pin the pushed image by digest in `opngw.yaml` or with `--image`; images of your own
organization's registry are pulled by the runners from the internal registry:

```sh
digest=$(docker inspect --format '{{index .RepoDigests 0}}' registry.example.com/acme/shop/api:1.4)
opngw app deploy shop --image "api=${digest}" --wait
```

Images of another organization's registry are refused.

## Reference

`[registry]` in `control.toml` (install.sh writes it):

```toml
[registry]
address = "0.0.0.0:5080"                    # own listener (the registry needs /v2/ at the root)
# tls = { cert = "…", key = "…" }          # without it plain HTTP behind the gateway
public_host = "registry.example.com"        # host[:port] the docker CLI uses
upstream = "https://registry:5000"          # the internal registry
upstream_ca = "/etc/opngw/registry-ca.crt"  # CA of its certificate
upstream_username = "opngw"                 # its htpasswd login (default opngw)
upstream_password_env = "OPNGW_REGISTRY_PASSWORD"   # or upstream_password_file
token_seconds = 300                         # lifetime of access tokens (60–3600)
```

Endpoints on the registry host: `GET /token` (basic auth), `POST /token` (OAuth2 grants
`password`, `refresh_token`, `urn:ietf:params:oauth:grant-type:device_code`), `POST /device`
(RFC 8628), `POST /revoke` (RFC 7009) and `/v2/`. The console's endpoints are in the management
API under the tag `registry` (`/api/openapi.json`).
