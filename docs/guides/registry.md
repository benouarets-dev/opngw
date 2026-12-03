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

You never type a password or token: the docker CLI signs in through the browser. Tokens are only
for pipelines (see [In a pipeline](#in-a-pipeline)).

### Once per machine: `opngw registry setup`

Install the `opngw` command line tool (`brew install benouarets-dev/tap/opngw` or
`curl -fsSL https://opngw.com/install | sh`; [guide](cli.md)), then:

```sh
opngw registry setup registry.example.com
docker push registry.example.com/acme/shop/api:1.4
```

`setup` makes opngw the docker CLI's credential helper for the registry
(`credHelpers["registry.example.com"] = "opngw"` in `~/.docker/config.json`, other content kept)
and links `docker-credential-opngw` to the `opngw` binary. The link is placed next to `opngw`, or in
`~/.local/bin` if that directory is not writable; `setup` tells you if the directory is not on your
`PATH`. `--bin-dir` chooses another directory and `--docker-config` (or `DOCKER_CONFIG`) another
docker configuration.

The first `docker push` or `docker pull` opens the browser on the tenant console's `/device`
page, which shows the code, the asking client (`docker`) and what it may do: push and pull with
your rights, nothing else. After you approve, the helper keeps a revocable login in opngw's
configuration (`~/.config/opngw/config.json`, mode 0600) and hands it to the docker CLI as its
identity token. Without a terminal (in a pipeline) the helper never waits for a browser; it
reports that it has no credentials.

`docker logout registry.example.com` ends the login and forgets it.

### Without the helper: `opngw registry login`

```sh
opngw registry login registry.example.com
```

The command prints an address and a code (`ABCD-EFGH`) and opens the browser on the same console
page. It then stores the login where the docker CLI looks for credentials: in opngw's
configuration when opngw is the helper, in another credential helper (`credsStore` or
`credHelpers`), else as `identitytoken` in `~/.docker/config.json`. No password is kept.
`--no-browser` only prints the address.

```sh
opngw registry logout registry.example.com    # ends the login and removes it
```

### Your logins

Your logins are listed under Account › Sessions in the tenant console, where you can end them
(`GET /api/v1/me/registry-logins`, `DELETE /api/v1/me/registry-logins/{id}`). Each shows its client
and whether it reaches only the registry (`docker`, `opngw registry login`) or also the
management API (`opngw login`, ADR-0089). A login lasts 90 days after its last use. A user keeps
at most 50, and a new one replaces the least recently used.

### From the command line

```sh
opngw registry repos                         # repositories of your tenant's organization
opngw registry tags shop/api                 # tags with digest, size and creation time
opngw registry delete shop/api@1.4           # by tag or by digest (sha256:…); asks first
```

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

Pipelines use a management token, never a browser login. Create one in the tenant console
(Settings › API tokens) with the scope `registry:push` or `registry:pull` and a short expiry, and
keep it as a secret of the pipeline:

```sh
printf %s "$OPNGW_TOKEN" | docker login registry.example.com -u ci --password-stdin
```

The user name is not checked. `docker login` exchanges the token for a login of its own and keeps
only that. The token's limits stay with it, and revoking the token ends the login.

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

Every `docker login` creates a login, and old ones make room on their own. Clients that send the
token as basic password to `GET /token` create none; containerd or BuildKit with a configured
password are examples. With `OPNGW_TOKEN` set, `opngw registry repos|tags|delete` work too, for
the token's organization.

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
(RFC 8628; approved at `<console>/device`), `POST /revoke` (RFC 7009) and `/v2/`. The console's endpoints are in the management
API under the tag `registry` (`/api/openapi.json`).
