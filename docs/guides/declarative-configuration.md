# Declarative configuration with `opngw config apply`

A tenant's configuration (pools, APIs with versions and OpenAPI documents, routes, firewall rules,
lists, managed ruleset settings) can live in a Git repository as one YAML file. `opngw config apply`
makes the tenant's draft match the file; a deployment then puts it live. Background and reasoning:
ADR-0033 (document format), ADR-0034 (management API tokens).

## 1. Create a token

In the console open **Settings → API tokens → New token**, choose the tenant, the scopes and the
lifetime (1–365 days). The token (`opngw_pat_…`) is shown once.

| Scope | Allows |
|---|---|
| `config:read` | export, dry runs, pending changes (needed by every command) |
| `config:write` | `apply` |
| `config:deploy` | `apply --deploy` |
| `audit:read` | the tenant's audit log |
| `people:read`, `people:manage` | people and organizations of user directories |
| `registry:pull`, `registry:push` | the organization's image registry ([registry guide](registry.md)) |

A token works for its tenant only and never beyond its owner's rights: creating a token with
`config:deploy` needs a role that may deploy (tenant admin or operator). Members, single sign-on and
the owner's account are out of a token's reach. Store it as a secret of your pipeline.

## 2. Export the current state

```sh
export OPNGW_URL=https://api.example.com   # management API of the installation
export OPNGW_TOKEN=opngw_pat_…
opngw config export -o opngw.yaml
```

`OPNGW_CA_FILE` (or `--ca-file`) adds CA certificates (PEM) for a management API with a private
certificate. The tenant comes from the token.

## 3. The file

```yaml
format: 1
pools:
  - name: shop
    targets: [10.0.0.11:8080, 10.0.0.12:8080]
    health_check: { path: /healthz }
apis:
  - name: Shop
    versions:
      - name: 1
        status: deprecated
        sunset_at: 2027-06-30T00:00:00Z
        link: https://docs.example.com/shop/migrate-to-v2
      - name: 2
        status: stable
        schema: { mode: block, file: openapi/shop-v2.yaml }
routes:
  - api: Shop
    version: 1
    host: shop.example.com
    prefix: /shop
    pool: shop
    access: { api_key: { scopes: [] } }
  - api: Shop
    version: 2
    host: shop.example.com
    prefix: /shop
    pool: shop
    access: { oauth: { directory: customers, scopes: [shop:read] } }
    rate_limits: [{ key: credential, requests: 100, window_seconds: 60 }]
lists:
  - name: office
    items: [203.0.113.0/24]
rules:
  - description: admin from the office only
    expression: http.path starts_with "/admin" and not ip.src in $office
    action: { type: block, status: 403 }
waf:
  mode: block
```

- **Names, not ids.** Routes name their `api`, `pool` and `access.oauth.directory`. Directories,
  API keys and certificates are managed in the console and only referenced; the file holds no
  secrets.
- **Sections.** A section that is left out stays as it is; a section that is present replaces all
  objects of its kind (an empty list removes them). A repository can so own routes while firewall
  rules stay in the console.
- **OpenAPI documents** can be inline (`document:`) or a file next to the configuration
  (`file:`), which `opngw` reads and sends in its place.
- **Identity.** Objects keep their ids where they are found again: pools, APIs and lists by name,
  routes by host, prefix and version, rules by description. Rules run in file order.
- **Versions.** Each version states its status; at most one is `stable`. A version becoming
  `deprecated` or `retired` is dated now, one that already was keeps its date.
- The fields of each object are those of the management API (`/api/v1/openapi.json`); unknown
  fields are rejected.

## 4. Preview, apply, deploy

```sh
opngw config apply -f opngw.yaml --dry-run   # what would change, nothing is stored
opngw config apply -f opngw.yaml             # update the draft
opngw config apply -f opngw.yaml --deploy    # update the draft and deploy it
```

```text
           added changed removed
pools          1       0       0
apis           1       0       0
routes         2       0       0
rules          0       0       0
lists          0       0       0
waf            0       1       0
Applied to the draft.
Deployed revision #7.
```

The file is checked as a whole before anything is stored: every object as its endpoint checks it,
names unique per kind, references resolvable, and the result as a deployment would check it
(overlapping routes, access rules, rule expressions). Errors name the place, e.g.
`routes[1]: unknown pool "shopp" (HTTP 400)`, and the command exits with status 1.

`--deploy` only deploys when the draft differs from the newest deployment. Without it, the draft
can be reviewed and deployed in the console.

## 5. In a pipeline

```yaml
# Example for a GitLab-style pipeline; any CI system works the same way.
plan:
  script: opngw config apply -f opngw.yaml --dry-run
  rules: [{ if: $CI_MERGE_REQUEST_ID }]
deploy:
  script: opngw config apply -f opngw.yaml --deploy
  rules: [{ if: $CI_COMMIT_BRANCH == "main" }]
```

Changes made in the console between two applies are overwritten in the sections the file contains;
`--dry-run` shows them as changes before they are lost.
