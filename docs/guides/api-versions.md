# API versions: run them side by side, retire them on plan

An API can serve several versions at once. Clients pick one, and old versions are retired on a date
the clients can see in every response. Background: ADR-0028 (versions), ADR-0035 (usage per
version).

## 1. Versions and routes

Create a version per major release, e.g. `1` and `2`, through the management API
(`POST /api/v1/tenants/{tenant}/apis/{api}/versions`), Terraform or the declarative configuration;
the console no longer edits APIs (ADR-0082), and `api` components of applications will carry
their versions in `opngw.yaml`. Each version has a status:

| Status | Reachable | Responses |
|---|---|---|
| `draft` | not deployed | – |
| `beta` | only when selected | `Api-Version` |
| `stable` | when selected and on the default path (at most one per API) | `Api-Version` |
| `deprecated` | only when selected | `Api-Version`, `Deprecation`, `Sunset`, `Link` |
| `retired` | no | `410 Gone`, `{"error":"version_retired"}` |

Routes belong to a version; routes of different versions may share host and prefix and point to
different target pools. Clients select a version with

- the path: `GET /v2/orders/1` (the segment is removed before the route sees the path),
- the query: `GET /orders/1?api-version=2` (the selector is removed before forwarding to the target),
- or the header: `Api-Version: 2`,
- or neither: the default path serves the stable version.

Production clients should pin a version; the default path moves when a new version becomes stable.

## 2. Release a new version

1. Create version `2` as `beta`, add its routes and deploy. Clients can try `/v2/…`.
2. Set `2` to `stable`. The default path now serves version 2, and the previous stable version
   becomes `deprecated` automatically.
3. Give the deprecated version a **sunset** date and a **migration guide** (https URL). Every
   response of that version now carries

   ```http
   Deprecation: @1795478400
   Sunset: Wed, 30 Jun 2027 00:00:00 GMT
   Link: <https://docs.example.com/orders-v2>; rel="deprecation"; type="text/html"
   ```

## 3. Watch who still calls the old version

The **Usage** section of the API page shows, per version and for the last 30 days, the requests,
the daily trend, the callers and the last request. The **Callers** table names each API key (or
OAuth client) and when it last called the version, so the owners can be contacted before the
sunset. Requests without a valid credential are shown as one caller. Counts are kept 90 days and
are also available from `GET /api/v1/tenants/{tenant}/apis/{id}/usage?days=1–90`.

Firewall rules and WAF exceptions compare the path without the version segment, so they hold for
every version; `api.version == "1"` limits a rule to one.

## 4. Retirement

At the sunset the gateways answer `410 Gone` for the version on their own – no deployment is
needed, and the API reports the version as retired ("sunset reached"). Afterwards set its
status to `retired` (or move the sunset if clients need more time: the version serves again
after the next deployment). A version with routes cannot be deleted; delete its routes first.

## 5. In a configuration file

The same lifecycle in `opngw config apply` (see `declarative-configuration.md`):

```yaml
apis:
  - name: Orders
    versions:
      - name: 1
        status: deprecated
        sunset_at: 2027-06-30T00:00:00Z
        link: https://docs.example.com/orders-v2
      - name: 2
        status: stable
```
