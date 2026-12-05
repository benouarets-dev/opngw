# ADR-0118: Internal DNS zone

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** M15 items "Internal DNS zone in the control plane (hickory), records from nodes and
  services" and "Nodes answer the internal zone from the snapshot (static stability), upstream
  forwarding"; M22 sub-item "`smtp.opngw` in opngw's internal DNS"; ADR-0053 (runner nodes and
  their signed assignment), ADR-0072 (tenant network isolation), ADR-0083 (bindings and internal
  data services), ADR-0108 §10 (SMTP submission and its private name `smtp.opngw`), ADR-0120
  addendum (assignment fields gated by the runner's version)

## Context

Components of one application environment reach each other by bare component name today: every
environment is a Docker bridge network on one runner and Docker's embedded resolver answers the
container names and the aliases of the bindings proxy (ADR-0053, ADR-0083). Everything else is
forwarded to the resolvers of the runner host. There is no name that says *which* application or
environment a component belongs to, no place for opngw's own private services (ADR-0108 names the
SMTP submission listener `smtp.opngw` but nothing answers that name), and a runner that loses the
control plane keeps its containers (static stability, ADR-0053) but has no names of its own to
serve.

A resolver inside the installation must not become an open resolver, and one tenant must never
learn another tenant's names or addresses.

## Decision

### Names

Two private namespaces, neither of which is ever delegated or forwarded upstream:

| Name | Answers | Visible to |
| --- | --- | --- |
| `<component>.<environment>.<application>.internal` | the component's container addresses (or the bindings proxy's address for a binding name) in that environment's network | the tenant that owns the application |
| `<component>.<application>.internal` | the same, in the caller's own environment | the tenant that owns the application |
| `smtp.opngw` | the SMTP submission listener (ADR-0108 §10) | every tenant and the platform |
| `<node name>.node.opngw` | a node's internal address | the platform (loopback) only |

- `.internal` is the top-level domain ICANN reserved for private use (2024); `.opngw` is already
  opngw's private namespace (`<binding>.binding.opngw` SNI, ADR-0083; `smtp.opngw`, ADR-0108).
- `<application>` is the application's name and `<environment>` the environment's name, both DNS
  labels already; `<component>` is a component or binding name of the manifest.
- The bare names Docker answers (`db`, `files`) keep working unchanged.
- Answers are `A` (and `AAAA` where a record has an IPv6 address). Any other type of an existing
  name is answered with no data (`NOERROR`, empty), a name that does not exist — or belongs to
  another tenant, which looks the same — with `NXDOMAIN` and an `SOA` of the namespace for
  negative caching.

### The zone in the control plane

- The control plane builds the internal zone (`crates/opngw-control/src/internal_dns.rs`) from
  what it already knows; there is nothing to edit by hand:
  - **services:** `smtp.opngw` → `[internal_dns] service_addresses` when `[email.submission]` is
    configured (the addresses under which containers reach the control plane; a listen address of
    `0.0.0.0` says nothing about that);
  - **nodes:** `<node name>.node.opngw` → the node's internal address: the peer address of its
    last authenticated runner or sync connection, recorded in `nodes.internal_address` (migration
    0127); a node without one gets no record;
  - **environments:** per environment network on a runner, the owning tenant, the application's
    name and the environment's name. The component and binding names themselves come from the
    runner's own network endpoints (below), so a scaled or replaced container never needs a new
    zone version.
- Names are checked with hickory's `Name` (`hickory_resolver::proto`), labels at most 63
  characters, names at most 253; a record that does not form a valid name is left out and logged.
- `[internal_dns]` in the control plane configuration: `enabled` (default `true`),
  `upstreams` (resolvers runners forward to, `ip` or `ip:port`; empty = the runner host's
  `/etc/resolv.conf` without loopback entries), `service_addresses` (above), `ttl_seconds` for
  service and node records (default 60). Component records always have a TTL of 5 seconds:
  containers come and go with deployments.

### Nodes answer from the signed assignment (static stability)

- Each runner's zone part travels as the field `internal_dns` of its **signed assignment**
  (ADR-0053): the environments on that runner, the service records every tenant sees, the node
  records, the upstreams and TTLs. Only runners from agent 0.1.6 on get the field (older ones
  refuse unknown fields, ADR-0120 addendum). The runner verifies the signature and stores the
  assignment in its state directory already, so after a restart without the control plane it
  answers the same zone again; nothing about it is fetched at query time.
- The runner (`opngw-agent run`) serves the zone itself (`internal_dns` module, hickory-proto for
  the wire format), UDP and TCP:
  - **One listener per environment network**, on the bridge's gateway address, port 53. Containers
    the runner creates get that address as their DNS server (`HostConfig.Dns`), so Docker's
    embedded resolver keeps answering bare names and passes everything else to it. Containers
    created before keep their configuration until they are replaced by the next deployment.
  - **The arriving network identifies the caller** (as for the bindings proxy, ADR-0083): the
    listener's network picks the tenant view, and the peer address must lie in that network's
    subnet, otherwise the query is dropped. Tenant containers have no `NET_RAW` (ADR-0053) and
    cannot forge another network's source address.
  - `.internal` names are looked up among the networks of the same tenant on this runner, by the
    endpoints Docker reports for them: a container's name and its aliases, and the bindings
    proxy's aliases. Environments of the tenant on other runners do not resolve: their networks
    are not reachable from here either.
  - An optional **loopback listener** (`--internal-dns-listen 127.0.0.1:53`, off by default) has
    the platform view: the node records and `smtp.opngw`, for the host and platform containers.
- **Upstream forwarding:** every other name is forwarded to the configured upstreams (UDP; TCP
  when the answer is truncated or the query came over TCP), in order, two seconds each. The query
  is passed on byte for byte apart from its id, so `EDNS0`, the `DO` bit, `RRSIG`s and the
  upstream's `AD` flag reach the client unchanged (**DNSSEC passthrough**: validating stays the
  client's or the upstream's job). Names under `.internal` and `.opngw` are never forwarded.
  Without reachable upstreams the answer is `SERVFAIL`.
- **No open resolver:** the runner never binds `0.0.0.0` or a host address; only tenant bridge
  gateways and, if asked, loopback. The host firewall (`opngw-firewall.sh`, ADR-0072) lets new
  connections from the tenant pool reach the host only on port 53 of the host's own addresses;
  everything else to the host stays dropped. A listener whose network is gone is closed.

## Consequences

- `db.<app>.internal` and `api.production.<app>.internal` work for containers the runner created
  after the update; `smtp.opngw` resolves for every tenant. Whether a tenant container can *reach*
  the address behind `smtp.opngw` stays the operator's firewall decision (ADR-0072 drops private
  destinations by default).
- The runner needs port 53 on its bridge gateways (it already runs with the Docker socket, as
  root). Something bound to `0.0.0.0:53` on the host (e.g. a dnsmasq) blocks the listeners; the
  runner logs that and keeps going without them, and containers then fall back to Docker's
  forwarding failure (`SERVFAIL`) for non-container names, so such a host must free the port.
- While the runner restarts (seconds), names other than Docker's own do not resolve.
- Gateways and edges get no internal zone: they serve public names (M14) and reach nothing by
  tenant names.
- Isolates and class hosts (ADR-0086, ADR-0121) keep their own resolution for now.
