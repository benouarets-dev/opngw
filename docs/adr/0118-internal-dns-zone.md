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
| `<node name>.node.opngw` | a node's internal address | the platform view only |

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
  - **services:** `smtp.opngw` → `[hosting.internal_dns] service_addresses` when `[email.submission]` is
    configured (the addresses under which containers reach the control plane; a listen address of
    `0.0.0.0` says nothing about that);
  - **nodes:** `<node name>.node.opngw` → the node's internal address: the peer address of its
    last authenticated runner connection, recorded in `nodes.internal_address` (migration 0127),
    else the host of a gateway's edge endpoint when that is an address; a node without either
    gets no record;
  - **environments:** per environment network on a runner, the owning tenant, the application's
    name and the environment's name. The component and binding names themselves come from the
    runner's own network endpoints (below), so a scaled or replaced container never needs a new
    zone version.
- Names are checked with hickory's `Name` (`hickory_resolver::proto`), labels at most 63
  characters, names at most 253; a record that does not form a valid name is left out and logged.
- `[hosting.internal_dns]` in the control plane configuration: `enabled` (default `true`),
  `upstreams` (resolvers runners forward to, `ip` or `ip:port`, at most 4; empty = the resolver
  container's own, i.e. the runner host's), `service_addresses` (above), `ttl_seconds` for
  service and node records (default 60, 1 to 86400; checked at startup). Component records always have a TTL of 5 seconds:
  containers come and go with deployments.

### Nodes answer from the signed assignment (static stability)

- Each runner's zone part travels as the field `internal_dns` of its **signed assignment**
  (ADR-0053): the environments on that runner, the service records every tenant sees, the node
  records, the upstreams and TTLs (`opngw_core::internal_dns::RunnerZone`,
  `Assignment.internal_dns`). Only runners from agent 0.1.6 on get the field (older ones refuse
  unknown fields, ADR-0120 addendum). A zone change does not change the assignment's version: the
  runner gets the same version again with the new zone, and once after every reconnect. The runner verifies the signature and stores the
  assignment in its state directory already, so after a restart without the control plane it
  answers the same zone again; nothing about it is fetched at query time.
- **A resolver container per runner host, `opngw-dns`** (`opngw-agent dns`, the agent image;
  hickory-proto for the wire format), UDP and TCP on port 53 inside its own network namespace. The
  runner itself runs in a container without capabilities on the platform network and cannot
  listen on the bridges, and the bindings proxy joins only environments that have bindings, so the
  resolver is a container of its own that the runner manages like the bindings proxy (ADR-0083):
  - The runner (`--dns-container opngw-dns`, `--dns-dir`) **attaches it to every environment
    network of the zone** at a fixed address, the last host address of the network's `/24`
    (`.254`), so the address never changes when it is attached again; and detaches it from
    managed networks no longer in the zone. Containers the runner creates get that address as
    their DNS server (`HostConfig.Dns`): Docker's embedded resolver keeps answering bare names
    (`db`, `files`) and passes everything else to it, from the container's network namespace, so
    the query stays inside the bridge (ADR-0072's firewall passes bridged traffic unchanged).
    Containers created before keep their configuration until the next deployment replaces them.
  - The runner writes the resolver's file `dns.json` in the shared directory: the zone from the
    assignment plus, per environment network, its subnet, the resolver's address there and the
    **names Docker reports in it** (each container's aliases: component names, and the bindings
    proxy's binding names) with their addresses. It rewrites the file when anything changes
    (checked every 3 seconds); the resolver reads it when it changes.
  - **The arriving network identifies the caller** (as for the bindings proxy): the resolver
    listens on its address in each environment network separately, the listener picks the tenant
    view, and the peer address must lie in that network's subnet, otherwise the query is dropped.
    Tenant containers have no `NET_RAW` (ADR-0053) and cannot forge another network's address.
  - `.internal` names are looked up among the networks of the caller's tenant on this runner.
    Environments of the tenant on other runners do not resolve: their networks are not reachable
    from here either.
  - An optional **platform listener** (`opngw-agent dns --platform-listen <address>:53`, off by
    default) has the platform view: the node records and `smtp.opngw`, for platform containers on
    the `opngw` network.
- **Upstream forwarding:** every other name is forwarded to the zone's upstreams (UDP; TCP when
  the query came over TCP), in order, two seconds each; without configured upstreams to the
  resolver container's own resolver (Docker's, which forwards to the host's). The query is passed
  on byte for byte apart from its id, so `EDNS0`, the `DO` bit, `RRSIG`s and the upstream's `AD`
  flag reach the client unchanged (**DNSSEC passthrough**: validating stays the client's or the
  upstream's job); a truncated answer is passed on truncated, so the client retries over TCP.
  Names under `.internal` and `.opngw`, single-label names and names under a label starting with
  `opngw` (Docker's own `<container>.<network>` names of the resolver's networks) are never
  forwarded: they could name platform containers. Without a reachable upstream the answer is
  `SERVFAIL`.
- **No open resolver:** the resolver container publishes no port on the host; it is reachable only
  inside the networks it is attached to, and answers only on its addresses there (and the platform
  listener, if one is given).

## Consequences

- `db.<app>.internal` and `api.production.<app>.internal` work for containers the runner created
  after the update; `smtp.opngw` resolves for every tenant. Whether a tenant container can *reach*
  the address behind `smtp.opngw` stays the operator's firewall decision (ADR-0072 drops private
  destinations by default).
- Every runner host runs one more container (`dns` in `docker-compose.yml`, `container_name:
  opngw-dns`, no capabilities, `net.ipv4.ip_unprivileged_port_start=0`). A network uses its
  `.254` for the resolver, so an environment has 252 addresses for its containers.
- While the resolver container restarts (seconds), names other than Docker's own do not resolve;
  a runner restart does not affect it, and it keeps the last file while the control plane or the
  runner is away.
- Gateways and edges get no internal zone: they serve public names (M14) and reach nothing by
  tenant names.
- Isolates and class hosts (ADR-0086, ADR-0121) keep their own resolution for now.
