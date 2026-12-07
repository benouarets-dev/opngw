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

## Addendum 2026-12-06: the resolver of every runner workload, Cloudflare upstreams

**Context.** The resolver served only app containers in environment networks. Everything else the
runner starts (isolate hosts, container jobs such as the Stream transcoder, build steps, container
instances, class and object hosts, the browsers' egress) used Docker's resolver and with it the
runner host's, and without configured upstreams the resolver itself forwarded to the host's
resolvers as well. An installation therefore resolved public names differently per workload and
per host, and hosts whose own resolver does not answer public names left applications without
them.

**Decision.**

1. **Every workload the runner creates resolves through the internal resolver**, by view:

   | Workload | Network | Resolver address | View |
   | --- | --- | --- | --- |
   | app, database and storage containers (`run.rs`) | environment network | its last host address (`.254`) | tenant |
   | class and object hosts (ADR-0121, ADR-0091) | environment network | `.254` | tenant |
   | container instances (ADR-0136 §2) | environment network | `.254` | tenant |
   | isolate hosts (ADR-0086) | `opngw-isolates` (no traffic between containers) | the runner's publish address (`OPNGW_BRIDGE_ADDRESS`), port 53 | shared |
   | container jobs (ADR-0131 §5) | Docker's default bridge | the publish address, port 53 | shared |
   | build steps (BuildKit, `opngw-build`) | `opngw-build` | its last host address (`.254`) | shared |
   | browsers (ADR-0130) | internal, no route out | none: the egress proxy resolves through the shared listener | shared |
   | PostgreSQL backups and restores | `none` | none (no network) | — |

   - The **shared view** is new: `.opngw` service names (`smtp.opngw`), no node names, `.internal`
     answered `NXDOMAIN` (these workloads belong to no environment network, and a shared host
     must never learn a tenant's names), every other name forwarded like the tenant view.
   - The resolver serves it on a **shared listener** (`opngw-agent dns --shared-listen
     0.0.0.0:5353`): compose publishes it on the publish address
     (`${OPNGW_BRIDGE_ADDRESS}:53` → `5353`, UDP and TCP), the only address on the host the
     isolate hosts and job containers reach (`opngw-isolates` drops traffic between containers,
     so a `.254` there is unreachable). The listener answers only peers inside the subnets the
     runner lists in the resolver's file (`shared`: `opngw-isolates`, Docker's `bridge`,
     `opngw-build` and the platform network `opngw`); everything else is dropped, so it is no
     open resolver even if the publish address is reachable from elsewhere. Tenant environment
     networks cannot reach it (ADR-0072 drops connections to private destinations other than the
     gateway's 80/443) and keep using their `.254`.
   - The runner also attaches the resolver to `opngw-build` at its `.254`, which BuildKit's
     configuration (`[dns] nameservers`, written by install.sh) names for build steps; the build
     network is part of the isolated pool and cannot reach the publish address. buildkitd reads
     that file only at start, so when install.sh (also during an update) writes a different one,
     `deploy/updater/buildkit-reload.sh` restarts BuildKit after the stack is up, and the updater
     on every pass, but only while no build runs (no process besides the daemon).
   - The runner itself resolves through the shared listener as well (the browsers' egress): it
     asks the shared address on port 53, which works for a runner in a container and for one
     running on the host.
   - The runner points a workload at the resolver only while it serves (the file is written),
     only while the zone is in its assignment, and for the shared view only when it was told the
     shared address (`OPNGW_DNS_SHARED_ADDRESS`, set by compose together with the published
     port); otherwise the workload keeps Docker's resolver, as before. **Opting out** is
     possible only through installation configuration: `[hosting.internal_dns] enabled = false`
     (install.sh `--no-internal-dns`) removes the zone from every assignment, so no workload is
     pointed at the resolver.

2. **Upstreams default to Cloudflare**: without `upstreams` in `[hosting.internal_dns]`, runners
   forward to `1.1.1.1`, `1.0.0.1`, `2606:4700:4700::1111` and `2606:4700:4700::1001`
   (the IPv6 ones are skipped at once on hosts without an IPv6 route). `upstreams = ["system"]`
   keeps the previous behaviour (the resolver container's own resolver, i.e. the runner host's).
   install.sh sets them with `--dns-upstreams <ip[,ip…]|system>`, kept in `.env`
   (`DNS_UPSTREAMS`) so updates write the same section again.

3. **UDP with TCP fallback**: a UDP query goes to each upstream in order (1.5 seconds each); when
   none answered, the same query goes over TCP (1.5 seconds each). A query that came over TCP is
   forwarded over TCP. A truncated UDP answer is still passed on truncated: the client retries
   over TCP, which the resolver forwards over TCP.

**Consequences.**

- Public names resolve the same way in every workload of an installation, by default through
  Cloudflare; installations whose private names live in a LAN resolver set it as upstream
  (`--dns-upstreams 10.0.0.10`).
- The publish address answers DNS (UDP and TCP 53) for the shared subnets; a host service already
  bound to port 53 on all addresses conflicts with that publication.
- A workload created before the update keeps its resolver until it is recreated.
- This supersedes the last consequence above ("Isolates and class hosts keep their own resolution").

## Addendum 2026-12-07: the `dns` volume belongs to the runner's user

The release images (`deploy/docker/release.Dockerfile`) took their state directories from lists in
the build scripts that lacked `/var/lib/opngw-dns`, so the `dns` volume was created root-owned and
the runner (uid 65532) could not write its file ("cannot write the DNS file", every 3 s on TST):
containers had no internal DNS.

- `deploy/docker/state-dirs.txt` is the one list of state directories for the release workflow,
  `scripts/publish.sh` and `scripts/publish-lab.sh`; `scripts/check.sh` fails when a volume mount
  of `docker-compose.yml` under `/var/lib/opngw*` or `/shared` is missing from it.
- `install.sh` hands an existing root-owned `dns` volume to 65532 once (a volume takes its owner
  from the image only when it is created).
