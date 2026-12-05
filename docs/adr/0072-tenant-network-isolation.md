# ADR-0072: Network isolation of hosted applications

- **Status:** accepted
- **Date:** 2026-12-02
- **Context:** security audit of M18/M19 (`docs/security/audit-2026-12-m19.md`); the runner puts
  every application environment in its own Docker bridge network (ADR-0053), but a container
  could still open connections to the host and through it to everything the host reaches

## Problem

Docker keeps bridge networks apart from each other, but not from the host. Checked on Ubuntu 24.04 with
Docker 29.5: a container of one tenant reached

- the ports the runner publishes for the gateway on the platform bridge (`10.233.0.1:<port>`),
  that is **another tenant's workload, past the gateway and its authentication**;
- every service listening on the host (SSH, anything bound to `0.0.0.0`);
- private ranges and cloud metadata (`169.254.169.254`) the host can route to.

## Decision

- **A pool for tenant networks.** The runner creates application networks with a `/24` from
  `--tenant-subnets` (`OPNGW_TENANT_SUBNETS`, default `10.234.0.0/16`, 256 networks), so they can
  be told apart from the platform's own networks.
- **Host firewall** (`deploy/host/opngw-firewall.sh`, run by `opngw-firewall.service` after every
  Docker start; `install.sh` installs both). For packets from the pool:
  - `DOCKER-USER` → chain `OPNGW-TENANT`: established connections and traffic within one bridge
    (`physdev --physdev-is-bridged`: the application's own components) pass; new connections
    whose **original** destination is private (RFC 1918, CGNAT, link-local, loopback) are dropped;
    everything else (the internet) passes.
  - `INPUT`: new connections to the host itself are dropped.
- **The original destination decides** (`conntrack --ctorigdst`), not the destination after
  Docker's DNAT: an application that calls a public domain of the installation (its own API, the
  object storage, the database API) reaches the gateway through the host's public address, while
  the same port behind a private address stays closed.
- DNS keeps working: Docker's embedded resolver forwards from the host's namespace.
- **Builds are tenant code too.** BuildKit runs each `RUN` step of a tenant's Dockerfile. It now
  sits in its own network `opngw-build` (`OPNGW_BUILD_SUBNET`, default `10.234.255.0/24`, inside
  the isolated pool) with only the registry and the runner, so a build step reaches the registry
  and the internet but not control, storage, databases or the host. BuildKit runs with its process
  sandbox (`systempaths=unconfined` instead of `--oci-worker-no-process-sandbox`): each step gets
  its own PID namespace and sees neither `buildkitd` (with the registry login of the current push)
  nor other builds.

Checked in an Ubuntu 24.04 VM with Docker 29.5 and BuildKit v0.20 (before → after). Builds: a step saw
`buildkitd` as PID 1 → only its own processes; control reachable by address → **blocked**;
registry and internet reachable → reachable. Applications: own network open → open; another tenant's
published workload open → **blocked**; host service open → **blocked**; gateway through the public
address open → open; internet open → open; gateway → workload open → open; DNS ok → ok.

## Consequences

- Applications reach each other only through the gateway (routes, authentication, WAF); a
  database or worker of one environment is reachable only from that environment.
- Applications cannot use services on the host's private network directly (e.g. a database in
  the same VPC); such a service needs a public address or a later explicit allow list.
- Networks created before the pool existed keep their addresses (and are not covered) until the
  environment is removed; new deployments of new environments use the pool.
- Hosts without `iptables`/`br_netfilter` (rootless Docker, other runtimes) do not get the
  isolation; `install.sh` reports it.

## Addendum 2026-12-05: the gateway on private addresses

An installation on a private network (a lab, a LAN; ADR-0137) serves its route hosts, sign-in
pages and console on a private address of the host. The rules above dropped every connection from
a tenant network to a private destination, so an application could not reach its own hosts, its
user directory's discovery document or the management API at all, even though it reaches the same
gateway through a public address elsewhere.

`opngw-firewall` now lets tenant networks open TCP connections that Docker translated (conntrack
state `DNAT`) from port 80 or 443: Docker translates only connections to the host's own
addresses, and on those ports only the gateway is published. Everything else stays as decided:
other private destinations, other tenants' published ports, the platform's services and the host's
own services (`INPUT`) remain closed. The host script is renewed by `./install.sh --update` on the
host (the updater cannot change host files).

