# Runner nodes

A runner runs the containers of hosted applications (M18, in progress; background: ADR-0053). It
is a host with the Docker Engine and `opngw-agent run`, connected to the control plane like a
gateway. The control plane decides what runs; the runner checks everything it receives.

> Deployments ([guide](deployments.md)) assign applications to runners.

With `install.sh` the runner, an internal registry and BuildKit are set up on the same host and
the runner joins by itself (ADR-0057); the steps below are for additional runners.

## 1. Join

1. In the platform console open **Nodes → Setup keys** and create a key with the role **Runner**.
2. On the host, enroll with the key and the CA of the control plane's sync API:

```sh
opngw-agent enroll \
  --endpoint https://control.example.com:8444 \
  --ca /etc/opngw/sync-ca.pem \
  --setup-key-file /run/secrets/opngw-setup-key \
  --state-dir /var/lib/opngw-agent
```

The node token, the control plane's signing key and the node certificate land in the state
directory (mode 0600). A key that requires approval keeps the runner waiting until an administrator
approves it under **Nodes**.

## 2. Run

```sh
opngw-agent run \
  --endpoint https://control.example.com:8444 \
  --ca /etc/opngw/sync-ca.pem \
  --state-dir /var/lib/opngw-agent \
  --publish-address 10.0.0.5 \
  --allow-registry ghcr.io/acme \
  --allow-registry docker.io/library/postgres \
  --registry-auth /etc/opngw-agent/registries.json
```

| Option | Default | Meaning |
|---|---|---|
| `--endpoint`, `--ca` | – | sync API of the control plane (also `OPNGW_ENDPOINT`, `OPNGW_CA`) |
| `--state-dir` | `/var/lib/opngw-agent` | files from `enroll`, plus the last verified assignment |
| `--docker-socket` | `/var/run/docker.sock` | Docker Engine API |
| `--publish-address` | `127.0.0.1` | private address published ports are bound to; the gateway connects there. `0.0.0.0` is refused |
| `--allow-registry` | none | image repositories the runner pulls from (prefix of `registry/path`; Docker Hub images are `docker.io/library/<name>`). Without one every image is refused |
| `--registry-auth` | none | `{ "ghcr.io": { "username": "…", "password": "…" } }` for private registries |
| `--workerd-image` | none | the `workerd` image (pinned by digest) for isolate hosts (ADR-0086, `OPNGW_WORKERD_IMAGE`); without it the runner hosts no isolates. `install.sh` pins the release's image |
| `--bindings-volume` | none | Docker name of the volume at `--bindings-dir` (`OPNGW_BINDINGS_VOLUME`, `opngw_bindings` in the compose file): isolate hosts mount its `sockets/<tenant>` for their bindings |
| `--pretty` | off | human-readable logs instead of JSON |

On a single host with opngw and the runner together, keep `--publish-address 127.0.0.1`.

## 3. What the runner does

- Each application environment gets its own network, a `/24` of `--tenant-subnets`
  (`OPNGW_TENANT_SUBNETS`, default `10.234.0.0/16`). `opngw-firewall.service` (installed by
  `install.sh`; on other hosts copy `deploy/host/opngw-firewall.sh` and
  `deploy/systemd/opngw-firewall.service`) keeps these networks away from other tenants, the
  platform's services, the host and private ranges; they reach the internet and the installation's
  public domains (ADR-0072).
- Containers without `resources` in the manifest get 1 GiB of memory (no swap on top) and one CPU
  core, so one of them cannot take the whole host.
- It only touches containers, networks and volumes labelled `com.opngw.managed=true` (or `io.opngw.managed=true`, from before the move to opngw.com).
- Images must be pinned by digest and come from an allowed repository.
- Containers run without privileges, host network or host paths, with reduced capabilities,
  `no-new-privileges`, a process limit, bounded logs and the manifest's memory and CPU limits.
- Each application environment gets its own network; components reach each other by name
  (`http://api:8080`, `db:5432`).
- Containers receive `OPNGW_APPLICATION`, `OPNGW_ENVIRONMENT`, `OPNGW_COMPONENT` and
  `OPNGW_REPLICA`. `start` from the manifest replaces the image's `CMD`; its `ENTRYPOINT` stays.
- A changed component is replaced without a gap: the new container starts next to the old one,
  which is removed 30 seconds after the new one passes its readiness check (time for the gateway
  to switch).
- Secret values are fetched from the control plane when a container is created and passed as
  variables; they are not stored by the runner.
- Volumes are never removed automatically.
- The last verified assignment is kept on disk: after a restart the runner keeps running what it
  ran, even while the control plane is unreachable.

The runner reports every container (state, published address, exit code) every 10 seconds and
after each change; it never sends container output or variables.
