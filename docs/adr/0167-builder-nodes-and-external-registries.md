# ADR-0167: Builder nodes and external registries

- **Status:** accepted
- **Date:** 2026-12-07
- **Context:** images of hosted applications were built only by the runner that runs the
  deployment, with BuildKit next to it (ADR-0057, ADR-0058), and pushed only to the installation's
  registry. A build is the most expensive and the least trusted thing a runner does: it runs code
  from the tenant's repository. Related decisions: ADR-0053 (runner nodes), ADR-0054 (hosting
  secrets and the vault), ADR-0071 (the tenant's tables for export and import), ADR-0101 (framework
  presets), ADR-0102 (live build output), ADR-0150 (portable control store SQL).

## Decision

1. **Role `builder`.** A new node role (`NodeRole::Builder`, migration 0205 rebuilds the role
   checks of `nodes` and `setup_keys`). A builder enrolls with a setup key of the role `builder`
   like every node and runs `opngw-agent build`: rootless BuildKit next to it, no Docker Engine
   socket, no workloads.
2. **Only the job channel.** A builder may call `Builds`, `BuildResult` and `BuildOutput` of the
   runner API, and `Join` and `Rotate` of the sync API. Every other call answers
   `PERMISSION_DENIED`: the rest of the runner API (assignments, secrets, bindings, logs, pull
   logins), `Certify` (a builder holds no node certificate), the data plane calls of the sync API,
   the storage, database, media and mail services. It never receives control plane secrets,
   tenant secrets or configuration.
3. **Contact.** Builders do not watch assignments: `BuildsRequest.software_version` reports the
   agent version, and the open build stream refreshes the node's last contact every 30 seconds. A
   builder counts as online for two minutes after its last contact.
4. **Scheduling.** A new build goes to the approved, online builder with the fewest queued and
   running builds (ties by id), and to the deployment's runner while no builder is online, so a
   single host keeps building as before. The preset check (agent 0.1.6, ADR-0101) applies to the
   node chosen. The hosting loop looks at every building deployment: a queued or running build
   whose builder is no longer online is queued again on another builder or on the runner.
5. **Timeout.** Each `BuildJob` carries `timeout_seconds` (55 minutes, below the deployment's hour):
   the node stops BuildKit when it is reached and reports the build failed with "timed out".
6. **External registries.** A tenant keeps logins for external OCI registries in
   `container_registries` (migration 0206): name, host, username and the password sealed with the
   vault under `container-registry:<id>`. The API
   (`/api/v1/tenants/{tenant}/container-registries`, `ConfigRead` to list, `ConfigWrite` to
   change) never returns the password: it is set on create, replaced with `PUT` (host, username
   and password together) or deleted. The audit log records `registry.create`, `registry.update`
   and `registry.delete` with name, host and username, never the password. Tenant export and
   import carry the sealed password like other sealed columns; deleting the tenant or the
   organization removes the rows.
7. **Push.** `components.<name>.build.registry` names a registry of the tenant and
   `build.repository` the repository in it (both together). The build pushes
   `<host>/<repository>:<tag>`; the deployment runs it by digest from the same host. Only when the
   control plane hands out the job does it open the password and put it into the `BuildJob`
   (`RegistryLogin`). The node writes it to a Docker `config.json` in a fresh directory on tmpfs
   (mode 0600) for this build only, passes the directory as `DOCKER_CONFIG`, and removes it when
   the build ends, fails or times out. At start the agent removes every such directory a killed
   process left behind. The password never appears in arguments, in the environment of other
   processes, in the build log or in the agent's own log.
8. **Pull.** A runner that pulls an image whose host is not in its own `--registry-auth` asks
   `PullLogin(workload)`: the control plane answers with the login of the workload's tenant for
   that host, or an empty one. The runner uses it for that pull only and keeps it in memory. The
   runner's `--allow-registry` list still decides which repositories it pulls at all.

## Consequences

- Builds leave the runners as soon as one builder is online; an installation without builders
  behaves as before.
- A compromised builder sees the repositories and the push logins of the builds it was given, for
  as long as each build runs; it reaches no workload, secret or configuration.
- Registry passwords are not shown again: an operator who lost one replaces it.
- `install.sh --role builder` sets up a builder host (BuildKit and the agent); it is documented in
  the self-hosting guide next to runners.
