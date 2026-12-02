# ADR-0057: Runner, internal registry and BuildKit on the single host

- **Status:** accepted
- **Date:** 2026-12-01
- **Context:** M18 one-click hosting (`docs/plans/m18-one-click-hosting.md`); builds on ADR-0053
  (runner nodes) and ADR-0056 (no extra reverse proxy)

## Context

After `install.sh` one server should host applications without further steps: something has to
run containers, store the images built from repositories, and build them. Nothing of that may be
reachable from the internet, and a build of an untrusted repository must not get host privileges.

## Decision

- **Runner** (`opngw-agent run` in the `agent` image) joins with a declared setup key of the role
  `runner` (`OPNGW_RUNNER_KEY`, `--setup-key`/`OPNGW_SETUP_KEY`, enrolls only when the state
  directory has no node token). It uses the host's Docker Engine through the socket (group via
  `group_add`), runs read-only without capabilities, and publishes application ports only on the
  bridge address of the `opngw` network (fixed subnet `10.233.0.0/24`, address `10.233.0.1`): the
  gateway reaches them, the internet does not.
- **Internal registry** (`registry:2.8.3`): TLS with a certificate from a local CA the installer
  creates (`.opngw/pki-local`, never leaves the host), htpasswd login with a generated password,
  bound to `127.0.0.1:5000` for the host's Docker Engine (which treats loopback registries as its
  own) and reachable as `registry:5000` inside the `opngw` network. The runner gets the login
  (`registry-auth.json`) and may pull from `localhost:5000` and Docker Hub's official images by
  default (`--allow-registries`).
- **BuildKit** (`moby/buildkit:v0.20.0-rootless`): rootless, mTLS on `buildkit:1234` with a client
  certificate only the runner has, trusts the registry through the local CA. Hosts that restrict
  unprivileged user namespaces (Ubuntu 23.10+) get the AppArmor profile `opngw-buildkit`, which
  allows user namespaces for this container only, instead of lifting the restriction host-wide.
- The installer creates all keys, certificates and passwords once and keeps them on re-runs; the
  files are readable only by the container user that needs them.

## Consequences

- A build pushes `registry:5000/<path>`; the runner deploys `localhost:5000/<path>@sha256:…`
  (same registry, same digest).
- More runners or a dedicated build host join later with setup keys; the registry then needs an
  address on the private network instead of loopback.
