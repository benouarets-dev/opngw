# ADR-0074: One repository per deployable part

- **Status:** accepted
- **Date:** 2026-12-02
- **Context:** opngw goes public. Until now everything lived in one repository; the parts are
  released and used independently (images, the agent skills through `npx skills`, the Terraform
  provider through a registry that requires its own repository).

## Decision

Repositories under `github.com/benouarets-dev`, each with its own `scripts/check.sh` (no CI):

| Repository | Content | Depends on |
| --- | --- | --- |
| `opngw` | control plane, gateway, edge, CLI, shared crates (core, proto, proxy, WAF, identity, PKI, SAML), installer, Compose, deploy files, docs and ADRs | storage, database |
| `opngw-storage` | object storage engine (ADR-0060) | – |
| `opngw-database` | SQLite engine (ADR-0064, ADR-0067) | storage |
| `opngw-agent` | node agent: runner, storage and database node | opngw (core, proto), storage, database |
| `opngw-console`, `opngw-platform`, `opngw-login` | the Next.js apps (ADR-0017, ADR-0048) | management API |
| `opngw-skills` | agent skills (ADR-0044) | – (checked by opngw's facts test) |
| `terraform-provider-opngw` | Terraform/OpenTofu provider | management API |

- Rust crates of another repository are git dependencies pinned to a tag (`tag = "v0.1.0"`,
  commit in `Cargo.lock`); `deny.toml` allows git sources of `benouarets-dev` only.
- The installer builds control and gateway from the checkout and the consoles and the agent from
  tagged releases of their repositories (Compose git build contexts, `OPNGW_*_REF`, default the
  matching release).
- All repositories share one version; a release tags each of them.
- The facts test of the skills stays in opngw (it needs the code) and reads a checkout of
  `opngw-skills` next to opngw (`OPNGW_SKILLS_DIR`); `scripts/check.sh` requires it and runs the
  skills' own checks (installer, starters) against the gateway it built.

## Consequences

- A change of the sync protocol or of shared types needs a tag in opngw before the agent can use
  it; a change of an engine needs a tag there before opngw and the agent can use it.
- Contributors can work on a console or the skills without the Rust toolchain.
- History of all repositories starts with the public release.
