# ADR-0044: Agent skills

- **Status:** accepted
- **Date:** 2026-11-24
- **Context:** coding agents should be able to build applications behind opngw quickly and correctly

## Context

Agents know nothing about opngw, guess field names and skip what matters (verifying the identity
header, default-deny, dry runs). Prose documentation alone does not help: it is written for people,
not loaded by task, and goes stale without anyone noticing.

## Decision

- **Skills in the repository** (`skills/<name>/SKILL.md`, the open agent skills format), split by task:
  an entry skill `opngw` that routes, and one skill each for building applications, installing,
  configuration, authentication, identity, protection, versions, certificates, operations and the
  management API. Details are in `references/`, loaded only when needed.
- **Installation** with existing tools: `npx skills add` and `pnpm dlx skills add` read the repository
  directly, so no npm package is needed. For machines without Node.js `skills/` is also a Python
  package without dependencies (`uvx … opngw-skills`), built from the same files. It never replaces a
  directory that is not the skill of that name.
- **Starters** for Node.js, Python and Go with a tested verifier, a local gateway (own CA, API key) and a
  read-only check of the prerequisites.
- **Kept current by the gate.** Skills change in the same commit as the code they describe:
  - `crates/opngw-control/tests/skills` applies and deploys every configuration example, loads node
    configurations, parses commands, looks up endpoints and methods, generates the endpoint reference
    and compares documented fields, rule fields, error codes, categories and scopes with the code;
  - `scripts/skills.sh` tests the installer, checks that the wheel contains every skill, and runs each
    starter against a real gateway: no key, valid key, missing scope, no header, forged header, wrong
    audience.
- **Versioned:** `metadata.version` equals the workspace version; agents compare it with
  `opngw --version` and update.

## Consequences

- A renamed field, command or endpoint fails the gate until the skill is corrected. Explanations in
  prose are not checked and need the author's attention.
- The gate needs `uv`.
- Writing the tests found that YAML 1.1 booleans broke `retries.on`; `opngw` now reads YAML 1.2 booleans.
- **License:** starters (`skills/opngw-app/assets`, with SPDX lines) and code blocks in the skills and in
  `docs/guides/` are MIT, so copied code does not put applications under the AGPL. Skill texts, the
  installer and opngw itself stay AGPL-3.0-only. SDKs and the `opngw-identity` crate remain open (D1).
- Publishing to PyPI or npm is a release step (M10).
