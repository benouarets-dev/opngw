# ADR-0008: Gateway configuration file in TOML

- **Status:** accepted
- **Date:** 2026-11-22
- **Refs:** PLAN.md §3.5, §9 (declarative configuration), M1

## Context

In M1 the gateway reads its configuration from a file; from M2 the same schema arrives as signed
snapshots via the sync API. The schema lives in `opngw-core::config` and is deserialized with serde.

## Decision

The file format is **TOML** (`toml` crate). Unknown fields are rejected (`deny_unknown_fields`),
durations are integer milliseconds (`*_ms`), and the loader validates and normalizes the whole file
before the gateway starts (`opngw-gateway --check` runs only this step).

## Alternatives

| Option | Pros | Cons |
|---|---|---|
| TOML | maintained parser, explicit types, comments, common in Rust tooling | deeply nested structures get verbose |
| YAML | familiar from Kubernetes/GitOps | `serde_yaml` is deprecated/unmaintained (flagged by `cargo deny`, see ADR-0007), implicit typing pitfalls |
| JSON | universal | no comments, poor for hand-written files |

## Consequences

- The schema is format-agnostic (serde); the declarative `opngw config apply` format of M7 can add YAML
  once a maintained parser is chosen, without changing the schema.
- No duration strings (`"5s"`): avoids another dependency (`humantime` is flagged as unmaintained).
