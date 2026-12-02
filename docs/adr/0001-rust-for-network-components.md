# ADR-0001: Rust for network components, control plane and CLI

- **Status:** accepted
- **Date:** 2026-11-18
- **Refs:** PLAN.md §2, §3.1

## Context

opngw processes untrusted traffic on the hot path and manages key material. Memory safety and predictable latency are core requirements.

## Decision

All network components (`opngw-edge`, `opngw-gateway`), the control plane, the PKI and the CLI are written in Rust (tokio, rustls, axum, tonic). A Cargo workspace under `crates/` holds all crates; `unsafe_code` is forbidden workspace-wide.

## Consequences

- One language for all backend components, shared types via `opngw-core`.
- Exceptions to `forbid(unsafe_code)` require their own ADR.
- Higher entry barrier for contributors than e.g. Go.
