# ADR-0005: License AGPL-3.0-only

- **Status:** accepted
- **Date:** 2026-11-18
- **Refs:** PLAN.md §2, D1, D12

## Context

opngw should be free to use, but improvements should flow back even when it is operated as a network service.

## Decision

The whole repository is licensed **AGPL-3.0-only**. Dependencies must be compatible (checked by `cargo deny`).

## Consequences

- A permissive exception for client SDKs is open (D1).
- The contribution model (DCO or CLA) is open (D12).
