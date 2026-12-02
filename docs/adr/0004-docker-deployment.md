# ADR-0004: Docker as deployment target

- **Status:** accepted
- **Date:** 2026-11-18
- **Refs:** PLAN.md §2, §6.2

## Context

opngw should scale horizontally and be easy to operate.

## Decision

Every component ships as its own Docker image: distroless/scratch, non-root, read-only rootfs, multi-arch, signed (Cosign), with SBOM. Compose examples for single-node and cluster live under `deploy/`.

## Consequences

- Kubernetes (Helm/operator) follows only after 1.0.

## Addendum (2026-11-22): deployment targets

- Equal focus on **single binaries as system services** (hardened systemd units, deb/rpm, tarballs)
  and **standalone Docker**; both are first-class (PLAN §6.2, §6.3).
- **Kubernetes** gets its own milestone M16 (Helm chart with the same images; operator later).
- The edge tier is optional (D17): gateways can sit behind an external load balancer (Hetzner LB,
  cloud LBs, Kubernetes `LoadBalancer` services) using PROXY protocol v2 or trusted proxies (M6).
