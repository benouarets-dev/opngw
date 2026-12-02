# ADR-0007: Proxy foundation

- **Status:** accepted
- **Date:** 2026-11-22
- **Refs:** PLAN.md §5, D2 · Spike: `spikes/d2-proxy/`

## Context

Gateway and edge need a fast, secure HTTP foundation (HTTP/1.1, HTTP/2, later HTTP/3), TLS 1.3 via
rustls and an extensible request pipeline (PLAN §5.1). The configuration comes as signed snapshots from
the sync API and must be swapped atomically at runtime (PLAN §3.5).

## Options

| Option | Pros | Cons |
|---|---|---|
| hyper + tower + rustls | full control, native rustls, tower middleware fits the pipeline, small dependency tree | more to build ourselves (LB, health checks, connection pools) |
| Pingora (rustls backend) | proven under high load, much proxy logic ready-made, frugal buffering out of the box | large dependency tree with `cargo deny` findings, needs CMake, own server lifecycle, rustls backend younger than OpenSSL/BoringSSL |

## Spike

Two minimal reverse proxies with the same behavior: TLS termination (self-signed, negotiated TLS 1.3),
HTTP/1.1 + HTTP/2 via ALPN, 4 worker threads, pooled plain HTTP/1.1 to one upstream (pool size 4096 for
both). Variant A uses hyper 1.12 + hyper-util + tokio-rustls 0.26 (rustls 0.23), variant B uses
Pingora 0.9.1 with `features = ["proxy", "rustls"]`. Reproduce with `spikes/d2-proxy/bench.sh`.

**Environment:** Apple M1 Pro (8 cores), 16 GiB, macOS 27; load generator (oha 1.17, rustls), proxies
and upstream on the same machine. 15 s per run. Baseline without proxy (plain HTTP/1.1, 64 connections):
~65,000 req/s (1 kB), ~39,000 req/s (64 kB).

| Body | Protocol | Conns (streams) | hyper req/s | Pingora req/s | hyper p99 | Pingora p99 | hyper peak RSS | Pingora peak RSS |
|---|---|---|---:|---:|---:|---:|---:|---:|
| 1 kB | HTTP/1.1 | 64 | 34,281 | 33,485 | 2.35 ms | 2.99 ms | 11 MiB | 18 MiB |
| 1 kB | HTTP/1.1 | 256 | 33,793 | 34,317 | 9.46 ms | 8.69 ms | 29 MiB | 33 MiB |
| 1 kB | HTTP/2 | 64 (×4) | 34,902 | 35,567 | 8.29 ms | 14.23 ms | 31 MiB | 35 MiB |
| 1 kB | HTTP/2 | 256 (×4) | 33,715 | 33,809 | 32.32 ms | 32.94 ms | 99 MiB | 65 MiB |
| 64 kB | HTTP/1.1 | 64 | 11,013 | 11,038 | 6.64 ms | 6.80 ms | 99 MiB | 68 MiB |
| 64 kB | HTTP/1.1 | 256 | 8,829 | 8,892 | 30.96 ms | 30.69 ms | 103 MiB | 49 MiB |
| 64 kB | HTTP/2 | 64 (×4) | 11,303 | 10,213 | 24.23 ms | 26.63 ms | 186 MiB | 55 MiB |
| 64 kB | HTTP/2 | 256 (×4) | 6,667 | 6,631 | 797 ms | 816 ms | 381 MiB | 109 MiB |

Idle RSS: hyper 3 MiB, Pingora 17 MiB. Release binaries (unstripped): hyper 3.5 MB, Pingora 9.0 MB.

### Findings

1. **Throughput and latency are equal** within measurement noise in every scenario. Both proxies reach
   about half the baseline, the limit being TLS plus the shared 8 cores (load generator, proxy and
   upstream compete). The foundation choice does not decide raw performance.
2. **Memory:** with large bodies under high concurrency, the naive hyper proxy uses 2–3.5× more memory.
   The spike uses hyper's default buffer and HTTP/2 flow-control window sizes; Pingora tunes these.
   For opngw this means: explicit limits for buffers, HTTP/2 windows, concurrent streams and body sizes
   are mandatory (they are required anyway for PLAN §5.1 size limits and Slowloris protection).
3. **Supply chain:** Pingora adds ~212 crates (hyper stack: ~61). With the opngw `deny.toml`, the
   Pingora tree fails `cargo deny`: license `CC0-1.0` (`tiny-keccak` via `ahash`/`flurry`) and the
   unmaintained crates `derivative`, `serde_yaml`/`unsafe-libyaml`, `rustls-pemfile` and `chrono`
   advisory. The hyper stack passes cleanly.
4. **Build:** Pingora needs CMake (`libz-ng-sys`) – an additional C toolchain dependency.
5. **Control:** with hyper we own the accept loop, TLS config (TLS 1.3 only, mTLS to targets, client
   certificates) and the request pipeline as tower layers; atomic snapshot swaps are a plain
   `ArcSwap`. Pingora brings its own server lifecycle (daemon, YAML config, Linux-oriented graceful
   upgrade) that overlaps with our sync API design.
6. **Test tooling:** the Homebrew build of `oha` uses macOS native TLS without TLS 1.3 support; the
   bench script builds oha with rustls locally.

### Not measured

HTTP/3, mTLS to targets, hot-reload latency, Linux (epoll, `SO_REUSEPORT`), separate load generator
host. These follow as benchmarks in M1 with the real gateway.

## Decision

opngw builds on **hyper + tower + rustls** (tokio). The request pipeline (PLAN §5.1) is a stack of tower
layers; configuration snapshots are swapped atomically.

## Consequences

- Load balancing, connection pools and health checks are our own code in `opngw-proxy` (M1).
- M1 must set explicit limits for header/body sizes, buffers, HTTP/2 windows and concurrent streams;
  memory under load becomes an M1 benchmark criterion.
- Pingora's design (pool tuning, buffer reuse) is a reference for tuning; we can revisit Pingora if
  its dependency tree passes `cargo deny`.
- A benchmark gate on Linux with a separate load generator host is added in M1/M10.

## Addendum (2026-11-22): per-client connections and per-route body size

- `limits.max_connections_per_ip` (default 256, 0 = off) bounds the concurrent connections of one
  client address on the public listener, IPv6 per /64 (one host usually controls a /64); further
  connections are closed before the TLS handshake and counted in
  `opngw_rejected_connections_per_ip_total`. Edge nodes on the edge listener are not limited.
- Routes can set a lower body limit (`max_body_bytes`, 1 byte – 1 GiB, set in the console); the
  node's `limits.max_body_bytes` always applies on top. Requests above it get 413, also for
  streamed bodies without `Content-Length`.
- Size conditions beyond that are rules: `http.content_length > 1000000`, `len(http.uri) > 2048`,
  `len(http.header["cookie"]) > 8192`.

