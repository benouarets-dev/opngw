# Spike D2 – proxy foundation

Throw-away benchmark for [ADR-0007](../../docs/adr/0007-proxy-foundation.md): hyper + tower + rustls vs.
Pingora. Standalone Cargo workspace – not part of the main workspace and not covered by
`scripts/check.sh`.

| Binary | Purpose |
|---|---|
| `upstream` | plain HTTP/1.1 upstream on `127.0.0.1:9000`, `/1k` and `/64k` bodies |
| `proxy_hyper` | variant A on `127.0.0.1:8443` (hyper + tokio-rustls, TLS 1.3 only) |
| `proxy_pingora` | variant B on `127.0.0.1:8444` (Pingora, rustls backend) |
| `gencert` | self-signed `localhost` certificate (`cert.pem`, `key.pem`) |

```bash
./bench.sh        # 15 s per run, ~6 minutes; ./bench.sh 3s for a smoke run
cargo clean       # afterwards – target/ grows to several GB because of Pingora
```

Building needs CMake (`brew install cmake`) for Pingora's `libz-ng-sys`. The script builds `oha` with
rustls into `.tools/` because the Homebrew build lacks TLS 1.3 on macOS.
