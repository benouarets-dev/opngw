# Fuzzing campaign (M10)

> As of: 2026-11-24 · Harness: `fuzz/` (`cargo-fuzz` + libFuzzer, nightly Rust) · Runner: `scripts/fuzz-campaign.sh`

## Attack-surface coverage

Every parser that handles untrusted external bytes or operator-supplied schemas has a dedicated
libFuzzer target in `fuzz/fuzz_targets/`:

| Target | Crate / parser | Untrusted input surface |
|---|---|---|
| `config` | `opngw-core::config` | Gateway TOML configuration & routing validation |
| `router` | `opngw-proxy::router` | Host/prefix matching & path safety (`is_safe_path`) |
| `jwt` | `opngw-identity` | Bearer JWT parsing, header/claim decoding, signature verification |
| `ocsp` | `opngw-pki::ocsp` | ASN.1 DER OCSP request decoding |
| `expr` | `opngw-waf::expr` | Custom firewall rule expression lexer, parser, typechecker, evaluator |
| `waf` | `opngw-waf::managed` | Managed ruleset normalization, SQLi tokenizer, XSS/CMDi/LFI/SSRF/protocol checks |
| `tls` | `opngw-waf::tls` | Raw TLS `ClientHello` parsing and JA4 fingerprinting |
| `openapi` | `opngw-waf::openapi` | OpenAPI 3.x document compilation, `$ref` resolution, request validation |
| `saml` | `opngw-saml` | Strict XML parser, exclusive C14N, XML-DSig verification, SAML 2.0 metadata & responses |

## Campaign results (2026-11-24)

Command: `OPNGW_FUZZ_SECONDS=45 scripts/fuzz-campaign.sh`

| Target | Executions | Duration | Crashes / panics |
|---|---:|---:|---:|
| `config` | 601,356 | 46 s | 0 |
| `expr` | 122,840 | 46 s | 0 |
| `jwt` | 5,401,599 | 46 s | 0 |
| `ocsp` | 877,320 | 46 s | 0 |
| `openapi` | 772,659 | 46 s | 0 |
| `router` | 208,975 | 46 s | 0 |
| `saml` | 915,937 | 46 s | 0 |
| `tls` | 880,451 | 46 s | 0 |
| `waf` | 92,956 | 46 s | 0 |
| **Total** | **9,874,093** | **414 s** | **0** |

## Ongoing verification

- Every local run of `scripts/check.sh` exercises all 9 targets for `OPNGW_FUZZ_SECONDS` (default
  15 s per target).
- Before tagging a release, run a longer campaign:
  ```bash
  OPNGW_FUZZ_SECONDS=300 scripts/fuzz-campaign.sh
  ```
