# Advisory exceptions

Every ignored RustSec advisory is listed here with its justification and a review trigger. The same
IDs are configured in `deny.toml` and `.cargo/audit.toml`; `scripts/check.sh` fails on everything else.

| Advisory | Crate | Path | Why opngw is not affected | Review when |
|---|---|---|---|---|
| [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071) (Marvin attack) | `rsa 0.10.0-rc.19` | `webauthn-rs` → `crypto-glue` | The control plane only **verifies** RS256 passkey signatures with public keys (`RS256VerifyingKey`). The attack recovers private keys through timing of private-key operations, which opngw never performs with this crate. | `webauthn-rs` accepts `rsa >= 0.10.0`; then remove the exception. |
| [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543) (unmaintained) | `chrono 0.4.45` | optional dependency of `serde_with` (via `webauthn-rs`) | Listed in `Cargo.lock` only; no feature enables it, `cargo tree --target all -e all -i chrono` finds no path, so it is never compiled. Only `cargo audit` (lockfile scan) reports it; `cargo deny` (build graph) does not. | `chrono` appears in `cargo tree`, or `serde_with` drops it. |
