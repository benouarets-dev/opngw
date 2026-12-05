# Advisory exceptions

Every ignored RustSec advisory is listed here with its justification and a review trigger. The same
IDs are configured in `deny.toml` and `.cargo/audit.toml`; `scripts/check.sh` fails on everything else.

| Advisory | Crate | Path | Why opngw is not affected | Review when |
|---|---|---|---|---|
| [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071) (Marvin attack) | `rsa 0.10.0-rc.19`, `rsa 0.9` | `webauthn-rs` → `crypto-glue`; `opngw-control` (DKIM key generation, ADR-0108); `opngw-proxy` → `mail-auth` (DKIM verification of inbound mail on edges, ADR-0111) | The control plane only **verifies** RS256 passkey signatures with public keys (`RS256VerifyingKey`) and **generates** DKIM keys with this crate; DKIM signatures are made with ring. Edges only **verify** DKIM signatures of received mail with the senders' public keys. The attack recovers private keys through timing of private-key operations (decryption, signing), which opngw never performs with this crate. | `webauthn-rs` accepts `rsa >= 0.10.0`; then remove the exception (and move key generation to that release). |
| [RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543) (unmaintained) | `chrono 0.4.45` | optional dependency of `serde_with` (via `webauthn-rs`) | Listed in `Cargo.lock` only; no feature enables it, `cargo tree --target all -e all -i chrono` finds no path, so it is never compiled. Only `cargo audit` (lockfile scan) reports it; `cargo deny` (build graph) does not. | `chrono` appears in `cargo tree`, or `serde_with` drops it. |
| [RUSTSEC-2024-0436](https://rustsec.org/advisories/RUSTSEC-2024-0436) (unmaintained) | `paste 1.0.15` | `opngw-images` → `image` → `ravif` → `rav1e` (AVIF encoding, ADR-0131) | Not a vulnerability: the author archived the crate. `paste` is a procedural macro that only runs at compile time inside `rav1e`; no `paste` code is in the binaries. | `rav1e` moves to `pastey` or another replacement; then remove the exception. |
