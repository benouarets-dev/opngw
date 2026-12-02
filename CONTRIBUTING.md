# Contributing to opngw

Thanks for your interest! opngw is in its build-up phase – please discuss larger changes in an issue
first. The basis is [PLAN.md](PLAN.md).

## Prerequisites (macOS, Homebrew)

```bash
brew install rustup node pnpm cargo-deny cargo-audit cargo-fuzz gitleaks go uv
rustup default stable
rustup toolchain install nightly   # only for the fuzzing gate (cargo-fuzz)
```

The minimum supported Rust version is the current stable release (`rust-version` in `Cargo.toml`).

`rustup` is keg-only – `/opt/homebrew/opt/rustup/bin` and `~/.cargo/bin` must be on your `PATH`.

## Before every push

```bash
scripts/check.sh
```

The script runs all quality and security gates (formatting, Clippy, tests, `cargo deny`, `cargo audit`,
console lint/typecheck/build, a short fuzzing run, secret scan) and cleans up build artifacts afterwards.
There is deliberately **no CI** – a contribution is done only when the script passes locally.

## Conventions

- Everything in the repository is written in **English**: docs, code, comments, identifiers, file names
  and commit messages.
- Rust: `unsafe_code` is forbidden, Clippy (`pedantic`) without warnings.
- Commits follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, …).
- When a change completes a milestone item, tick it in [ROADMAP.md](ROADMAP.md) in the same commit.
- Agent skills ([opngw-skills](https://github.com/benouarets-dev/opngw-skills)) are part of a change: whoever changes configuration fields,
  commands, endpoints, error codes, rule fields or behavior described there updates the skill at the
  same time (ADR-0044). `scripts/check.sh` needs a checkout of opngw-skills next to this one and checks
  what can be checked; prose is up to the author.
- Architecture decisions are recorded as ADRs in `docs/adr/` (template: `0000-template.md`).
- Never report security vulnerabilities publicly – see [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contribution is published under [AGPL-3.0-only](LICENSE);
starters and code examples (see README) under [MIT](https://github.com/benouarets-dev/opngw-skills/blob/main/opngw-app/assets/LICENSE).
Whether a DCO sign-off (`git commit -s`) or a CLA will be required is still open (PLAN.md, D12).
