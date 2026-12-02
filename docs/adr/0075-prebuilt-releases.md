# ADR-0075: Releases with prebuilt binaries and images

- **Status:** accepted
- **Date:** 2026-12-02
- **Context:** the installer built every image on the server (ADR-0057, ADR-0074): slow, and small
  servers ran out of memory compiling the control plane. There is no CI (by decision).

## Decision

- **`scripts/publish.sh` makes a release on a developer machine.** It cross-compiles control,
  gateway, edge, the CLI (this repository, HEAD) and the agent (`opngw-agent` at the ref Compose
  builds) for `linux/amd64` and `linux/arm64` with `cargo zigbuild` against glibc 2.36, the libc
  of the runtime image. The web apps are built once as Next.js standalone servers (plain
  JavaScript; the script refuses a build with native modules).
- **Images only copy files** (`deploy/docker/release.Dockerfile`, `web-release.Dockerfile`), so
  both platforms build without emulation. They are pushed as
  `ghcr.io/benouarets-dev/opngw/<component>:<version>` (and `latest`) with the same runtime,
  user and entry points as the source build.
- **GitHub release `v<version>`** of opngw with `opngw-<version>-linux-<arch>.tar.gz` (binaries,
  systemd units, example configuration) and `SHA256SUMS-<version>`; the tag marks the sources.
- **The installer installs releases.** Without a checkout it fetches the latest release (or
  `OPNGW_REF`), and pulls the images of the checkout's version; `--build` builds from source as
  before (Compose git contexts). The mode is kept for `--update`.

## Consequences

- An installation or update takes minutes and little memory; building from source stays possible.
- A release needs zig, cargo-zigbuild, pnpm, docker buildx and `gh` with `write:packages` on the
  publishing machine; the packages on ghcr.io must be public once (package settings).
- The version in `Cargo.toml` names a release: raise it before publishing; `main` between
  releases installs the latest published release, not `main`.

## Addendum 2026-12-02: builds in GitHub Actions

Releases are built by `.github/workflows/release.yml` when a tag `v<version>` is pushed (public
repositories run standard GitHub-hosted runners, amd64 and arm64, at no cost): native builds in
`rust:1.100-bookworm` (glibc of the runtime image) on `ubuntu-24.04` and `ubuntu-24.04-arm`, the
web apps once, the same copy-only Dockerfiles, images with the repository annotation, and the
release archives. Quality gates stay local: `scripts/check.sh` before the tag. The workflow pushes
with the repository's `GITHUB_TOKEN`; packages linked to another repository (agent, consoles,
sign-in pages) need opngw as a writer in their Actions access settings. `scripts/publish.sh`
remains the local fallback.
