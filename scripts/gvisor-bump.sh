#!/usr/bin/env bash
# Pins another gVisor release (ADR-0169 §8): downloads its tarballs for x86_64 and aarch64,
# checks them against the SHA-512 gVisor publishes next to them and writes the release and the
# SHA-256 of both into install.sh, the one place they are pinned. Usage: gvisor-bump.sh 20261130.0
set -euo pipefail
release="${1:?usage: $0 <release, e.g. 20261130.0>}"
[[ "$release" =~ ^[0-9]{8}\.[0-9]+$ ]] || { echo "not a gVisor release: $release" >&2; exit 1; }
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
base="https://storage.googleapis.com/gvisor/releases/release/${release}"
declare -A sums
for arch in x86_64 aarch64; do
  curl -fsSL -o "$work/$arch.tar.bz2" "$base/$arch/gvisor.tar.bz2"
  curl -fsSL -o "$work/$arch.sha512" "$base/$arch/gvisor.tar.bz2.sha512"
  echo "$(awk '{print $1}' "$work/$arch.sha512")  $work/$arch.tar.bz2" | sha512sum -c - >/dev/null
  sums[$arch]="$(sha256sum "$work/$arch.tar.bz2" | awk '{print $1}')"
done
sed -i \
  -e "s/^GVISOR_RELEASE=\".*\"/GVISOR_RELEASE=\"${release}\"/" \
  -e "s/^GVISOR_SHA256_X86_64=\".*\"/GVISOR_SHA256_X86_64=\"${sums[x86_64]}\"/" \
  -e "s/^GVISOR_SHA256_AARCH64=\".*\"/GVISOR_SHA256_AARCH64=\"${sums[aarch64]}\"/" \
  "$ROOT/install.sh"
grep -E '^GVISOR_(RELEASE|SHA256_)' "$ROOT/install.sh"
echo "Pinned gVisor ${release}; run the runner's probe on a lab host before merging."
