#!/usr/bin/env bash
# Reproducible signed release builder and offline verifier (PLAN §10 D11, M10).
#
# Build a release (runs all quality gates, deterministic packages, CycloneDX SBOM, manifest, signing):
#   OPNGW_VERSION=1.0.0 COSIGN_KEY=release.key scripts/release.sh
#
# Generate SBOM + manifest only (dry run without Docker packaging):
#   OPNGW_VERSION=1.0.0 OPNGW_SBOM_ONLY=1 OPNGW_SKIP_CHECK=1 scripts/release.sh
#
# Verify an existing release in dist/ offline:
#   scripts/release.sh --verify 1.0.0
#
# Signing options (set one for signed releases):
#   COSIGN_KEY=<path>     sign SHA256SUMS and SBOM with cosign sign-blob
#   COSIGN_KEYLESS=1      keyless cosign sign-blob (Sigstore Fulcio/Rekor)
#   MINISIGN_KEY=<path>   sign with minisign
#   GPG_KEY=<key-id>      detached ASCII-armored GPG signature
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"

step() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }

verify_release() {
  local version=$1
  local sums="dist/SHA256SUMS-$version"
  local sbom="dist/opngw-$version-sbom.json"
  local manifest="dist/release-$version.json"

  [ -f "$sums" ] || { echo "missing: $sums" >&2; exit 1; }
  step "Verifying SHA-256 checksums ($sums)"
  (cd dist && shasum -a 256 -c "SHA256SUMS-$version")

  if [ -f "$sbom" ]; then
    step "Validating SBOM JSON ($sbom)"
    python3 - "$sbom" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    doc = json.load(f)
assert doc.get("bomFormat") == "CycloneDX", "unexpected bomFormat"
assert len(doc.get("components", [])) > 0, "empty SBOM components"
print(f"SBOM OK: {len(doc['components'])} components ({doc['specVersion']})")
PY
  fi

  if [ -f "$manifest" ]; then
    step "Validating release manifest ($manifest)"
    python3 - "$manifest" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    doc = json.load(f)
assert "version" in doc and "git_commit" in doc and "source_date_epoch" in doc
print(f"Manifest OK: version={doc['version']} commit={doc['git_commit']} epoch={doc['source_date_epoch']}")
PY
  fi

  for file in "$sums" "$sbom"; do
    [ -f "$file" ] || continue
    if [ -f "$file.sig" ] && [ -n "${COSIGN_PUB:-}" ]; then
      step "Verifying cosign signature for $file"
      cosign verify-blob --key "$COSIGN_PUB" --signature "$file.sig" "$file"
    elif [ -f "$file.minisig" ] && [ -n "${MINISIGN_PUB:-}" ]; then
      step "Verifying minisign signature for $file"
      minisign -V -p "$MINISIGN_PUB" -m "$file"
    elif [ -f "$file.asc" ]; then
      step "Verifying GPG signature for $file"
      gpg --verify "$file.asc" "$file"
    fi
  done

  printf '\n\033[1;32mRelease %s verified.\033[0m\n' "$version"
}

if [ "${1:-}" = "--verify" ]; then
  verify_release "${2:?usage: scripts/release.sh --verify <version>}"
  exit 0
fi

version=${OPNGW_VERSION:?set OPNGW_VERSION, e.g. 1.0.0}

if [ "${OPNGW_ALLOW_DIRTY:-0}" != 1 ] && [ -n "$(git status --porcelain)" ]; then
  echo "working tree is dirty; commit or stash changes first (or set OPNGW_ALLOW_DIRTY=1)" >&2
  exit 1
fi

commit=$(git rev-parse HEAD)
source_date_epoch=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct HEAD)}
export SOURCE_DATE_EPOCH="$source_date_epoch"
rustc_version=$(rustc --version)

if [ "${OPNGW_SKIP_CHECK:-0}" != 1 ]; then
  step "Running all quality and security gates (scripts/check.sh)"
  scripts/check.sh
fi

mkdir -p dist

if [ "${OPNGW_SBOM_ONLY:-0}" != 1 ]; then
  step "Building reproducible Linux packages (tarball, deb, rpm)"
  OPNGW_VERSION="$version" SOURCE_DATE_EPOCH="$source_date_epoch" scripts/package.sh
fi

sbom="dist/opngw-$version-sbom.json"
step "Generating deterministic CycloneDX 1.5 SBOM ($sbom)"
python3 - "$version" "$commit" "$source_date_epoch" "$sbom" <<'PY'
import datetime, hashlib, json, subprocess, sys

version, commit, epoch, out = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
timestamp = datetime.datetime.fromtimestamp(epoch, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

meta = json.loads(
    subprocess.check_output(["cargo", "metadata", "--locked", "--format-version", "1"], text=True)
)
components = []
seen = set()
for pkg in sorted(meta["packages"], key=lambda p: (p["name"], p["version"])):
    key = (pkg["name"], pkg["version"])
    if key in seen:
        continue
    seen.add(key)
    comp = {
        "type": "library" if pkg.get("source") else "application",
        "name": pkg["name"],
        "version": pkg["version"],
        "purl": f"pkg:cargo/{pkg['name']}@{pkg['version']}",
    }
    if pkg.get("license"):
        comp["licenses"] = [{"expression": pkg["license"]}]
    components.append(comp)

bom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "version": 1,
    "metadata": {
        "timestamp": timestamp,
        "component": {
            "type": "application",
            "name": "opngw",
            "version": version,
            "licenses": [{"expression": "AGPL-3.0-only"}],
            "externalReferences": [
                {"type": "vcs", "url": f"https://github.com/benouarets-dev/opngw/commit/{commit}"}
            ],
        },
    },
    "components": components,
}
with open(out, "w", encoding="utf-8") as f:
    json.dump(bom, f, indent=2, sort_keys=True)
    f.write("\n")
PY

step "Writing SHA-256 sums and reproducible release manifest"
(
  cd dist
  files=()
  for f in opngw*"$version"*; do
    [ -f "$f" ] || continue
    case "$f" in *.sig|*.minisig|*.asc|*.bundle) continue ;; esac
    files+=("$f")
  done
  if [ "${#files[@]}" -gt 0 ]; then
    LC_ALL=C shasum -a 256 "${files[@]}" | sort -k2 > "SHA256SUMS-$version"
  fi
)

manifest="dist/release-$version.json"
python3 - "$version" "$commit" "$source_date_epoch" "$rustc_version" "dist/SHA256SUMS-$version" "$manifest" <<'PY'
import datetime, json, sys

version, commit, epoch, rustc, sums_path, out = sys.argv[1:7]
artifacts = []
with open(sums_path, "r", encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        digest, name = line.split(None, 1)
        artifacts.append({"file": name, "sha256": digest})

doc = {
    "version": version,
    "git_commit": commit,
    "source_date_epoch": int(epoch),
    "built_at": datetime.datetime.fromtimestamp(int(epoch), tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "rustc": rustc,
    "artifacts": artifacts,
}
with open(out, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2, sort_keys=True)
    f.write("\n")
PY

sign_file() {
  local file=$1
  if [ -n "${COSIGN_KEY:-}" ]; then
    cosign sign-blob --yes --key "$COSIGN_KEY" --output-signature "$file.sig" "$file"
  elif [ "${COSIGN_KEYLESS:-0}" = 1 ]; then
    cosign sign-blob --yes --output-signature "$file.sig" --bundle "$file.bundle" "$file"
  elif [ -n "${MINISIGN_KEY:-}" ]; then
    minisign -S -s "$MINISIGN_KEY" -m "$file"
  elif [ -n "${GPG_KEY:-}" ]; then
    gpg --batch --yes --armor --detach-sign --local-user "$GPG_KEY" "$file"
  else
    echo "warning: $file is unsigned (set COSIGN_KEY, COSIGN_KEYLESS=1, MINISIGN_KEY or GPG_KEY)" >&2
  fi
}

step "Signing release manifests"
sign_file "dist/SHA256SUMS-$version"
sign_file "$sbom"

if [ -n "${OPNGW_REGISTRY:-}" ]; then
  step "Building and signing multi-arch container images"
  OPNGW_TAG="$version" scripts/images.sh
fi

step "Verifying generated release"
verify_release "$version"
