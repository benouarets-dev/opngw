#!/usr/bin/env bash
# Release packages (PLAN §6.2, D11): reproducible tarball, deb and rpm per architecture, with
# SHA-256 sums.
#
#   OPNGW_VERSION=1.0.0 scripts/package.sh            # architecture of the Docker host
#   OPNGW_ARCHES="amd64 arm64" OPNGW_VERSION=1.0.0 scripts/package.sh   # needs buildx/QEMU
#
# Binaries are built in the Linux build stage of deploy/docker/Dockerfile; nfpm runs in its
# container image, so no cross toolchain or packaging tool is needed on the host. Output: dist/.
# Small build machines: OPNGW_LOW_MEMORY=1 turns off LTO and limits jobs.
set -euo pipefail
cd "$(dirname "$0")/.."

version=${OPNGW_VERSION:?set OPNGW_VERSION, e.g. 1.0.0}
arches=${OPNGW_ARCHES:-$(docker version -f '{{.Server.Arch}}')}
nfpm_image=${NFPM_IMAGE:-goreleaser/nfpm:v2.41.1}
source_date_epoch=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || date +%s)}
export SOURCE_DATE_EPOCH="$source_date_epoch"

build_args=(--build-arg "SOURCE_DATE_EPOCH=$source_date_epoch")
if [ "${OPNGW_LOW_MEMORY:-0}" = 1 ]; then
  build_args+=(--build-arg CARGO_PROFILE_RELEASE_LTO=false
    --build-arg CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 --build-arg CARGO_BUILD_JOBS=2)
fi

reproducible_tar_gz() {
  local base_dir=$1 root_name=$2 output=$3 epoch=$4
  python3 - "$base_dir" "$root_name" "$output" "$epoch" <<'PY'
import gzip, os, sys, tarfile

base_dir, root_name, output, epoch = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
root_path = os.path.join(base_dir, root_name)

entries = []
for current, dirs, files in os.walk(root_path):
    dirs.sort()
    files.sort()
    rel = os.path.relpath(current, base_dir)
    entries.append((current, rel))
    for name in files:
        full = os.path.join(current, name)
        entries.append((full, os.path.relpath(full, base_dir)))

with open(output, "wb") as raw:
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as tar:
            for full, arcname in entries:
                info = tar.gettarinfo(full, arcname=arcname)
                info.uid = 0
                info.gid = 0
                info.uname = "root"
                info.gname = "root"
                info.mtime = epoch
                info.mode = 0o755 if (info.isdir() or (info.mode & 0o111)) else 0o644
                if info.isfile():
                    with open(full, "rb") as f:
                        tar.addfile(info, f)
                else:
                    tar.addfile(info)
PY
}

mkdir -p dist
for arch in $arches; do
  bin="target/dist/linux-$arch"
  rm -rf "$bin"
  docker build -f deploy/docker/Dockerfile --target artifacts --platform "linux/$arch" \
    "${build_args[@]}" --output "type=local,dest=$bin" .

  # Tarball: binaries, units, sysusers, examples, license (bit-for-bit reproducible).
  stage="target/dist/opngw-$version-linux-$arch"
  rm -rf "$stage"
  mkdir -p "$stage/bin" "$stage/systemd" "$stage/examples"
  cp "$bin"/opngw-* "$stage/bin/"
  cp deploy/systemd/* "$stage/systemd/"
  cp deploy/config/*.example.toml "$stage/examples/"
  cp LICENSE README.md "$stage/"
  reproducible_tar_gz target/dist "opngw-$version-linux-$arch" \
    "dist/opngw-$version-linux-$arch.tar.gz" "$source_date_epoch"

  # nfpm reads the binaries from a fixed path (it does not expand variables in sources).
  rm -rf target/dist/bin && cp -R "$bin" target/dist/bin
  for format in deb rpm; do
    docker run --rm -v "$PWD:/src" -w /src \
      -e OPNGW_VERSION="$version" -e OPNGW_ARCH="$arch" \
      -e SOURCE_DATE_EPOCH="$source_date_epoch" \
      "$nfpm_image" package -f deploy/packaging/nfpm.yaml -p "$format" -t dist/
  done
done
(cd dist && LC_ALL=C shasum -a 256 opngw*"$version"* | sort -k2 > "SHA256SUMS-$version")
ls -l dist
