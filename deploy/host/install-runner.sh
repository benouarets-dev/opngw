#!/usr/bin/env bash
# shellcheck disable=SC2034 # the pinned sums below are read by name (pin)
# Installs a runner with the containerd engine on this host (opngw ADR-0169 addendum, B2):
# runc, containerd with its systemd unit, the CNI plugins, tini and, with --sandbox gvisor,
# gVisor with opngw's runsc, all from pinned releases whose SHA-256 is checked before anything is
# installed; then the host firewall of application networks (ADR-0072) and the agent as a
# systemd service (root, `opngw-agent run --engine containerd`).
#
#   sudo deploy/host/install-runner.sh --engine containerd \
#     --endpoint https://control.example.com:8444 --ca /etc/opngw/sync-ca.pem \
#     --setup-key-file ./setup-key --agent-binary ./opngw-agent \
#     --publish-address 10.0.0.5 --allow-registry registry.example.com [--sandbox gvisor]
#   sudo deploy/host/install-runner.sh --update            # same settings, renewed files
#   sudo deploy/host/install-runner.sh --uninstall [--purge]
#
# Settings are kept in /etc/opngw/runner.env (the agent's environment file): a flag wins, then
# the environment, then that file, then the default, so a new run or a reinstall keeps them.
# --uninstall removes every installed file and unit; the settings and the agent's state (its
# node token) stay unless --purge is given.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Tests point these elsewhere; a real installation uses the defaults.
ETC_DIR="${OPNGW_RUNNER_ETC_DIR:-/etc/opngw}"
SETTINGS_FILE="${ETC_DIR}/runner.env"
UNIT_DIR="/etc/systemd/system"
LIB_DIR="/usr/local/lib/opngw"
MANIFEST="${LIB_DIR}/runner-files.txt"
STATE_DIR_DEFAULT="/var/lib/opngw-agent"

# Pinned releases: the same versions and SHA-256 sums as opngw-agent's
# scripts/containerd-pins.sh (scripts/install-settings-test.sh compares them when that checkout
# is next to this one). A bump changes version and sums together. The sums are read by name in pin().
# shellcheck disable=SC2034
CONTAINERD_VERSION="2.4.3"
CONTAINERD_SHA256_AMD64="6dd3ba14eaf09019fc38e75a37943f1465d042044587919e3423214775c46f3c"
CONTAINERD_SHA256_ARM64="31c76b73c798aab4917ffd8664df0b97e9f378ad217b1edde81cc3bff1bcf19b"
RUNC_VERSION="1.6.0"
RUNC_SHA256_AMD64="84da88622bbfa6dcccf52262ef52e81847ff5831190be71fdc7db1358bd199a4"
RUNC_SHA256_ARM64="604f08e0fabd63a58853210cee48f1edd16aa79bbef15a1a7d8f07f9f4fe2f72"
CNI_PLUGINS_VERSION="1.10.0"
CNI_PLUGINS_SHA256_AMD64="ce8603d6a1bd448efba5bd6dc44f38dce349f821aa57e1bb354b52628ebf1853"
CNI_PLUGINS_SHA256_ARM64="4f25d7f136be368746185fba6557d799cf3e1890f7556d450744ea20d300d68c"
TINI_VERSION="0.19.0"
TINI_SHA256_AMD64="c5b0666b4cb676901f90dfcb37106783c5fe2077b04590973b885950611b30ee"
TINI_SHA256_ARM64="eae1d3aa50c48fb23b8cbdf4e369d0910dfc538566bfd09df89a774aa84a48b9"
GVISOR_RELEASE="20261130.0"
GVISOR_SHA256_AMD64="8a03eb66fc443b291538a7c296e71968c617856eaf647838d35b5d1bf7372db5"
GVISOR_SHA256_ARM64="5e386e3a10e19f37c960ff157e72518523ed3af67d2b4b9d9822b88412bb9c9f"

# opngw's runsc: containerd's runc shim runs gVisor through it (runc option BinaryName), with
# stage A's flags set explicitly. A copy of opngw-agent's scripts/opngw-runsc (compared by
# scripts/install-settings-test.sh); gVisor's own shim is not used.
opngw_runsc() {
  cat <<'RUNSC'
#!/bin/sh
# opngw's runsc for the containerd engine (opngw ADR-0169 notes, B2b): containerd's runc shim
# runs gVisor through this binary (runc options BinaryName), as the Docker Engine runs it in
# stage A. gVisor's own shim (containerd-shim-runsc-v1) is not used: in release 20261130.0 it
# closes its end of a task's output pipes, so a task writes nothing.
#
# The flags are stage A's (runsc's defaults there), set explicitly so that a new gVisor release
# cannot change them unnoticed: the systrap platform, gVisor's own network stack in the task's
# network namespace, and the root file system behind an overlay backed by the sandbox's memory
# file. install-runner.sh installs this next to the pinned runsc and links it as
# /usr/local/bin/opngw-runsc.
set -eu
exec "$(dirname "$(readlink -f "$0")")/runsc" \
  --platform=systrap \
  --network=sandbox \
  --overlay2=root:self \
  "$@"
RUNSC
}

usage() {
  cat <<'USAGE'
Usage: install-runner.sh --engine containerd [options]
       install-runner.sh --update
       install-runner.sh --uninstall [--purge]

  --engine containerd           the container engine (Docker runners: ./install.sh)
  --endpoint URL                sync API of the control plane (https://…:8444)
  --ca FILE                     CA certificate of the sync API (copied to /etc/opngw/sync-ca.pem)
  --setup-key-file FILE         setup key with the role runner (copied, mode 0600); the agent
                                enrolls with it on its first start
  --agent-binary FILE           the opngw-agent binary to install (default: the installed one)
  --name NAME                   node name suggested when enrolling
  --publish-address IP          private address published ports bind to (default 127.0.0.1)
  --allow-registry PREFIX       image repositories the runner pulls from; repeat for more
  --registry-auth FILE          credentials of private registries (copied, mode 0600)
  --tenant-subnets CIDR         pool of application networks (default 10.234.0.0/16)
  --state-dir DIR               the agent's state directory (default /var/lib/opngw-agent)
  --sandbox off|gvisor          install gVisor and run sandboxed components under it (default off)
  --update                      run again with the kept settings
  --uninstall                   remove what this script installed
  --purge                       with --uninstall: also the settings, the agent's state and
                                containerd's data
  -h, --help                    this help
USAGE
}

die() {
  echo "Error: $*" >&2
  exit 1
}

# The value a setting had in the settings file, empty when none.
stored() { # key
  [[ -f "$SETTINGS_FILE" ]] || return 0
  sed -n "s/^$1=//p" "$SETTINGS_FILE" | tail -n 1 | sed -e 's/^"//' -e 's/"$//'
}

# flag, else environment, else the settings file, else the default.
resolve() { # flag-value env-name key default
  local flag="$1" env_name="$2" key="$3" default="$4" value
  if [[ -n "$flag" ]]; then
    value="$flag"
  elif [[ -n "${!env_name:-}" ]]; then
    value="${!env_name}"
  else
    value="$(stored "$key")"
  fi
  printf '%s' "${value:-$default}"
}

MODE=install
PURGE=0
F_ENGINE="" F_ENDPOINT="" F_CA="" F_SETUP_KEY="" F_AGENT="" F_NAME="" F_PUBLISH="" F_AUTH=""
F_SUBNETS="" F_STATE="" F_SANDBOX=""
F_REGISTRIES=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --engine) F_ENGINE="${2:?--engine needs a value}"; shift 2 ;;
    --endpoint) F_ENDPOINT="${2:?--endpoint needs a value}"; shift 2 ;;
    --ca) F_CA="${2:?--ca needs a file}"; shift 2 ;;
    --setup-key-file) F_SETUP_KEY="${2:?--setup-key-file needs a file}"; shift 2 ;;
    --agent-binary) F_AGENT="${2:?--agent-binary needs a file}"; shift 2 ;;
    --name) F_NAME="${2:?--name needs a value}"; shift 2 ;;
    --publish-address) F_PUBLISH="${2:?--publish-address needs a value}"; shift 2 ;;
    --allow-registry) F_REGISTRIES+=("${2:?--allow-registry needs a value}"); shift 2 ;;
    --registry-auth) F_AUTH="${2:?--registry-auth needs a file}"; shift 2 ;;
    --tenant-subnets) F_SUBNETS="${2:?--tenant-subnets needs a value}"; shift 2 ;;
    --state-dir) F_STATE="${2:?--state-dir needs a value}"; shift 2 ;;
    --sandbox) F_SANDBOX="${2:?--sandbox needs a value}"; shift 2 ;;
    --update) MODE=install; shift ;;
    --uninstall) MODE=uninstall; shift ;;
    --purge) PURGE=1; shift ;;
    -h | --help) usage; exit 0 ;;
    *) usage >&2; die "unknown option: $1" ;;
  esac
done
[[ "$PURGE" == 0 || "$MODE" == uninstall ]] || die "--purge only goes with --uninstall"

registries_flag=""
if [[ ${#F_REGISTRIES[@]} -gt 0 ]]; then
  registries_flag="$(IFS=,; printf '%s' "${F_REGISTRIES[*]}")"
fi

ENGINE="$(resolve "$F_ENGINE" OPNGW_ENGINE OPNGW_ENGINE "")"
ENDPOINT="$(resolve "$F_ENDPOINT" OPNGW_ENDPOINT OPNGW_ENDPOINT "")"
NODE_NAME="$(resolve "$F_NAME" OPNGW_NODE_NAME OPNGW_NODE_NAME "")"
PUBLISH_ADDRESS="$(resolve "$F_PUBLISH" OPNGW_PUBLISH_ADDRESS OPNGW_PUBLISH_ADDRESS 127.0.0.1)"
ALLOW_REGISTRIES="$(resolve "$registries_flag" OPNGW_ALLOW_REGISTRIES OPNGW_ALLOW_REGISTRIES "")"
TENANT_SUBNETS="$(resolve "$F_SUBNETS" OPNGW_TENANT_SUBNETS OPNGW_TENANT_SUBNETS 10.234.0.0/16)"
STATE_DIR="$(resolve "$F_STATE" OPNGW_STATE_DIR OPNGW_STATE_DIR "$STATE_DIR_DEFAULT")"
SANDBOX="$(resolve "$F_SANDBOX" OPNGW_SANDBOX OPNGW_SANDBOX off)"

if [[ "$MODE" == install ]]; then
  case "$ENGINE" in
    containerd) ;;
    docker) die "Docker runners are installed by ./install.sh; this script installs --engine containerd" ;;
    "") die "--engine containerd is required on the first run" ;;
    *) die "--engine must be containerd, not '$ENGINE'" ;;
  esac
  case "$SANDBOX" in off | gvisor) ;; *) die "--sandbox must be off or gvisor, not '$SANDBOX'" ;; esac
  [[ "$PUBLISH_ADDRESS" != 0.0.0.0 && "$PUBLISH_ADDRESS" != "::" ]] ||
    die "--publish-address must be a private address, not $PUBLISH_ADDRESS"
  [[ "$TENANT_SUBNETS" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$ ]] ||
    die "--tenant-subnets must be an IPv4 CIDR, not '$TENANT_SUBNETS'"
  [[ "$STATE_DIR" == /* ]] || die "--state-dir must be an absolute path"
fi

# containerd's unit, as upstream's: its shims and their tasks stay when containerd (or the agent)
# restarts (KillMode=process), and it delegates cgroups to them.
containerd_unit() {
  cat <<'UNIT'
[Unit]
Description=containerd container runtime (opngw runner)
Documentation=https://containerd.io
After=network.target local-fs.target

[Service]
ExecStartPre=-/sbin/modprobe overlay
ExecStart=/usr/local/bin/containerd
Type=notify
Delegate=yes
KillMode=process
Restart=always
RestartSec=5
LimitNPROC=infinity
LimitCORE=infinity
TasksMax=infinity
OOMScoreAdjust=-999

[Install]
WantedBy=multi-user.target
UNIT
}

# The host firewall of application networks on the FORWARD hook (no Docker here).
firewall_unit() {
  cat <<UNIT
[Unit]
Description=opngw network isolation of hosted applications (containerd runner)
Documentation=https://developers.opngw.com/self-hosting/runners
After=network-online.target containerd.service
Before=opngw-agent.service

[Service]
Type=oneshot
RemainAfterExit=yes
EnvironmentFile=${ETC_DIR}/runner-firewall.env
ExecStart=/usr/local/sbin/opngw-firewall
ExecStop=/usr/local/sbin/opngw-firewall --remove

[Install]
WantedBy=multi-user.target
UNIT
}

# The agent's unit: root (CNI and network namespaces), its own control group stopped together.
# It needs containerd but neither starts it nor is bound to it (no PartOf=, no BindsTo=), so a
# restart of the agent leaves containerd, the shims and the workloads running.
agent_unit() {
  cat <<UNIT
[Unit]
Description=opngw runner agent (containerd engine)
Documentation=https://developers.opngw.com/self-hosting/runners
Requires=containerd.service
After=network-online.target containerd.service opngw-runner-firewall.service
Wants=network-online.target opngw-runner-firewall.service

[Service]
User=root
EnvironmentFile=${SETTINGS_FILE}
ExecStart=/usr/local/bin/opngw-agent run --engine containerd
KillMode=control-group
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
}

# Tests: print the units this run would write and stop before anything is touched.
if [[ -n "${OPNGW_INSTALL_PRINT_UNITS:-}" ]]; then
  for unit in containerd firewall agent; do
    echo "### ${unit}"
    "${unit}_unit"
  done
  exit 0
fi

# Tests: print the resolved settings and stop before anything is touched.
if [[ -n "${OPNGW_INSTALL_PRINT_SETTINGS:-}" ]]; then
  printf 'ENGINE=%s\nENDPOINT=%s\nNODE_NAME=%s\nPUBLISH_ADDRESS=%s\nALLOW_REGISTRIES=%s\n' \
    "$ENGINE" "$ENDPOINT" "$NODE_NAME" "$PUBLISH_ADDRESS" "$ALLOW_REGISTRIES"
  printf 'TENANT_SUBNETS=%s\nSTATE_DIR=%s\nSANDBOX=%s\n' "$TENANT_SUBNETS" "$STATE_DIR" "$SANDBOX"
  exit 0
fi

[[ $EUID -eq 0 ]] || die "run as root (sudo $0 …)"
command -v systemctl >/dev/null 2>&1 || die "systemd is required"

# Records an installed path for --uninstall.
installed() { # path…
  install -d -m 755 "$LIB_DIR"
  printf '%s\n' "$@" >>"$MANIFEST"
}

uninstall() {
  local unit path
  for unit in opngw-agent opngw-runner-firewall containerd; do
    systemctl disable --now "${unit}.service" >/dev/null 2>&1 || true
  done
  if [[ -x /usr/local/sbin/opngw-firewall ]]; then
    OPNGW_FIREWALL_HOOK=FORWARD /usr/local/sbin/opngw-firewall --remove >/dev/null 2>&1 || true
  fi
  if [[ -f "$MANIFEST" ]]; then
    # Files first, then directories (deepest first), each only if it is still there.
    while IFS= read -r path; do
      if [[ -n "$path" && (-f "$path" || -L "$path") ]]; then
        rm -f "$path"
      fi
    done <"$MANIFEST"
    while IFS= read -r path; do
      if [[ -n "$path" && -d "$path" && ! -L "$path" ]]; then
        rmdir "$path" 2>/dev/null || true
      fi
    done < <(sort -ru "$MANIFEST")
    rm -f "$MANIFEST"
  fi
  rm -rf "${LIB_DIR}/gvisor"
  rmdir "$LIB_DIR" 2>/dev/null || true
  systemctl daemon-reload
  if [[ "$PURGE" == 1 ]]; then
    rm -f "$SETTINGS_FILE" "${ETC_DIR}/runner-setup-key" "${ETC_DIR}/runner-registries.json" \
      "${ETC_DIR}/sync-ca.pem" "${ETC_DIR}/runner-firewall.env"
    rmdir "$ETC_DIR" 2>/dev/null || true
    rm -rf "$STATE_DIR" /var/lib/containerd /run/containerd
    echo "Runner removed, with its settings, state and containerd's data."
  else
    echo "Runner removed. Kept: ${SETTINGS_FILE} and ${STATE_DIR} (--purge removes them)."
  fi
}

if [[ "$MODE" == uninstall ]]; then
  uninstall
  exit 0
fi

[[ -n "$ENDPOINT" ]] || die "--endpoint is required on the first run"
[[ -n "$F_CA" || -f "${ETC_DIR}/sync-ca.pem" ]] || die "--ca is required on the first run"
AGENT_SOURCE="${F_AGENT:-/usr/local/bin/opngw-agent}"
[[ -x "$AGENT_SOURCE" ]] || die "--agent-binary is required: no opngw-agent at $AGENT_SOURCE"
for cmd in curl sha256sum tar install; do
  command -v "$cmd" >/dev/null 2>&1 || die "missing: $cmd"
done
[[ "$SANDBOX" != gvisor ]] || command -v bzip2 >/dev/null 2>&1 || die "missing: bzip2 (gVisor)"
command -v iptables >/dev/null 2>&1 || die "missing: iptables (network isolation, ADR-0072)"
[[ -f "${SCRIPT_DIR}/opngw-firewall.sh" ]] || die "run it from an opngw checkout (deploy/host/opngw-firewall.sh)"

case "$(uname -m)" in
  x86_64 | amd64) ARCH=amd64 ARCH_UPPER=AMD64 GVISOR_ARCH=x86_64 ;;
  aarch64 | arm64) ARCH=arm64 ARCH_UPPER=ARM64 GVISOR_ARCH=aarch64 ;;
  *) die "the containerd engine is available for x86_64 and aarch64 only, not $(uname -m)" ;;
esac
pin() { local name="${1}_SHA256_${ARCH_UPPER}"; printf '%s' "${!name}"; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Downloads a release asset and checks it against its pinned SHA-256; nothing is installed from
# a file that does not match.
fetch() { # file url sha256
  curl -fsSL --retry 3 -o "${WORK}/$1" "$2" || die "download failed: $2"
  echo "$3  ${WORK}/$1" | sha256sum -c - >/dev/null 2>&1 ||
    die "$1 does not match its pinned SHA-256; nothing installed"
}

echo "Downloading the pinned releases ($ARCH)..."
fetch containerd.tgz "https://github.com/containerd/containerd/releases/download/v${CONTAINERD_VERSION}/containerd-${CONTAINERD_VERSION}-linux-${ARCH}.tar.gz" "$(pin CONTAINERD)"
fetch runc "https://github.com/opencontainers/runc/releases/download/v${RUNC_VERSION}/runc.${ARCH}" "$(pin RUNC)"
fetch cni.tgz "https://github.com/containernetworking/plugins/releases/download/v${CNI_PLUGINS_VERSION}/cni-plugins-linux-${ARCH}-v${CNI_PLUGINS_VERSION}.tgz" "$(pin CNI_PLUGINS)"
fetch tini "https://github.com/krallin/tini/releases/download/v${TINI_VERSION}/tini-static-${ARCH}" "$(pin TINI)"
if [[ "$SANDBOX" == gvisor ]]; then
  fetch gvisor.tar.bz2 "https://storage.googleapis.com/gvisor/releases/release/${GVISOR_RELEASE}/${GVISOR_ARCH}/gvisor.tar.bz2" "$(pin GVISOR)"
fi

# Everything is checked; stop what runs before replacing it (a new run of the script).
for unit in opngw-agent containerd; do
  systemctl stop "${unit}.service" >/dev/null 2>&1 || true
done
# The manifest is written again from scratch.
install -d -m 755 "$LIB_DIR"
: >"$MANIFEST"

# runc.
install -m 755 "${WORK}/runc" /usr/local/sbin/runc
installed /usr/local/sbin/runc

# containerd (bin/ of the release) and its unit.
mkdir -p "${WORK}/containerd"
tar -C "${WORK}/containerd" -xzf "${WORK}/containerd.tgz"
for file in "${WORK}"/containerd/bin/*; do
  install -m 755 "$file" "/usr/local/bin/$(basename "$file")"
  installed "/usr/local/bin/$(basename "$file")"
done
containerd_unit >"${UNIT_DIR}/containerd.service"
installed "${UNIT_DIR}/containerd.service"

# CNI plugins.
install -d -m 755 /opt/cni/bin
mkdir -p "${WORK}/cni"
tar -C "${WORK}/cni" -xzf "${WORK}/cni.tgz"
for file in "${WORK}"/cni/*; do
  [[ -f "$file" ]] || continue
  install -m 755 "$file" "/opt/cni/bin/$(basename "$file")"
  installed "/opt/cni/bin/$(basename "$file")"
done
installed /opt/cni/bin /opt/cni

# tini, the init of containers with `Init: true`.
install -d -m 755 /usr/libexec/opngw
install -m 755 "${WORK}/tini" /usr/libexec/opngw/tini
installed /usr/libexec/opngw/tini /usr/libexec/opngw

# gVisor: the whole release next to opngw's runsc; the shim is not linked.
SANDBOX_VERSION=""
if [[ "$SANDBOX" == gvisor ]]; then
  gvisor_dir="${LIB_DIR}/gvisor/${GVISOR_RELEASE}"
  rm -rf "$gvisor_dir"
  install -d -m 755 "$gvisor_dir"
  tar -C "$gvisor_dir" -xjf "${WORK}/gvisor.tar.bz2" --no-same-owner
  opngw_runsc >"${gvisor_dir}/opngw-runsc"
  chmod 755 "${gvisor_dir}/opngw-runsc"
  ln -sfn "${gvisor_dir}/opngw-runsc" /usr/local/bin/opngw-runsc
  installed /usr/local/bin/opngw-runsc
  SANDBOX_VERSION="$GVISOR_RELEASE"
else
  rm -f /usr/local/bin/opngw-runsc
  rm -rf "${LIB_DIR}/gvisor"
fi

# The agent.
if [[ "$(readlink -f "$AGENT_SOURCE")" != /usr/local/bin/opngw-agent ]]; then
  install -m 755 "$AGENT_SOURCE" /usr/local/bin/opngw-agent
fi
installed /usr/local/bin/opngw-agent

# Settings and the files they name.
install -d -m 755 "$ETC_DIR"
[[ -z "$F_CA" ]] || install -m 644 "$F_CA" "${ETC_DIR}/sync-ca.pem"
SETUP_KEY_FILE="$(stored OPNGW_SETUP_KEY_FILE)"
if [[ -n "$F_SETUP_KEY" ]]; then
  install -m 600 "$F_SETUP_KEY" "${ETC_DIR}/runner-setup-key"
  SETUP_KEY_FILE="${ETC_DIR}/runner-setup-key"
fi
REGISTRY_AUTH="$(stored OPNGW_REGISTRY_AUTH)"
if [[ -n "$F_AUTH" ]]; then
  install -m 600 "$F_AUTH" "${ETC_DIR}/runner-registries.json"
  REGISTRY_AUTH="${ETC_DIR}/runner-registries.json"
fi
install -d -m 700 "$STATE_DIR"
{
  echo "# Written by deploy/host/install-runner.sh: the agent's settings, kept by its next run."
  echo "OPNGW_ENGINE=${ENGINE}"
  echo "OPNGW_ENDPOINT=${ENDPOINT}"
  echo "OPNGW_CA=${ETC_DIR}/sync-ca.pem"
  echo "OPNGW_STATE_DIR=${STATE_DIR}"
  echo "OPNGW_PUBLISH_ADDRESS=${PUBLISH_ADDRESS}"
  echo "OPNGW_TENANT_SUBNETS=${TENANT_SUBNETS}"
  echo "OPNGW_SANDBOX=${SANDBOX}"
  echo "OPNGW_SANDBOX_VERSION=${SANDBOX_VERSION}"
  [[ -z "$ALLOW_REGISTRIES" ]] || echo "OPNGW_ALLOW_REGISTRIES=${ALLOW_REGISTRIES}"
  [[ -z "$NODE_NAME" ]] || echo "OPNGW_NODE_NAME=${NODE_NAME}"
  [[ -z "$SETUP_KEY_FILE" ]] || echo "OPNGW_SETUP_KEY_FILE=${SETUP_KEY_FILE}"
  [[ -z "$REGISTRY_AUTH" ]] || echo "OPNGW_REGISTRY_AUTH=${REGISTRY_AUTH}"
} >"${SETTINGS_FILE}.new"
chmod 600 "${SETTINGS_FILE}.new"
mv "${SETTINGS_FILE}.new" "$SETTINGS_FILE"

# Network isolation of application networks on the FORWARD hook (no Docker here).
install -m 755 "${SCRIPT_DIR}/opngw-firewall.sh" /usr/local/sbin/opngw-firewall
installed /usr/local/sbin/opngw-firewall
printf 'OPNGW_TENANT_SUBNETS=%s\nOPNGW_FIREWALL_HOOK=FORWARD\n' "$TENANT_SUBNETS" >"${ETC_DIR}/runner-firewall.env"
installed "${ETC_DIR}/runner-firewall.env"
firewall_unit >"${UNIT_DIR}/opngw-runner-firewall.service"
installed "${UNIT_DIR}/opngw-runner-firewall.service"

# The agent's unit: root (CNI and network namespaces), its whole control group stopped together.
agent_unit >"${UNIT_DIR}/opngw-agent.service"
installed "${UNIT_DIR}/opngw-agent.service"

systemctl daemon-reload
systemctl enable --now containerd.service >/dev/null
systemctl enable opngw-runner-firewall.service >/dev/null
systemctl restart opngw-runner-firewall.service
systemctl enable opngw-agent.service >/dev/null
systemctl restart opngw-agent.service

echo "Runner installed: containerd ${CONTAINERD_VERSION}, runc ${RUNC_VERSION}, CNI plugins ${CNI_PLUGINS_VERSION}, tini ${TINI_VERSION}${SANDBOX_VERSION:+, gVisor ${SANDBOX_VERSION}}."
echo "Settings: ${SETTINGS_FILE}. Logs: journalctl -u opngw-agent -f"
