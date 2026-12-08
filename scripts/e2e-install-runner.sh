#!/usr/bin/env bash
# Privileged end-to-end check of deploy/host/install-runner.sh in a throwaway container with
# systemd as PID 1 (ADR-0169 addendum B2): installs the containerd engine from the pinned
# releases (needs the internet), starts a task with ctr, then shows that
#   1. a restart of opngw-agent leaves the task running with the same PID (and its shim),
#   2. a restart of containerd does too (KillMode=process),
#   3. --uninstall removes the installed files and keeps the settings.
# The agent is a stand-in that only sleeps: what is checked is the units, not the agent.
# Needs Docker with cgroup v2; touches nothing outside its container. containerd's data is on a
# tmpfs (overlay snapshots cannot sit on the container's own overlay root).
#
#   scripts/e2e-install-runner.sh [--keep]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NAME="opngw-e2e-install-runner-$$"
IMAGE="opngw-e2e-install-runner:local"
KEEP=0
[[ "${1:-}" == --keep ]] && KEEP=1

cleanup() {
  if [[ "$KEEP" == 0 ]]; then
    docker rm -f "$NAME" >/dev/null 2>&1 || true
  else
    echo "kept: docker exec -it $NAME bash"
  fi
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  docker exec "$NAME" journalctl --no-pager -n 40 -u containerd -u opngw-agent >&2 || true
  exit 1
}
ok() { echo "ok: $*"; }
inside() { docker exec "$NAME" "$@"; }

# The same base as opngw-agent's containerd e2e, with systemd.
docker build -q -t "$IMAGE" - >/dev/null <<'DOCKERFILE'
FROM docker.io/library/ubuntu:25.10@sha256:7cc5e35f6567ee8c66d2abb4aab0fd866669e6207c237c3a8f0947a5c7f17092
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      systemd systemd-sysv ca-certificates curl iptables iproute2 bzip2 kmod \
 && rm -rf /var/lib/apt/lists/* \
 && systemctl mask getty.target systemd-logind.service console-getty.service
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
DOCKERFILE

docker run -d --name "$NAME" --privileged --cgroupns=private \
  --tmpfs /run --tmpfs /run/lock --tmpfs /var/lib/containerd:exec \
  -v "$ROOT:/opngw:ro" "$IMAGE" >/dev/null
for _ in $(seq 60); do
  state="$(inside systemctl is-system-running 2>/dev/null || true)"
  [[ "$state" == running || "$state" == degraded ]] && break
  sleep 1
done
[[ "$state" == running || "$state" == degraded ]] || fail "systemd did not come up ($state)"
ok "systemd is PID 1 ($state)"

# A stand-in agent and the files install-runner.sh copies.
inside sh -c 'printf "#!/bin/sh\nexec sleep infinity\n" >/root/opngw-agent && chmod 755 /root/opngw-agent'
inside sh -c 'echo "not a real CA" >/root/ca.pem && echo "not a real key" >/root/setup-key'
inside /opngw/deploy/host/install-runner.sh --engine containerd \
  --endpoint https://control.invalid:8444 --ca /root/ca.pem --setup-key-file /root/setup-key \
  --agent-binary /root/opngw-agent --publish-address 10.0.0.5 --allow-registry docker.io/opngw-e2e \
  >/dev/null || fail "install-runner.sh failed"
inside systemctl is-active --quiet containerd || fail "containerd is not active"
inside systemctl is-active --quiet opngw-agent || fail "opngw-agent is not active"
ok "install-runner.sh installed and started containerd and the agent"

# A task from a local image (nothing pulled).
busybox="$(docker images -q --filter=reference='*busybox*' | head -n 1)"
[[ -n "$busybox" ]] || busybox="$(docker pull -q docker.io/library/busybox:1.37.0)"
docker tag "$busybox" docker.io/opngw-e2e/busybox:e2e
docker save docker.io/opngw-e2e/busybox:e2e | docker exec -i "$NAME" ctr -n opngw-e2e images import - >/dev/null
docker rmi docker.io/opngw-e2e/busybox:e2e >/dev/null
inside ctr -n opngw-e2e run -d docker.io/opngw-e2e/busybox:e2e e2e sleep 3600 >/dev/null ||
  fail "ctr run failed"
task_pid() { inside ctr -n opngw-e2e task ls | awk '$1 == "e2e" && $3 == "RUNNING" {print $2}'; }
shim_pid() { inside sh -c "ps -o ppid= -p $1" | tr -d ' '; }
pid="$(task_pid)"
[[ -n "$pid" ]] || fail "the task does not run"
shim="$(shim_pid "$pid")"
ok "task e2e runs (PID $pid, shim $shim)"

agent_before="$(inside systemctl show -p MainPID --value opngw-agent)"
inside systemctl restart opngw-agent
inside systemctl is-active --quiet opngw-agent || fail "opngw-agent did not come back"
agent_after="$(inside systemctl show -p MainPID --value opngw-agent)"
[[ "$agent_before" != "$agent_after" ]] || fail "the agent was not restarted"
[[ "$(task_pid)" == "$pid" ]] || fail "after an agent restart the task PID is $(task_pid), not $pid"
[[ "$(shim_pid "$pid")" == "$shim" ]] || fail "after an agent restart the shim changed"
ok "agent restarted (PID $agent_before -> $agent_after): task PID $pid and shim $shim unchanged"

inside systemctl restart containerd
inside systemctl is-active --quiet containerd || fail "containerd did not come back"
for _ in $(seq 20); do [[ -n "$(task_pid)" ]] && break; sleep 0.5; done
[[ "$(task_pid)" == "$pid" ]] || fail "after a containerd restart the task PID is $(task_pid), not $pid"
ok "containerd restarted: task PID $pid unchanged"

inside ctr -n opngw-e2e task kill -s KILL e2e >/dev/null 2>&1 || true
inside /opngw/deploy/host/install-runner.sh --uninstall >/dev/null || fail "--uninstall failed"
for gone in /usr/local/bin/containerd /usr/local/sbin/runc /opt/cni/bin/bridge \
  /usr/libexec/opngw/tini /usr/local/bin/opngw-agent /etc/systemd/system/opngw-agent.service \
  /etc/systemd/system/containerd.service /usr/local/lib/opngw/runner-files.txt; do
  inside test ! -e "$gone" || fail "--uninstall left $gone"
done
inside test -f /etc/opngw/runner.env || fail "--uninstall removed the settings"
inside grep -qx "OPNGW_PUBLISH_ADDRESS=10.0.0.5" /etc/opngw/runner.env || fail "settings changed"
ok "--uninstall removed the files and kept the settings"
echo "All install-runner checks passed."
