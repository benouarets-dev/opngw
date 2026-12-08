#!/usr/bin/env bash
# Network isolation of hosted applications (ADR-0072): containers in tenant networks
# (OPNGW_TENANT_SUBNETS, the runner's pool) reach their own network and the internet, and the
# gateway (80/443) on any of the host's addresses; not other tenants' networks or published ports,
# the platform's services, the host itself, private ranges or cloud metadata.
#
# Installed by install.sh as /usr/local/sbin/opngw-firewall and run by opngw-firewall.service after
# every start of Docker (which keeps the DOCKER-USER chain for rules like these). Idempotent.
#
# OPNGW_FIREWALL_HOOK selects where the rules hang: DOCKER-USER (default, the Docker engine) or
# FORWARD (a runner with the containerd engine, opngw ADR-0169 addendum, which has no Docker
# chains). The rules themselves are the same for both, so both engines isolate alike.
set -euo pipefail

POOL="${OPNGW_TENANT_SUBNETS:-10.234.0.0/16}"
CHAIN=OPNGW-TENANT
HOOK="${OPNGW_FIREWALL_HOOK:-DOCKER-USER}"
case "$HOOK" in
  DOCKER-USER | FORWARD) ;;
  *) echo "opngw-firewall: OPNGW_FIREWALL_HOOK must be DOCKER-USER or FORWARD" >&2; exit 2 ;;
esac
# Destinations no tenant container may open connections to. The original destination counts:
# a connection to the host's public address that Docker forwards to the gateway stays allowed.
PRIVATE=(10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 169.254.0.0/16 127.0.0.0/8)

if [[ "${1:-}" == "--remove" ]]; then
  iptables -D INPUT -s "$POOL" -m conntrack --ctstate NEW -j DROP 2>/dev/null || true
  iptables -D "$HOOK" -s "$POOL" -j "$CHAIN" 2>/dev/null || true
  iptables -F "$CHAIN" 2>/dev/null || true
  iptables -X "$CHAIN" 2>/dev/null || true
  exit 0
fi

# Docker creates DOCKER-USER when it starts; FORWARD always exists.
for _ in $(seq 1 30); do
  iptables -nL "$HOOK" >/dev/null 2>&1 && break
  sleep 1
done
# Bridged traffic must pass iptables for the rules to see it (Docker loads this as well).
modprobe br_netfilter 2>/dev/null || true

iptables -N "$CHAIN" 2>/dev/null || iptables -F "$CHAIN"
iptables -A "$CHAIN" -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
# Within one network (the application's own components).
iptables -A "$CHAIN" -m physdev --physdev-is-bridged -j RETURN
# The installation's gateway on any address of this host (ADR-0072 addendum 2026-12-05): an
# application calls its own hosts, its sign-in directory and the console through the gateway even
# when they resolve to a private address (lab and LAN installations). Docker only translates
# connections to the host's own addresses, and only the gateway publishes 80 and 443.
for port in 80 443; do
  iptables -A "$CHAIN" -m conntrack --ctstate DNAT --ctproto tcp --ctorigdstport "$port" -j RETURN
done
for net in "${PRIVATE[@]}"; do
  iptables -A "$CHAIN" -m conntrack --ctorigdst "$net" -j DROP
done
iptables -C "$HOOK" -s "$POOL" -j "$CHAIN" 2>/dev/null ||
  iptables -I "$HOOK" -s "$POOL" -j "$CHAIN"
# The host's own services (SSH, published ports bound to host addresses).
iptables -C INPUT -s "$POOL" -m conntrack --ctstate NEW -j DROP 2>/dev/null ||
  iptables -I INPUT -s "$POOL" -m conntrack --ctstate NEW -j DROP
echo "opngw-firewall: tenant networks $POOL isolated"
