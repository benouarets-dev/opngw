#!/usr/bin/env bash
# Direct delivery in a lab (ADR-0123): opngw's own MTA delivers to a lab MX and a bounce comes back
# through the edge's inbound path, on a private Docker network with its own DNS. No mail leaves the
# host and nothing reaches the Internet's port 25.
#
#   devbuild -n mta ~/Projects/opngw -- scripts/e2e-mta.sh     # on the Docker host (opngw-dev)
#
# The network opngw-mta-lab (MTA_LAB_PREFIX.0/24, default 172.30.77) holds:
#   - dnsmasq (.53): MX lab.test → mx.lab.test (.25); MX opngw-bounce.example.com →
#     bounce.lab.test, which is the network's gateway (.1), i.e. this host;
#   - Postfix (.25) as the MX of lab.test: STARTTLS with a snake-oil certificate, a mailbox for
#     ok@lab.test, unlisted recipients accepted and bounced afterwards (a DSN to the envelope
#     sender, looked up through the lab DNS).
# The test lab_direct_delivery_and_bounces_through_the_edge (crates/opngw-control/tests/email.rs)
# runs the control plane in-process: an application's email binding sends to ok@ and nobody@
# lab.test, the MTA resolves through the lab DNS and delivers (TLS), the edge's SMTP listener on
# .1:25 receives Postfix's DSN, and nobody@lab.test ends up on the suppression list. Afterwards
# the script checks the mailbox: the message is there, DKIM-signed, received over TLS.
# Everything it created (containers, images, network) is removed at the end.
set -euo pipefail
cd "$(dirname "$0")/.."
# The host's default Docker daemon only (never another socket or context).
export DOCKER_HOST=unix:///var/run/docker.sock
unset DOCKER_CONTEXT

prefix=${MTA_LAB_PREFIX:-172.30.77}
net=opngw-mta-lab
gw=$prefix.1
dns_ip=$prefix.53
mx_ip=$prefix.25
tag=opngw-mta-lab

cleanup() {
  docker rm -f "$tag-dns" "$tag-mx" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  docker rmi -f "$tag/dns:1" "$tag/postfix:1" >/dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup
say() { printf '\n== %s\n' "$*" >&2; }

say "images"
docker build -q -t "$tag/dns:1" - >/dev/null <<'DOCKERFILE'
FROM alpine:3.22
RUN apk add --no-cache dnsmasq
DOCKERFILE
docker build -q -t "$tag/postfix:1" - >/dev/null <<'DOCKERFILE'
FROM debian:trixie-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      postfix ssl-cert ca-certificates && rm -rf /var/lib/apt/lists/*
RUN postconf -e 'myhostname = mx.lab.test' 'mydestination =' 'inet_protocols = ipv4' \
      'virtual_mailbox_domains = lab.test' 'virtual_mailbox_maps = texthash:/etc/postfix/vmailbox' \
      'virtual_mailbox_base = /var/mail/vhosts' 'virtual_uid_maps = static:5000' \
      'virtual_gid_maps = static:5000' 'smtpd_reject_unlisted_recipient = no' \
      'smtpd_tls_security_level = may' \
      'smtpd_tls_cert_file = /etc/ssl/certs/ssl-cert-snakeoil.pem' \
      'smtpd_tls_key_file = /etc/ssl/private/ssl-cert-snakeoil.key' \
      'smtpd_tls_received_header = yes' 'smtp_tls_security_level = may' \
      'maillog_file = /dev/stdout' 'mynetworks = 127.0.0.0/8' \
  && postconf -F '*/*/chroot = n' \
  && printf 'ok@lab.test lab.test/ok/\n' > /etc/postfix/vmailbox \
  && mkdir -p /var/mail/vhosts && chown -R 5000:5000 /var/mail/vhosts
CMD ["postfix", "start-fg"]
DOCKERFILE

say "network $net, DNS $dns_ip, MX $mx_ip, edge $gw:25"
docker network create --subnet "$prefix.0/24" --gateway "$gw" "$net" >/dev/null
docker run -d --name "$tag-dns" --network "$net" --ip "$dns_ip" "$tag/dns:1" \
  dnsmasq -k --no-resolv --no-hosts --log-queries --log-facility=- \
  --mx-host=lab.test,mx.lab.test,10 --address=/mx.lab.test/"$mx_ip" \
  --mx-host=opngw-bounce.example.com,bounce.lab.test,10 --address=/bounce.lab.test/"$gw" >/dev/null
docker run -d --name "$tag-mx" --network "$net" --ip "$mx_ip" --dns "$dns_ip" \
  --hostname mx.lab.test "$tag/postfix:1" >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$tag-mx" sh -c 'exec 3<>/dev/tcp/127.0.0.1/25' 2>/dev/null; then break; fi
  sleep 1
done

say "test"
log=$(mktemp)
if ! OPNGW_MTA_LAB_DNS=$dns_ip OPNGW_MTA_LAB_EDGE=$gw:25 \
  cargo test -q -p opngw-control --test email lab_direct_delivery_and_bounces_through_the_edge \
  -- --nocapture 2>&1 | tee "$log" | grep -E '^LAB |panicked|test result'; then
  tail -40 "$log"; docker logs --tail 40 "$tag-mx"; exit 1
fi
grep -q 'test result: ok. 1 passed' "$log" || { tail -40 "$log"; docker logs --tail 60 "$tag-mx"; exit 1; }

say "mailbox of ok@lab.test"
mail=$(docker exec "$tag-mx" sh -c 'cat /var/mail/vhosts/lab.test/ok/new/*')
grep -q '^DKIM-Signature: ' <<<"$mail" || { echo "no DKIM signature"; exit 1; }
grep -q '^Subject: Lab delivery' <<<"$mail" || { echo "not the lab message"; exit 1; }
grep -Eq 'using TLSv1\.[23]' <<<"$mail" || { echo "not received over TLS"; exit 1; }
grep -E '^(Received: from|	\(using|DKIM-Signature)' <<<"$mail" | head -4
say "Postfix: bounce sent to the edge"
docker logs "$tag-mx" 2>&1 | grep -E 'status=(sent|bounced)' | sed -E 's/^.*postfix\///' | head -4
say "ok"
