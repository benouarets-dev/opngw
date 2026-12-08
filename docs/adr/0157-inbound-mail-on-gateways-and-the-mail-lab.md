# ADR-0157: Inbound mail on gateways, DNS blocklists and the mail lab

- **Status:** accepted
- **Date:** 2026-12-05
- **Context:** v0.2.0, ROADMAP M22 (outcome: an application sends authenticated mail through
  opngw) and M26 (inbound mail on edge nodes, outcome: an application receives and processes
  mail without its own MTA); ADR-0108 (sending), ADR-0111 (routing, the `[smtp]` listener of
  `opngw-edge`), ADR-0117 (Cloudflare parity), ADR-0123 (direct delivery), ADR-0133 (onboarding)

## Context

Sending and routing are implemented and tested in-process and in the `scripts/e2e-mta.sh` lab,
but three things keep the milestones' outcomes from being reachable on a real installation:

1. **Only `opngw-edge` receives mail.** ADR-0111 put the `[smtp]` listener on edge nodes and the
   control plane's `opngw.mail.v1.Mail` service accepts edge nodes only. The single-host
   installation of `install.sh` and `docker-compose.yml` has no edge: its gateway owns the public
   ports. Such an installation cannot receive mail at all, although it is the one most users run
   and the one the lab hosts are.
2. **`install.sh` never writes `[email]`.** Sending, routing and submission exist only for
   operators who edit `control.toml` by hand.
3. **No spam check before the message.** ADR-0111 checks SPF, DKIM and DMARC and limits rates
   and sizes, and lists "a spam score (DNSBLs, reputation)" as a follow-up. Cloudflare Email
   Routing drops mail from listed sources before it reaches a Worker.

Neither outcome was shown end to end with the real binaries: a Worker that sends with its
binding and a Worker whose `email()` handler gets mail sent into the installation.

## Decision

### 1. `[smtp]` on gateways

`opngw-gateway` takes the same `[smtp]` section as `opngw-edge` (`opngw_core::config::SmtpConfig`,
unchanged fields plus §3). The listener is the same `opngw_proxy::mail::SmtpServer`: STARTTLS on
the gateway's listener certificates (the certificate for `hostname` comes from the routes and
ACME like any other name, otherwise the fallback certificate), SPF/DKIM/DMARC with the system
resolver, the same limits, and `opngw.mail.v1.Mail` over the gateway's node channel. `[smtp]`
on a gateway requires `[sync]` (the control plane decides about every recipient).

The control plane's `Mail` service accepts approved **edge and gateway** nodes; every other role
is still refused. Nothing else changes for edges: an installation with edge nodes runs the
listener there, a single host on its gateway, both may run at once (several MX hosts).

### 2. `install.sh` and the compose file

- `--mail-hostname <fqdn>` enables inbound mail: `[smtp] address = "0.0.0.0:2525"`,
  `hostname = <fqdn>` in `gateway.toml`, `[email.routing] mx = [<fqdn>]` in `control.toml`, and
  `SMTP_BIND=0.0.0.0:25` in `.env`. The gateway container stays unprivileged (no
  `CAP_NET_BIND_SERVICE`): Docker publishes host port 25 to the container's 2525. Without the
  flag `SMTP_BIND` is `127.0.0.1:2525`, where nothing answers.
- `--email-relay <host:port>` writes `[email.delivery] mode = "relay"` and `[email.relay]`
  (STARTTLS required unless `--email-relay-tls none|starttls|tls` says otherwise; credentials
  are entered in the file afterwards, never as flags). Without it `[email]` uses direct delivery
  (ADR-0123), which needs the egress requirements listed under Consequences.
- `--email-spf <mechanisms>` sets `[email] spf` (default `a:<mail hostname>`, or `ip4:` of an
  address). Either mail flag writes `[email]`, so sending is on in every installation that asked
  for mail; `--update` keeps the values through `.env` like the other settings.
  `[email.submission]` stays a manual step: it needs a certificate for `smtp.opngw`.

### 3. DNS blocklists

`[smtp] dnsbl = ["zen.example-dnsbl.org", …]` (at most 8, default none) lists DNSBL zones. When a
session starts from a public client address (not loopback, private, link-local, CGNAT or
documentation ranges), the listener queries `<reversed address>.<zone>` (IPv4 octets, IPv6
nibbles) for an `A` record in every zone in parallel, with a 2 s timeout. An answer in
`127.0.0.2–127.0.0.254` means listed: the greeting is `554 5.7.1 Client host [<ip>] blocked
using <zone>` and the connection closes. `127.255.255.0/24` (the operators' "query refused" and
"public resolver" codes), timeouts and resolver errors mean not listed (fail open) and are logged
once per minute. Answers are cached for their TTL (at most one hour). There is no default zone:
the large lists require a registration or forbid queries through public resolvers, so the
operator chooses one (for example Spamhaus with a Data Query Service key as the zone name).

Content scoring (Bayes, rules engines) stays out: opngw keeps no mailbox and would score mail
it only routes; a Worker's `email()` handler sees the authentication results and can reject.

### 4. The mail lab on DEV

Step `mail` of `scripts/e2e-devhost.sh` runs on the disposable single-host installation the
script already builds on the DEV host (real control plane, gateway, runner, bindings proxy and
workerd isolates):

- a compose override adds Mailpit (the relay; `--email-relay mailpit:1025 --email-relay-tls
  none`) and a dnsmasq resolver used by the control plane and the gateway for the made-up zone
  `mail.e2e.test` (everything else is forwarded to the host's resolver);
- the driver onboards `mail.e2e.test` (`purpose: both`, manual DNS), writes the DNS plan into the
  lab resolver, verifies the domain, and deploys the isolate `mailer` with an email binding
  (`allowed_sender_addresses`) and `triggers.email: true` plus a routing rule
  `inbox@mail.e2e.test → application mailer`;
- **sending:** `GET /send` on `mailer` calls `env.mail.send(...)`; the message arrives in Mailpit,
  and its `DKIM-Signature` verifies against the lab's DKIM record (`mail-auth` in the driver's
  container, `dkim=pass`, aligned with the From domain);
- **receiving:** the driver sends a message with Python's `smtplib` to the gateway's SMTP port
  with STARTTLS; `mailer`'s `email()` handler stores subject, sender and the authentication
  results in its KV namespace and replies through `message.reply()`; the driver reads the KV
  value through `GET /inbox`, finds the reply in Mailpit and the `handled` entry in
  `…/email/routing/activity`; a message to an unknown address is refused at `RCPT TO` with `550`.

## Consequences

- A single-host installation receives mail for its routing domains once port 25 reaches the
  host and the MX records point at `--mail-hostname`.
- Real Internet traffic still needs what only the operator can provide; opngw cannot fake it:
  - **inbound:** a static public IPv4 address (and IPv6 if published) with port 25 open from the
    Internet to the host (many residential and cloud providers block it), an A/AAAA record for
    the mail host name, and the MX records of each routing domain (applied automatically through
    a DNS provider or entered by hand from the plan);
  - **outbound direct delivery (ADR-0123):** dedicated egress addresses with reverse DNS (PTR) equal
    to the `EHLO` name and a matching forward record, outbound port 25 open, and a gradual
    warm-up; otherwise a relay (`--email-relay`).
- DNSBL lookups add one DNS round trip per new session from a public address, cached.
- The `Mail` service accepts gateways, so a compromised gateway can inject mail as an edge could;
  both are trusted infrastructure nodes with node tokens.

## Verification

- Unit and integration tests: `[smtp]` in `GatewayConfig` (requires `[sync]`), the gateway
  binding the listener, the `Mail` service refusing runner nodes and accepting gateways, DNSBL
  lookups with fixed answers (listed, `127.255.255.x`, private client not queried, timeout).
- Lab: step `mail` of `scripts/e2e-devhost.sh` on opngw-dev, as in §4.
- Needs (user): the Internet-facing checks of ADR-0111 (Gmail/Outlook into port 25) and ADR-0123
  (delivery to Gmail/Outlook from a PTR-matched egress address).

## Addendum 2026-12-08: mail is always on (0.2.1)

User decision: from 0.2.1 every installation has mail, new ones and updated ones. `install.sh`
sets the mail hostname to `mail.<base domain>` unless `--mail-hostname` names another or `.env`
keeps one, writes `[email]` and `[smtp]` on every run and keeps the hostname in `.env`; an
installation from before 0.2.1 gets both on its next update. There is no switch to turn mail off.
The SMTP listener binds `0.0.0.0:25`; when another program of the host holds port 25 (a local
MTA), it binds `127.0.0.1:2525` with a warning, so the update never fails on the port: mail is on,
inbound mail from the Internet waits until that program is moved or `--smtp-bind` is given.
Operators add an A record for the mail hostname and open port 25; sending without a relay needs
the egress addresses of ADR-0123. Verified by `scripts/install-settings-test.sh` (fresh install,
`--mail-hostname`, an update without mail, an update keeping its hostname).
