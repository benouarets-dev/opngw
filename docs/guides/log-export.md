# Exporting logs

A tenant's traffic log, security events and audit records can be sent to webhooks, syslog servers
and OpenTelemetry collectors (ADR-0040). In the console: **Manage → Log export → New
destination** (tenant admins).

| Kind | Endpoint | Format |
|---|---|---|
| Webhook | `https://logs.example.com/opngw` | JSON batches, HMAC-signed |
| Syslog | `tls://syslog.example.com:6514` | RFC 5424 over TLS (RFC 5425 framing) |
| OTLP | `https://otel.example.com:4318/v1/logs` | OTLP/HTTP, JSON encoding |

New records go out every few seconds, at least once: deduplicate by `id` (traffic, security
events) or `seq` (audit). A failing destination shows its error and is retried with growing
pauses.

## Verifying webhook signatures

Each request carries `x-opngw-signature: t=<unix time>,v1=<hex>`, where `v1` is HMAC-SHA-256 over
`"<t>.<raw body>"` with the signing key shown when the destination was created. Reject requests
whose signature does not match or whose `t` is older than a few minutes.

```js
import crypto from "node:crypto"

function verify(secret, header, rawBody) {
  const [t, v1] = header.split(",v1=")
  const time = Number(t.slice(2))
  if (Math.abs(Date.now() / 1000 - time) > 300) return false
  const expected = crypto.createHmac("sha256", secret).update(`${time}.${rawBody}`).digest("hex")
  return crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(v1))
}
```

The body is `{"tenant_id": "…", "stream": "traffic" | "security_events" | "audit", "records":
[…]}`; records look like the management API's (`/traffic`, `/security-events`, `/audit`).
