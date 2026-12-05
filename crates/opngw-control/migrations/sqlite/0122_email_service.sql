-- The rest of email sending (ADR-0108 addendum 2026-12-05): the email binding and SMTP
-- submission as sources of messages, the suppression list, delivery events with webhooks, and
-- automatic DNS through a tenant's DNS provider.

-- Who sent a message: `api` (a member), `key` (a sending key), `binding` (an application's email
-- binding through the bindings proxy) or `smtp` (SMTP submission with a sending key). Binding
-- sends name the application, its environment and the binding.
ALTER TABLE email_messages ADD COLUMN source TEXT NOT NULL DEFAULT 'api';
ALTER TABLE email_messages ADD COLUMN application_id TEXT;
ALTER TABLE email_messages ADD COLUMN environment TEXT;
ALTER TABLE email_messages ADD COLUMN binding TEXT;
CREATE INDEX email_messages_binding ON email_messages (application_id, environment, binding);

-- A sending key created for SMTP submission has a username (`opngw-smtp-<10 hex>`); the key is
-- its password.
ALTER TABLE email_keys ADD COLUMN smtp_username TEXT;
CREATE UNIQUE INDEX email_keys_smtp_username ON email_keys (smtp_username)
    WHERE smtp_username IS NOT NULL;

-- Automatic DNS: `dns_mode` is `manual` or `automatic`; `dns_records` (JSON) the records opngw
-- created through `dns_provider_id`, with their operation ids and the provider's zone and record
-- ids. Only these ids are ever updated or deleted.
ALTER TABLE email_domains ADD COLUMN dns_mode TEXT NOT NULL DEFAULT 'manual'
    CHECK (dns_mode IN ('manual', 'automatic'));
ALTER TABLE email_domains ADD COLUMN dns_provider_id TEXT;
ALTER TABLE email_domains ADD COLUMN dns_records TEXT;

-- Addresses the tenant's mail no longer goes to, and why.
CREATE TABLE email_suppressions (
    tenant_id  TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    address    TEXT NOT NULL,
    reason     TEXT NOT NULL
        CHECK (reason IN ('hard_bounce', 'complaint', 'unsubscribe', 'manual')),
    detail     TEXT,
    message_id TEXT,
    created_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, address)
);
CREATE INDEX email_suppressions_created ON email_suppressions (tenant_id, created_at);

-- What happened to each message (never its content), kept as long as the delivery log.
CREATE TABLE email_events (
    id             TEXT PRIMARY KEY,
    tenant_id      TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    message_id     TEXT NOT NULL,
    type           TEXT NOT NULL CHECK (type IN ('queued', 'sent', 'deferred', 'failed',
        'delivered', 'bounced', 'complained', 'suppressed', 'unsubscribed')),
    recipient      TEXT,
    detail         TEXT,
    from_domain    TEXT NOT NULL,
    application_id TEXT,
    created_at     TEXT NOT NULL
);
CREATE INDEX email_events_tenant ON email_events (tenant_id, created_at);
CREATE INDEX email_events_message ON email_events (message_id, created_at);

-- Signed webhooks for delivery events. `events` (JSON array) lists the types it receives;
-- `sealed_secret` is the signing secret sealed with `email-webhook:{id}`.
CREATE TABLE email_webhooks (
    id              TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    url             TEXT NOT NULL,
    events          TEXT NOT NULL,
    application_id  TEXT REFERENCES applications (id) ON DELETE SET NULL,
    description     TEXT,
    sealed_secret   BLOB NOT NULL,
    created_at      TEXT NOT NULL,
    last_success_at TEXT,
    last_error      TEXT,
    last_error_at   TEXT
);
CREATE INDEX email_webhooks_tenant ON email_webhooks (tenant_id, created_at);

-- One event to one webhook, retried with backoff; claimed with a lease like the queue.
CREATE TABLE email_webhook_deliveries (
    webhook_id    TEXT NOT NULL REFERENCES email_webhooks (id) ON DELETE CASCADE,
    event_id      TEXT NOT NULL,
    attempts      INTEGER NOT NULL DEFAULT 0,
    next_at       TEXT NOT NULL,
    lease_until   TEXT,
    last_error    TEXT,
    PRIMARY KEY (webhook_id, event_id)
);
CREATE INDEX email_webhook_deliveries_due ON email_webhook_deliveries (next_at);

-- Keys of the installation's email service (e.g. the HMAC key of unsubscribe links), sealed with
-- `email-key:{purpose}:{id}`; created once.
CREATE TABLE email_installation_keys (
    purpose TEXT PRIMARY KEY,
    id      TEXT NOT NULL,
    sealed  BLOB NOT NULL
);
