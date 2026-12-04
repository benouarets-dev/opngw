-- Email sending (ADR-0108): sending domains with their DKIM keys, sending keys bound to permitted
-- From domains or addresses, and the outbound queue with the delivery status of each message.

-- A tenant's sending domain. `sealed_key` is the PKCS#8 DKIM private key, sealed with the vault
-- (context `email-dkim:{id}`); `public_key` is the `p=` value of the DKIM record. A domain sends
-- only while `status` is `verified` (every required record of its DNS plan was found).
CREATE TABLE email_domains (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    domain      TEXT NOT NULL,
    selector    TEXT NOT NULL,
    public_key  TEXT NOT NULL,
    sealed_key  BLOB NOT NULL,
    status      TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'verified')),
    -- JSON: the result of the last DNS check per record.
    last_check  TEXT,
    checked_at  TEXT,
    verified_at TEXT,
    created_at  TEXT NOT NULL,
    UNIQUE (tenant_id, domain)
);

-- A sending key (`opngw_mail_…`, stored as its SHA-256): reaches only the send API of its tenant
-- and only for the From domains or addresses in `allowed_from` (JSON array).
CREATE TABLE email_keys (
    id             TEXT PRIMARY KEY,
    tenant_id      TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name           TEXT NOT NULL,
    token_hash     BLOB NOT NULL UNIQUE,
    allowed_from   TEXT NOT NULL,
    application_id TEXT REFERENCES applications (id) ON DELETE SET NULL,
    created_at     TEXT NOT NULL,
    last_used_at   TEXT
);
CREATE INDEX email_keys_tenant ON email_keys (tenant_id, name);

-- The outbound queue and delivery log. `sealed_content` (the MIME message before signing, sealed
-- with `email-message:{id}`) is removed once the message is sent or has failed; the rest stays
-- as the delivery log for 30 days. `key_id` has no foreign key: the log outlives revoked keys.
CREATE TABLE email_messages (
    id              TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    key_id          TEXT,
    idempotency_key TEXT,
    request_hash    BLOB NOT NULL,
    from_address    TEXT NOT NULL,
    from_domain     TEXT NOT NULL,
    recipients      TEXT NOT NULL,
    size            INTEGER NOT NULL,
    sealed_content  BLOB,
    status          TEXT NOT NULL CHECK (status IN ('queued', 'deferred', 'sent', 'failed')),
    attempts        INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT,
    next_attempt_at TEXT NOT NULL,
    lease_until     TEXT,
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    sent_at         TEXT
);
CREATE UNIQUE INDEX email_messages_idempotency ON email_messages (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
CREATE INDEX email_messages_due ON email_messages (status, next_attempt_at);
CREATE INDEX email_messages_tenant ON email_messages (tenant_id, created_at);
