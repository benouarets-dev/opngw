-- PostgreSQL mirror of sqlite/0111_email_sending.sql (ADR-0150).
-- Email sending (ADR-0108): sending domains with their DKIM keys, sending keys bound to permitted
-- From domains or addresses, and the outbound queue with the delivery status of each message.

-- A tenant's sending domain. `sealed_key` is the PKCS#8 DKIM private key, sealed with the vault
-- (context `email-dkim:{id}`); `public_key` is the `p=` value of the DKIM record. A domain sends
-- only while `status` is `verified` (every required record of its DNS plan was found).
CREATE TABLE email_domains (
    id          TEXT COLLATE "C" PRIMARY KEY,
    tenant_id   TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    domain      TEXT COLLATE "C" NOT NULL,
    selector    TEXT COLLATE "C" NOT NULL,
    public_key  TEXT COLLATE "C" NOT NULL,
    sealed_key  BYTEA NOT NULL,
    status      TEXT COLLATE "C" NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'verified')),
    -- JSON: the result of the last DNS check per record.
    last_check  TEXT COLLATE "C",
    checked_at  TEXT COLLATE "C",
    verified_at TEXT COLLATE "C",
    created_at  TEXT COLLATE "C" NOT NULL,
    UNIQUE (tenant_id, domain)
);

-- A sending key (`opngw_mail_…`, stored as its SHA-256): reaches only the send API of its tenant
-- and only for the From domains or addresses in `allowed_from` (JSON array).
CREATE TABLE email_keys (
    id             TEXT COLLATE "C" PRIMARY KEY,
    tenant_id      TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name           TEXT COLLATE "C" NOT NULL,
    token_hash     BYTEA NOT NULL UNIQUE,
    allowed_from   TEXT COLLATE "C" NOT NULL,
    application_id TEXT COLLATE "C" REFERENCES applications (id) ON DELETE SET NULL,
    created_at     TEXT COLLATE "C" NOT NULL,
    last_used_at   TEXT COLLATE "C"
);
CREATE INDEX email_keys_tenant ON email_keys (tenant_id, name);

-- The outbound queue and delivery log. `sealed_content` (the MIME message before signing, sealed
-- with `email-message:{id}`) is removed once the message is sent or has failed; the rest stays
-- as the delivery log for 30 days. `key_id` has no foreign key: the log outlives revoked keys.
CREATE TABLE email_messages (
    id              TEXT COLLATE "C" PRIMARY KEY,
    tenant_id       TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    key_id          TEXT COLLATE "C",
    idempotency_key TEXT COLLATE "C",
    request_hash    BYTEA NOT NULL,
    from_address    TEXT COLLATE "C" NOT NULL,
    from_domain     TEXT COLLATE "C" NOT NULL,
    recipients      TEXT COLLATE "C" NOT NULL,
    size            BIGINT NOT NULL,
    sealed_content  BYTEA,
    status          TEXT COLLATE "C" NOT NULL CHECK (status IN ('queued', 'deferred', 'sent', 'failed')),
    attempts        BIGINT NOT NULL DEFAULT 0,
    last_error      TEXT COLLATE "C",
    next_attempt_at TEXT COLLATE "C" NOT NULL,
    lease_until     TEXT COLLATE "C",
    created_at      TEXT COLLATE "C" NOT NULL,
    updated_at      TEXT COLLATE "C" NOT NULL,
    sent_at         TEXT COLLATE "C"
);
CREATE UNIQUE INDEX email_messages_idempotency ON email_messages (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
CREATE INDEX email_messages_due ON email_messages (status, next_attempt_at);
CREATE INDEX email_messages_tenant ON email_messages (tenant_id, created_at);
