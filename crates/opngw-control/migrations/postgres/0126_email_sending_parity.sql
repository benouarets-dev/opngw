-- PostgreSQL mirror of sqlite/0126_email_sending_parity.sql (ADR-0150).
-- Email sending after Cloudflare's Email Service (ADR-0117).
--
-- Sending domains: `enabled` (off rejects sends, wrangler's `email sending disable`) and
-- `drop_suppressed_recipients` (suppressed recipients are dropped instead of failing the send).
ALTER TABLE email_domains ADD COLUMN enabled BIGINT NOT NULL DEFAULT 1;
ALTER TABLE email_domains ADD COLUMN drop_suppressed_recipients BIGINT NOT NULL DEFAULT 0;

-- Suppressions with ids, a scope (`account` = every sending domain of the tenant, or
-- `sending_domain` with its domain in `scope_value`), a note and the reason `policy` (read-only
-- entries only operators create); one entry per address and scope.
--
-- A table of its own rather than a rebuild of `email_suppressions`: migration 0135 rebuilds that
-- table and runs after this one on a new database. The store moves the rows of
-- `email_suppressions` here when it opens (`SqliteStore::open`): bounces and complaints take the
-- sending domain of their message, manual and unsubscribe entries become `manual` `account`
-- entries. `email_suppressions` stays empty and goes in 0.3.0.
CREATE TABLE email_sending_suppressions (
    id          TEXT COLLATE "C" PRIMARY KEY,
    tenant_id   TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    address     TEXT COLLATE "C" NOT NULL,
    scope_type  TEXT COLLATE "C" NOT NULL DEFAULT 'account'
        CHECK (scope_type IN ('account', 'sending_domain')),
    -- The sending domain; '' for `account`.
    scope_value TEXT COLLATE "C" NOT NULL DEFAULT '',
    reason      TEXT COLLATE "C" NOT NULL
        CHECK (reason IN ('manual', 'complaint', 'hard_bounce', 'soft_bounce', 'policy')),
    note        TEXT COLLATE "C",
    detail      TEXT COLLATE "C",
    message_id  TEXT COLLATE "C",
    created_at  TEXT COLLATE "C" NOT NULL,
    updated_at  TEXT COLLATE "C" NOT NULL,
    expires_at  TEXT COLLATE "C",
    UNIQUE (tenant_id, address, scope_type, scope_value)
);
CREATE INDEX email_sending_suppressions_created
    ON email_sending_suppressions (tenant_id, created_at);
CREATE INDEX email_sending_suppressions_address ON email_sending_suppressions (tenant_id, address);
