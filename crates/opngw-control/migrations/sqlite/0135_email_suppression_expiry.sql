-- Suppressions that expire, after Cloudflare's Email Service (ADR-0123 §6): the reason
-- `soft_bounce` (24 hours) and `expires_at` (NULL = never; general hard bounces 7 days). SQLite
-- cannot widen a CHECK constraint in place.
CREATE TABLE email_suppressions_new (
    tenant_id  TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    address    TEXT NOT NULL,
    reason     TEXT NOT NULL
        CHECK (reason IN ('hard_bounce', 'soft_bounce', 'complaint', 'unsubscribe', 'manual')),
    detail     TEXT,
    message_id TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT,
    PRIMARY KEY (tenant_id, address)
);
INSERT INTO email_suppressions_new (tenant_id, address, reason, detail, message_id, created_at)
    SELECT tenant_id, address, reason, detail, message_id, created_at FROM email_suppressions;
DROP TABLE email_suppressions;
ALTER TABLE email_suppressions_new RENAME TO email_suppressions;
CREATE INDEX email_suppressions_created ON email_suppressions (tenant_id, created_at);
