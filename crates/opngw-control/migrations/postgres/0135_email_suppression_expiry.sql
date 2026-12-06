-- PostgreSQL mirror of sqlite/0135_email_suppression_expiry.sql (ADR-0150).
-- Suppressions that expire, after Cloudflare's Email Service (ADR-0123 §6): the reason
-- `soft_bounce` (24 hours) and `expires_at` (NULL = never; general hard bounces 7 days). SQLite
-- cannot widen a CHECK constraint in place.
-- SQLite rebuilds the table; here the reason check is replaced and the column added in place.
ALTER TABLE email_suppressions DROP CONSTRAINT email_suppressions_reason_check;
ALTER TABLE email_suppressions ADD CONSTRAINT email_suppressions_reason_check
    CHECK (reason IN ('hard_bounce', 'soft_bounce', 'complaint', 'unsubscribe', 'manual'));
ALTER TABLE email_suppressions ADD COLUMN expires_at TEXT COLLATE "C";
