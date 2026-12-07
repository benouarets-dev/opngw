-- PostgreSQL mirror of sqlite/0204_mfa_handoff.sql (ADR-0150).
-- Same-device approval (ADR-0163 addendum "Same-device approval"): a one-time handoff code of the
-- waiting browser session, kept as its SHA-256 only, valid two minutes, used once.
ALTER TABLE mfa_challenges ADD COLUMN handoff_hash BYTEA;
ALTER TABLE mfa_challenges ADD COLUMN handoff_expires_at TEXT COLLATE "C";
ALTER TABLE mfa_challenges ADD COLUMN handoff_used_at TEXT COLLATE "C";
