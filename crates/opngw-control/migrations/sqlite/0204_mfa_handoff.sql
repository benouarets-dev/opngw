-- Same-device approval (ADR-0163 addendum "Same-device approval"): a one-time handoff code of the
-- waiting browser session, kept as its SHA-256 only, valid two minutes, used once.
ALTER TABLE mfa_challenges ADD COLUMN handoff_hash BLOB;
ALTER TABLE mfa_challenges ADD COLUMN handoff_expires_at TEXT;
ALTER TABLE mfa_challenges ADD COLUMN handoff_used_at TEXT;
