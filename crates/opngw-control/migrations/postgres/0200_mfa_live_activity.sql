-- PostgreSQL mirror of sqlite/0200_mfa_live_activity.sql (ADR-0150).
-- Live Activities of sign-in requests (ADR-0163 addendum "Live Activity"): per challenge the
-- activity token the app registered for update and end, and when it started and ended.

ALTER TABLE mfa_challenges ADD COLUMN activity_token TEXT COLLATE "C";
ALTER TABLE mfa_challenges ADD COLUMN activity_login_id TEXT COLLATE "C" REFERENCES app_logins (id) ON DELETE SET NULL;
ALTER TABLE mfa_challenges ADD COLUMN activity_started_at TEXT COLLATE "C";
ALTER TABLE mfa_challenges ADD COLUMN activity_ended_at TEXT COLLATE "C";
CREATE INDEX mfa_challenges_activity ON mfa_challenges (user_id, activity_ended_at);
