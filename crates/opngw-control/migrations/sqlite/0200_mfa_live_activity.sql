-- Live Activities of sign-in requests (ADR-0163 addendum "Live Activity"): per challenge the
-- activity token the app registered for update and end, and when it started and ended.

ALTER TABLE mfa_challenges ADD COLUMN activity_token TEXT;
ALTER TABLE mfa_challenges ADD COLUMN activity_login_id TEXT REFERENCES app_logins (id) ON DELETE SET NULL;
ALTER TABLE mfa_challenges ADD COLUMN activity_started_at TEXT;
ALTER TABLE mfa_challenges ADD COLUMN activity_ended_at TEXT;
CREATE INDEX mfa_challenges_activity ON mfa_challenges (user_id, activity_ended_at);
