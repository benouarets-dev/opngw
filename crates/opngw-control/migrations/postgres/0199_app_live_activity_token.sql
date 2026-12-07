-- PostgreSQL mirror of sqlite/0199_app_live_activity_token.sql (ADR-0150).
-- The push-to-start token of a sign-in request's Live Activity, per app session (ADR-0163
-- addendum "Live Activity"); stored now, used once the server starts Live Activities.
ALTER TABLE app_logins ADD COLUMN live_activity_token TEXT COLLATE "C";
