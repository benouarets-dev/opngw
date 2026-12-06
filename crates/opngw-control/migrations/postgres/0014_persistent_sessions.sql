-- PostgreSQL mirror of sqlite/0014_persistent_sessions.sql (ADR-0150).
-- Persistent sessions (M9): "stay signed in" sessions use the long lifetimes of [sessions].
ALTER TABLE sessions ADD COLUMN persistent BIGINT NOT NULL DEFAULT 0 CHECK (persistent IN (0, 1));
-- The choice made when a single sign-on starts applies when it finishes.
ALTER TABLE sso_requests ADD COLUMN persistent BIGINT NOT NULL DEFAULT 0 CHECK (persistent IN (0, 1));
