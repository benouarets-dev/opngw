-- PostgreSQL mirror of sqlite/0010_rate_limits.sql (ADR-0150).
-- Rate limits per route (M5, ADR-0015): JSON array of {key, requests, window_seconds}.
ALTER TABLE routes ADD COLUMN rate_limits TEXT COLLATE "C" NOT NULL DEFAULT '[]';
