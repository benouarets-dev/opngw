-- Rate limits per route (M5, ADR-0015): JSON array of {key, requests, window_seconds}.
ALTER TABLE routes ADD COLUMN rate_limits TEXT NOT NULL DEFAULT '[]';
