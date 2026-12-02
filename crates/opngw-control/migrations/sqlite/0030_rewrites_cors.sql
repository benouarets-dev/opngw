-- Rewrites and CORS per route (ADR-0030).
ALTER TABLE routes ADD COLUMN rewrite TEXT;   -- JSON, NULL = none
ALTER TABLE routes ADD COLUMN cors TEXT;      -- JSON, NULL = off
