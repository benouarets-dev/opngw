-- PostgreSQL mirror of sqlite/0030_rewrites_cors.sql (ADR-0150).
-- Rewrites and CORS per route (ADR-0030).
ALTER TABLE routes ADD COLUMN rewrite TEXT COLLATE "C";   -- JSON, NULL = none
ALTER TABLE routes ADD COLUMN cors TEXT COLLATE "C";      -- JSON, NULL = off
