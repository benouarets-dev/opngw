-- PostgreSQL mirror of sqlite/0057_route_cache.sql (ADR-0150).
-- Route tenant-isolated response caching settings (M13).
ALTER TABLE routes ADD COLUMN cache TEXT COLLATE "C";
