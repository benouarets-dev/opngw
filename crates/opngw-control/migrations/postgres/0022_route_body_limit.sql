-- PostgreSQL mirror of sqlite/0022_route_body_limit.sql (ADR-0150).
-- Size limit per route (M5): request bodies above it get 413; NULL = the node's limit.
ALTER TABLE routes ADD COLUMN max_body_bytes BIGINT;
