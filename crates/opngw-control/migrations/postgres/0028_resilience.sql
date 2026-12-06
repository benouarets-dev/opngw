-- PostgreSQL mirror of sqlite/0028_resilience.sql (ADR-0150).
-- Timeouts, retries and circuit breakers (ADR-0029).
ALTER TABLE target_pools ADD COLUMN circuit_breaker TEXT COLLATE "C";   -- JSON, NULL = off
ALTER TABLE routes ADD COLUMN timeout_ms BIGINT;           -- NULL = the node's request timeout
ALTER TABLE routes ADD COLUMN retries TEXT COLLATE "C";                 -- JSON, NULL = no retries
