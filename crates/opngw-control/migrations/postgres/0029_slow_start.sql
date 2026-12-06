-- PostgreSQL mirror of sqlite/0029_slow_start.sql (ADR-0150).
-- Slow start for targets returning to rotation (ADR-0029).
ALTER TABLE target_pools ADD COLUMN slow_start_ms BIGINT;   -- NULL = off
