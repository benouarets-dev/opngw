-- Slow start for targets returning to rotation (ADR-0029).
ALTER TABLE target_pools ADD COLUMN slow_start_ms INTEGER;   -- NULL = off
