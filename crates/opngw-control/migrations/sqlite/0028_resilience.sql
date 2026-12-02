-- Timeouts, retries and circuit breakers (ADR-0029).
ALTER TABLE target_pools ADD COLUMN circuit_breaker TEXT;   -- JSON, NULL = off
ALTER TABLE routes ADD COLUMN timeout_ms INTEGER;           -- NULL = the node's request timeout
ALTER TABLE routes ADD COLUMN retries TEXT;                 -- JSON, NULL = no retries
