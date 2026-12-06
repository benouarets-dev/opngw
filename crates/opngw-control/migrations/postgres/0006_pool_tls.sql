-- PostgreSQL mirror of sqlite/0006_pool_tls.sql (ADR-0150).
-- mTLS from the gateway to the targets of a pool (M4).
ALTER TABLE target_pools ADD COLUMN tls BIGINT NOT NULL DEFAULT 0 CHECK (tls IN (0, 1));
