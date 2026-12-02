-- mTLS from the gateway to the targets of a pool (M4).
ALTER TABLE target_pools ADD COLUMN tls INTEGER NOT NULL DEFAULT 0 CHECK (tls IN (0, 1));
