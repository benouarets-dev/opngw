-- WebSockets per route and HTTP/2 to targets (gRPC, ADR-0031).
ALTER TABLE target_pools ADD COLUMN protocol TEXT NOT NULL DEFAULT 'http1';
ALTER TABLE routes ADD COLUMN websockets INTEGER NOT NULL DEFAULT 0;
