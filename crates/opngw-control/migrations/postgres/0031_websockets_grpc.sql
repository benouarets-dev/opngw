-- PostgreSQL mirror of sqlite/0031_websockets_grpc.sql (ADR-0150).
-- WebSockets per route and HTTP/2 to targets (gRPC, ADR-0031).
ALTER TABLE target_pools ADD COLUMN protocol TEXT COLLATE "C" NOT NULL DEFAULT 'http1';
ALTER TABLE routes ADD COLUMN websockets BIGINT NOT NULL DEFAULT 0;
