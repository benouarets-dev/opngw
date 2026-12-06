-- PostgreSQL mirror of sqlite/0055_ddos.sql (ADR-0150).
-- Adaptive L7 DDoS protection settings per tenant (edge and gateway, M12).
ALTER TABLE waf_settings ADD COLUMN ddos TEXT COLLATE "C" NOT NULL DEFAULT '{}';
