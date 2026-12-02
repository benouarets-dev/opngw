-- Adaptive L7 DDoS protection settings per tenant (edge and gateway, M12).
ALTER TABLE waf_settings ADD COLUMN ddos TEXT NOT NULL DEFAULT '{}';
