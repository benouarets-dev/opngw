-- PostgreSQL mirror of sqlite/0065_managed_dns_mutations.sql (ADR-0150).
-- Keep a mutation intent durable across provider timeouts and process restarts.
ALTER TABLE managed_dns_records ADD COLUMN pending_action TEXT COLLATE "C"
    CHECK (pending_action IN ('update', 'delete'));
ALTER TABLE managed_dns_records ADD COLUMN pending_content TEXT COLLATE "C";
