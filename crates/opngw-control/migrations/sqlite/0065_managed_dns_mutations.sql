-- Keep a mutation intent durable across provider timeouts and process restarts.
ALTER TABLE managed_dns_records ADD COLUMN pending_action TEXT
    CHECK (pending_action IN ('update', 'delete'));
ALTER TABLE managed_dns_records ADD COLUMN pending_content TEXT;
