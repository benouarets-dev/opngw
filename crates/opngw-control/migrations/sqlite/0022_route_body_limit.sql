-- Size limit per route (M5): request bodies above it get 413; NULL = the node's limit.
ALTER TABLE routes ADD COLUMN max_body_bytes INTEGER;
