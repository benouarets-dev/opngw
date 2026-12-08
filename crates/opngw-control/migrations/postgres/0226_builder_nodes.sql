-- PostgreSQL mirror of sqlite/0226_builder_nodes.sql (ADR-0150).
-- Builder nodes (M18, ADR-0167): the node role `builder`. SQLite rebuilds nodes and setup_keys
-- for the new role; here the role checks are replaced in place.
ALTER TABLE nodes DROP CONSTRAINT nodes_role_check;
ALTER TABLE nodes ADD CONSTRAINT nodes_role_check
    CHECK (role IN ('edge', 'gateway', 'runner', 'storage', 'database', 'media', 'builder'));
ALTER TABLE setup_keys DROP CONSTRAINT setup_keys_role_check;
ALTER TABLE setup_keys ADD CONSTRAINT setup_keys_role_check
    CHECK (role IN ('edge', 'gateway', 'runner', 'storage', 'database', 'media', 'builder'));
