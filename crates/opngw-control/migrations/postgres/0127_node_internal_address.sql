-- PostgreSQL mirror of sqlite/0127_node_internal_address.sql (ADR-0150).
-- Internal DNS zone (ADR-0118): a node's internal address, the peer address of its last
-- authenticated runner connection; `<node name>.node.opngw` answers it on the runners' platform
-- view. Nodes without one (and without an edge endpoint that is an address) get no record.
ALTER TABLE nodes ADD COLUMN internal_address TEXT COLLATE "C";
