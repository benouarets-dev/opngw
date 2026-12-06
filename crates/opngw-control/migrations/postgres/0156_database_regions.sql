-- PostgreSQL mirror of sqlite/0156_database_regions.sql (ADR-0150).
-- Read replicas in other regions (ADR-0125 addendum). `primary_region` places a database's
-- primary on the oldest approved database node of that region (Cloudflare D1's location hint;
-- absent: the oldest node of all, as before); `replica_regions` lists the regions whose database
-- nodes run replicas with read_replication `auto` (comma-separated, read in Rust; empty: every
-- region). The existing trigger on `databases` gives database nodes a new state on a change.
ALTER TABLE databases ADD COLUMN primary_region TEXT COLLATE "C";
ALTER TABLE databases ADD COLUMN replica_regions TEXT COLLATE "C" NOT NULL DEFAULT '';
