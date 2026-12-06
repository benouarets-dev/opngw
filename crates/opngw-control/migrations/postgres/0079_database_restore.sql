-- PostgreSQL mirror of sqlite/0079_database_restore.sql (ADR-0150).
-- Point-in-time restores of SQLite databases (M19, ADR-0067): the last requested restore; the
-- database node applies each request id once.
ALTER TABLE databases ADD COLUMN restore_id TEXT COLLATE "C";
ALTER TABLE databases ADD COLUMN restore_at TEXT COLLATE "C";
