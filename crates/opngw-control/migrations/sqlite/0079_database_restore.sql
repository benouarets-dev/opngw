-- Point-in-time restores of SQLite databases (M19, ADR-0067): the last requested restore; the
-- database node applies each request id once.
ALTER TABLE databases ADD COLUMN restore_id TEXT;
ALTER TABLE databases ADD COLUMN restore_at TEXT;
