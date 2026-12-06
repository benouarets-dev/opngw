-- PostgreSQL mirror of sqlite/0015_surfaces.sql (ADR-0150).
-- Separate platform console (ADR-0017): a session belongs to the API surface it was created on.
-- Existing sessions count as tenant sessions (no platform rights until signed in again there).
ALTER TABLE sessions ADD COLUMN surface TEXT COLLATE "C" NOT NULL DEFAULT 'tenant' CHECK (surface IN ('tenant', 'platform'));
