-- PostgreSQL mirror of sqlite/0059_wasm_plugins.sql (ADR-0150).
-- Per-route proxy-wasm WASM plugins (M13).
ALTER TABLE routes ADD COLUMN wasm_plugins TEXT COLLATE "C" NOT NULL DEFAULT '[]';
