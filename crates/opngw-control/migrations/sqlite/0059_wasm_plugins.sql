-- Per-route proxy-wasm WASM plugins (M13).
ALTER TABLE routes ADD COLUMN wasm_plugins TEXT NOT NULL DEFAULT '[]';
