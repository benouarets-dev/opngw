-- Isolates raised to the next memory class after their V8 heap ran out (ADR-0086 addendum
-- 2026-12-08, option A): the effective budget per environment and component, how many classes
-- above the manifest (at most 2), the restart that was handled last, and why a raise was refused
-- (max_steps, max_memory, no_capacity).
CREATE TABLE application_isolate_raises (
    application_id  TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment     TEXT NOT NULL,
    component       TEXT NOT NULL,
    memory_bytes    INTEGER NOT NULL,
    steps           INTEGER NOT NULL DEFAULT 0,
    restarted_at    TEXT NOT NULL,
    refused         TEXT,
    updated_at      TEXT NOT NULL,
    PRIMARY KEY (application_id, environment, component)
);
