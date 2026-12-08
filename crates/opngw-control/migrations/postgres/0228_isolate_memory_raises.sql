-- PostgreSQL mirror of sqlite/0227_isolate_memory_raises.sql (ADR-0150).
-- Isolates raised to the next memory class after their V8 heap ran out (ADR-0086 addendum
-- 2026-12-08, option A): the effective budget per environment and component, how many classes
-- above the manifest (at most 2), the restart that was handled last, and why a raise was refused
-- (max_steps, max_memory, no_capacity).
CREATE TABLE application_isolate_raises (
    application_id  TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment     TEXT COLLATE "C" NOT NULL,
    component       TEXT COLLATE "C" NOT NULL,
    memory_bytes    BIGINT NOT NULL,
    steps           BIGINT NOT NULL DEFAULT 0,
    restarted_at    TEXT COLLATE "C" NOT NULL,
    refused         TEXT COLLATE "C",
    updated_at      TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (application_id, environment, component)
);
