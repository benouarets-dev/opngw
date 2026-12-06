-- PostgreSQL mirror of sqlite/0090_environment_scale.sql (ADR-0150).
-- Scale to zero (ADR-0085): environments whose live manifest turns it on, with their sleep state.
-- Written by the hosting loop from the live deployment; gateways' activity reports and wake
-- requests change `last_activity_at` and `state`.
CREATE TABLE environment_scale (
    application_id     TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment        TEXT COLLATE "C" NOT NULL,
    tenant_id          TEXT COLLATE "C" NOT NULL,
    -- Runner of the live deployment (a sleeping environment keeps its bindings there).
    node_id            TEXT COLLATE "C" NOT NULL,
    -- JSON array of the component names that sleep.
    participants       TEXT COLLATE "C" NOT NULL,
    idle_seconds       BIGINT NOT NULL CHECK (idle_seconds > 0),
    state              TEXT COLLATE "C" NOT NULL CHECK (state IN ('running', 'stopping', 'idle', 'starting')),
    last_activity_at   TEXT COLLATE "C",
    changed_at         TEXT COLLATE "C" NOT NULL,
    woken_at           TEXT COLLATE "C",
    cold_starts        BIGINT NOT NULL DEFAULT 0,
    last_cold_start_ms BIGINT,
    PRIMARY KEY (application_id, environment)
);
CREATE INDEX environment_scale_node ON environment_scale (node_id);
