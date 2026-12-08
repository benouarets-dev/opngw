-- Realtime database changes (ADR-0170 §6).
--
-- The optional features each runner last reported (`capabilities` of its report, a JSON list
-- such as ["query-claims"]); agents before them report none.
CREATE TABLE runner_capabilities (
    node_id      TEXT PRIMARY KEY REFERENCES nodes (id) ON DELETE CASCADE,
    capabilities TEXT NOT NULL DEFAULT '[]',
    updated_at   TEXT NOT NULL
);

-- The realtime tail of each stream with realtime on (ADR-0170 §5): the control plane holding
-- its lease, the last cursor it fanned out and how it stands. Subscriptions live only in memory.
CREATE TABLE database_realtime_tails (
    tenant_id      TEXT NOT NULL,
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    resource       TEXT NOT NULL,
    holder         TEXT,
    lease_until    TEXT,
    cursor         TEXT,
    status         TEXT NOT NULL DEFAULT 'starting'
        CHECK (status IN ('starting', 'active', 'reset', 'error')),
    error          TEXT,
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (application_id, environment, resource)
);
CREATE INDEX database_realtime_tails_tenant ON database_realtime_tails (tenant_id);

-- The public key (`rtpk_…`) that names an environment to realtime clients, and the version below
-- which its changes tokens are revoked (ADR-0170 §1).
CREATE TABLE realtime_change_keys (
    tenant_id      TEXT NOT NULL,
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT NOT NULL,
    public_key     TEXT NOT NULL UNIQUE,
    token_version  INTEGER NOT NULL DEFAULT 1,
    created_at     TEXT NOT NULL,
    rotated_at     TEXT,
    PRIMARY KEY (application_id, environment)
);
CREATE INDEX realtime_change_keys_tenant ON realtime_change_keys (tenant_id);
