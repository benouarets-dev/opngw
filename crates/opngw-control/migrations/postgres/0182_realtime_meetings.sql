-- PostgreSQL mirror of sqlite/0182_realtime_meetings.sql (ADR-0150).
-- Meetings like RealtimeKit (M27, ADR-0156): meetings of a realtime app, presets (roles with
-- permissions as JSON) and participants added by the application's backend. A participant joins
-- with a token the control plane signs; `token_version` grows when a new token is issued, which
-- ends the older ones.
CREATE TABLE realtime_meetings (
    id              TEXT COLLATE "C" PRIMARY KEY,
    app_id          TEXT COLLATE "C" NOT NULL REFERENCES realtime_apps (id) ON DELETE CASCADE,
    tenant_id       TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    title           TEXT COLLATE "C" NOT NULL,
    status          TEXT COLLATE "C" NOT NULL CHECK (status IN ('ACTIVE', 'INACTIVE')),
    record_on_start BIGINT NOT NULL DEFAULT 0,
    created_at      TEXT COLLATE "C" NOT NULL,
    updated_at      TEXT COLLATE "C" NOT NULL
);
CREATE INDEX realtime_meetings_app ON realtime_meetings (app_id, created_at);

CREATE TABLE realtime_presets (
    id          TEXT COLLATE "C" PRIMARY KEY,
    app_id      TEXT COLLATE "C" NOT NULL REFERENCES realtime_apps (id) ON DELETE CASCADE,
    tenant_id   TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name        TEXT COLLATE "C" NOT NULL,
    permissions TEXT COLLATE "C" NOT NULL,
    created_at  TEXT COLLATE "C" NOT NULL,
    updated_at  TEXT COLLATE "C" NOT NULL,
    UNIQUE (app_id, name)
);

CREATE TABLE realtime_participants (
    id                    TEXT COLLATE "C" PRIMARY KEY,
    meeting_id            TEXT COLLATE "C" NOT NULL REFERENCES realtime_meetings (id) ON DELETE CASCADE,
    tenant_id             TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name                  TEXT COLLATE "C" NOT NULL,
    picture               TEXT COLLATE "C",
    preset_name           TEXT COLLATE "C" NOT NULL,
    custom_participant_id TEXT COLLATE "C" NOT NULL,
    token_version         BIGINT NOT NULL DEFAULT 1,
    created_at            TEXT COLLATE "C" NOT NULL
);
CREATE INDEX realtime_participants_meeting ON realtime_participants (meeting_id, created_at);
