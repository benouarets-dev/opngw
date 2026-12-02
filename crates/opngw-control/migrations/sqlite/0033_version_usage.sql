-- Usage statistics per API version (M7): requests per version, caller and UTC day, summed from the
-- gateways' reports. Callers are credential ids ("key:<id>", "client:<id>") or '' without a
-- credential; no client address reaches the control plane.
CREATE TABLE version_usage (
    api_id     TEXT NOT NULL REFERENCES apis (id) ON DELETE CASCADE,
    version    TEXT NOT NULL,
    caller     TEXT NOT NULL,
    day        TEXT NOT NULL,      -- 2026-11-24
    tenant_id  TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    count      INTEGER NOT NULL,
    last_at    INTEGER NOT NULL,   -- Unix seconds
    PRIMARY KEY (api_id, version, caller, day)
);
CREATE INDEX version_usage_day ON version_usage (day);
