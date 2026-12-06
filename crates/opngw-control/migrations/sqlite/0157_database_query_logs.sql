-- Query logs of PostgreSQL instances (ADR-0126 addendum: advisors and query logs). Every five
-- minutes the control plane reads the most time-consuming statements of each running instance
-- from pg_stat_statements. `database_query_counters` keeps the cumulative counters of the last
-- read, so each window's calls and time are the difference; a window whose mean time reaches
-- the slow threshold becomes a row of `database_query_samples` (kept 7 days). `database_key` is
-- `postgres:<workload id>`.
CREATE TABLE database_query_counters (
    database_key TEXT NOT NULL,
    query_id     TEXT NOT NULL,
    calls        INTEGER NOT NULL,
    total_ms     REAL NOT NULL,
    row_count    INTEGER NOT NULL,
    updated_at   TEXT NOT NULL,
    PRIMARY KEY (database_key, query_id)
);

CREATE TABLE database_query_samples (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id    TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    database_key TEXT NOT NULL,
    query_id     TEXT NOT NULL,
    query        TEXT NOT NULL,
    window_start TEXT NOT NULL,
    window_end   TEXT NOT NULL,
    calls        INTEGER NOT NULL,
    total_ms     REAL NOT NULL,
    mean_ms      REAL NOT NULL,
    max_ms       REAL NOT NULL,
    row_count    INTEGER NOT NULL,
    UNIQUE (database_key, query_id, window_start)
);
CREATE INDEX database_query_samples_window
    ON database_query_samples (tenant_id, database_key, window_start);
