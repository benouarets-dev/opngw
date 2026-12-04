-- Reserved domains (ADR-0113): the installation's own domains, which only platform organizations
-- may claim as hosts. One row at most; without it the defaults derived from the configuration
-- apply.
CREATE TABLE reserved_domains (
    id         INTEGER PRIMARY KEY CHECK (id = 1),
    -- JSON array of domain suffixes, e.g. ["opngw.com"].
    suffixes   TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

-- Organizations a platform administrator marked as the platform's own: they may use reserved
-- domains.
CREATE TABLE platform_organizations (
    organization_id TEXT PRIMARY KEY REFERENCES organizations (id) ON DELETE CASCADE,
    marked_by       TEXT REFERENCES users (id) ON DELETE SET NULL,
    marked_at       TEXT NOT NULL
);
