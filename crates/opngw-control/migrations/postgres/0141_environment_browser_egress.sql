-- PostgreSQL mirror of sqlite/0141_environment_browser_egress.sql (ADR-0150).
-- Browser Run egress (ADR-0130 addendum E1): browsers reach public addresses only; an
-- environment's operators may open private networks (CIDR) for its browsers explicitly. Set by
-- the installation's operators like the limits; the `browser` bindings carry them in their
-- settings (`allow_networks`).
CREATE TABLE environment_browser_egress (
    application_id TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT COLLATE "C" NOT NULL,
    allow_networks TEXT COLLATE "C" NOT NULL,
    updated_at     TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (application_id, environment)
);
