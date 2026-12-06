-- PostgreSQL mirror of sqlite/0117_email_routing.sql (ADR-0150).
-- Email routing (ADR-0111): routing settings of sending domains, rules per address, destination
-- addresses that confirmed a verification mail, the activity log (never message contents) and
-- the installation's SRS key.

-- Routing of a sending domain. `domain` repeats `email_domains.domain`: a domain routes mail for
-- one tenant of the installation. `last_check` is the JSON result of the last MX check.
CREATE TABLE email_routing_domains (
    domain_id     TEXT COLLATE "C" PRIMARY KEY REFERENCES email_domains (id) ON DELETE CASCADE,
    tenant_id     TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    domain        TEXT COLLATE "C" NOT NULL UNIQUE,
    enabled       BIGINT NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    subaddressing BIGINT NOT NULL DEFAULT 1 CHECK (subaddressing IN (0, 1)),
    mx_ok         BIGINT NOT NULL DEFAULT 0 CHECK (mx_ok IN (0, 1)),
    last_check    TEXT COLLATE "C",
    checked_at    TEXT COLLATE "C",
    created_at    TEXT COLLATE "C" NOT NULL,
    updated_at    TEXT COLLATE "C" NOT NULL
);
CREATE INDEX email_routing_domains_tenant ON email_routing_domains (tenant_id, domain);

-- A rule: an address (`local_part`, lowercase) or the catch-all of a domain, and its action.
-- `destinations` is a JSON array of addresses (forward); `application_id`, `environment` and
-- `component` name the email() handler (worker).
CREATE TABLE email_routing_rules (
    id             TEXT COLLATE "C" PRIMARY KEY,
    tenant_id      TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    domain_id      TEXT COLLATE "C" NOT NULL REFERENCES email_routing_domains (domain_id) ON DELETE CASCADE,
    kind           TEXT COLLATE "C" NOT NULL CHECK (kind IN ('address', 'catch_all')),
    local_part     TEXT COLLATE "C",
    name           TEXT COLLATE "C" NOT NULL DEFAULT '',
    enabled        BIGINT NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    action         TEXT COLLATE "C" NOT NULL CHECK (action IN ('forward', 'drop', 'worker')),
    destinations   TEXT COLLATE "C" NOT NULL DEFAULT '[]',
    application_id TEXT COLLATE "C" REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT COLLATE "C",
    component      TEXT COLLATE "C",
    created_at     TEXT COLLATE "C" NOT NULL,
    updated_at     TEXT COLLATE "C" NOT NULL,
    CHECK ((kind = 'address') = (local_part IS NOT NULL))
);
CREATE UNIQUE INDEX email_routing_rules_address ON email_routing_rules (domain_id, local_part)
    WHERE kind = 'address';
CREATE UNIQUE INDEX email_routing_rules_catch_all ON email_routing_rules (domain_id)
    WHERE kind = 'catch_all';
CREATE INDEX email_routing_rules_tenant ON email_routing_rules (tenant_id, created_at);

-- A destination address of a tenant. `token_hash` is the SHA-256 of the pending verification
-- token (NULL once confirmed).
CREATE TABLE email_destinations (
    id          TEXT COLLATE "C" PRIMARY KEY,
    tenant_id   TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    address     TEXT COLLATE "C" NOT NULL,
    token_hash  BYTEA UNIQUE,
    token_until TEXT COLLATE "C",
    sent_at     TEXT COLLATE "C",
    verified_at TEXT COLLATE "C",
    created_at  TEXT COLLATE "C" NOT NULL,
    UNIQUE (tenant_id, address)
);

-- One row per recipient of a routed message; addresses, results and sizes only. Purged after
-- 30 days.
CREATE TABLE email_routing_events (
    id         TEXT COLLATE "C" PRIMARY KEY,
    tenant_id  TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    domain     TEXT COLLATE "C" NOT NULL,
    message_id TEXT COLLATE "C" NOT NULL,
    mail_from  TEXT COLLATE "C" NOT NULL,
    recipient  TEXT COLLATE "C" NOT NULL,
    rule_id    TEXT COLLATE "C",
    action     TEXT COLLATE "C",
    outcome    TEXT COLLATE "C" NOT NULL
        CHECK (outcome IN ('forwarded', 'dropped', 'rejected', 'handled', 'failed', 'bounced')),
    detail     TEXT COLLATE "C",
    spf        TEXT COLLATE "C",
    dkim       TEXT COLLATE "C",
    dmarc      TEXT COLLATE "C",
    size       BIGINT NOT NULL DEFAULT 0,
    tls        BIGINT NOT NULL DEFAULT 0 CHECK (tls IN (0, 1)),
    created_at TEXT COLLATE "C" NOT NULL
);
CREATE INDEX email_routing_events_tenant ON email_routing_events (tenant_id, created_at);
CREATE INDEX email_routing_events_created ON email_routing_events (created_at);

-- The installation's SRS key (32 random bytes sealed with `email-srs:{id}`); the first row wins.
CREATE TABLE email_srs_keys (
    id         TEXT COLLATE "C" PRIMARY KEY,
    sealed_key BYTEA NOT NULL,
    created_at TEXT COLLATE "C" NOT NULL
);
