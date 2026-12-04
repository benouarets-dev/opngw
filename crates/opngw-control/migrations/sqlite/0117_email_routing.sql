-- Email routing (ADR-0111): routing settings of sending domains, rules per address, destination
-- addresses that confirmed a verification mail, the activity log (never message contents) and
-- the installation's SRS key.

-- Routing of a sending domain. `domain` repeats `email_domains.domain`: a domain routes mail for
-- one tenant of the installation. `last_check` is the JSON result of the last MX check.
CREATE TABLE email_routing_domains (
    domain_id     TEXT PRIMARY KEY REFERENCES email_domains (id) ON DELETE CASCADE,
    tenant_id     TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    domain        TEXT NOT NULL UNIQUE,
    enabled       INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    subaddressing INTEGER NOT NULL DEFAULT 1 CHECK (subaddressing IN (0, 1)),
    mx_ok         INTEGER NOT NULL DEFAULT 0 CHECK (mx_ok IN (0, 1)),
    last_check    TEXT,
    checked_at    TEXT,
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
);
CREATE INDEX email_routing_domains_tenant ON email_routing_domains (tenant_id, domain);

-- A rule: an address (`local_part`, lowercase) or the catch-all of a domain, and its action.
-- `destinations` is a JSON array of addresses (forward); `application_id`, `environment` and
-- `component` name the email() handler (worker).
CREATE TABLE email_routing_rules (
    id             TEXT PRIMARY KEY,
    tenant_id      TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    domain_id      TEXT NOT NULL REFERENCES email_routing_domains (domain_id) ON DELETE CASCADE,
    kind           TEXT NOT NULL CHECK (kind IN ('address', 'catch_all')),
    local_part     TEXT,
    name           TEXT NOT NULL DEFAULT '',
    enabled        INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    action         TEXT NOT NULL CHECK (action IN ('forward', 'drop', 'worker')),
    destinations   TEXT NOT NULL DEFAULT '[]',
    application_id TEXT REFERENCES applications (id) ON DELETE CASCADE,
    environment    TEXT,
    component      TEXT,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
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
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    address     TEXT NOT NULL,
    token_hash  BLOB UNIQUE,
    token_until TEXT,
    sent_at     TEXT,
    verified_at TEXT,
    created_at  TEXT NOT NULL,
    UNIQUE (tenant_id, address)
);

-- One row per recipient of a routed message; addresses, results and sizes only. Purged after
-- 30 days.
CREATE TABLE email_routing_events (
    id         TEXT PRIMARY KEY,
    tenant_id  TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    domain     TEXT NOT NULL,
    message_id TEXT NOT NULL,
    mail_from  TEXT NOT NULL,
    recipient  TEXT NOT NULL,
    rule_id    TEXT,
    action     TEXT,
    outcome    TEXT NOT NULL
        CHECK (outcome IN ('forwarded', 'dropped', 'rejected', 'handled', 'failed', 'bounced')),
    detail     TEXT,
    spf        TEXT,
    dkim       TEXT,
    dmarc      TEXT,
    size       INTEGER NOT NULL DEFAULT 0,
    tls        INTEGER NOT NULL DEFAULT 0 CHECK (tls IN (0, 1)),
    created_at TEXT NOT NULL
);
CREATE INDEX email_routing_events_tenant ON email_routing_events (tenant_id, created_at);
CREATE INDEX email_routing_events_created ON email_routing_events (created_at);

-- The installation's SRS key (32 random bytes sealed with `email-srs:{id}`); the first row wins.
CREATE TABLE email_srs_keys (
    id         TEXT PRIMARY KEY,
    sealed_key BLOB NOT NULL,
    created_at TEXT NOT NULL
);
