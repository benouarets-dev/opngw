-- Billing of the installation (ADR-0110): the switch and the payment provider (one row), plans
-- with quotas and prices, and one billing account per organization with its plan, provider
-- customer and dunning state.
CREATE TABLE billing_settings (
    id                 INTEGER PRIMARY KEY CHECK (id = 1),
    enabled            INTEGER NOT NULL DEFAULT 0,
    -- When billing was last switched on: periods ending before it are never invoiced.
    enabled_at         TEXT,
    currency           TEXT NOT NULL DEFAULT 'EUR',
    due_days           INTEGER NOT NULL DEFAULT 7 CHECK (due_days BETWEEN 0 AND 90),
    grace_days         INTEGER NOT NULL DEFAULT 14 CHECK (grace_days BETWEEN 0 AND 90),
    read_only_days     INTEGER NOT NULL DEFAULT 14 CHECK (read_only_days BETWEEN 0 AND 365),
    -- 'stripe' or 'mollie'; the credentials JSON is sealed with `billing:provider`.
    provider           TEXT CHECK (provider IN ('stripe', 'mollie')),
    sealed_credentials BLOB,
    -- Random path segment of the webhook URL.
    webhook_token      TEXT NOT NULL,
    updated_at         TEXT NOT NULL
);

CREATE TABLE billing_plans (
    id                                 TEXT PRIMARY KEY,
    name                               TEXT NOT NULL UNIQUE,
    description                        TEXT NOT NULL DEFAULT '',
    price_cents                        INTEGER NOT NULL CHECK (price_cents >= 0),
    -- NULL: nothing included (requests, bandwidth) or unlimited (routes, nodes).
    included_requests                  INTEGER,
    included_bandwidth_bytes           INTEGER,
    max_routes                         INTEGER,
    max_nodes                          INTEGER,
    request_overage_cents_per_million  INTEGER NOT NULL DEFAULT 0,
    bandwidth_overage_cents_per_gb     INTEGER NOT NULL DEFAULT 0,
    is_default                         INTEGER NOT NULL DEFAULT 0,
    archived                           INTEGER NOT NULL DEFAULT 0,
    created_at                         TEXT NOT NULL,
    updated_at                         TEXT NOT NULL
);

CREATE TABLE billing_accounts (
    organization_id      TEXT PRIMARY KEY REFERENCES organizations (id) ON DELETE CASCADE,
    plan_id              TEXT REFERENCES billing_plans (id),
    -- The provider the customer belongs to; a new provider starts a new customer.
    provider             TEXT,
    customer_id          TEXT,
    payment_method_ready INTEGER NOT NULL DEFAULT 0,
    state                TEXT NOT NULL DEFAULT 'active'
        CHECK (state IN ('active', 'grace', 'read_only', 'suspended')),
    state_since          TEXT NOT NULL,
    updated_at           TEXT NOT NULL
);
CREATE INDEX billing_accounts_plan ON billing_accounts (plan_id);
