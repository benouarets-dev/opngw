-- PostgreSQL mirror of sqlite/0115_billing_invoices.sql (ADR-0150).
-- Invoices made by opngw per organization and period (ADR-0110), collected through the payment
-- provider; kept when the organization is deleted. Webhook events are processed once.
CREATE TABLE billing_invoices (
    id                TEXT COLLATE "C" PRIMARY KEY,
    organization_id   TEXT COLLATE "C" NOT NULL,
    organization_name TEXT COLLATE "C" NOT NULL,
    number            TEXT COLLATE "C" NOT NULL UNIQUE,
    period            TEXT COLLATE "C" NOT NULL,
    plan_name         TEXT COLLATE "C" NOT NULL,
    currency          TEXT COLLATE "C" NOT NULL,
    -- JSON array of {kind, description, quantity, unit, amount_cents}.
    lines             TEXT COLLATE "C" NOT NULL,
    total_cents       BIGINT NOT NULL,
    status            TEXT COLLATE "C" NOT NULL CHECK (status IN ('open', 'paid', 'failed', 'void')),
    provider          TEXT COLLATE "C",
    provider_ref      TEXT COLLATE "C",
    hosted_url        TEXT COLLATE "C",
    issued_at         TEXT COLLATE "C" NOT NULL,
    due_at            TEXT COLLATE "C" NOT NULL,
    failed_at         TEXT COLLATE "C",
    paid_at           TEXT COLLATE "C",
    updated_at        TEXT COLLATE "C" NOT NULL,
    UNIQUE (organization_id, period)
);
CREATE INDEX billing_invoices_org ON billing_invoices (organization_id, issued_at);
CREATE INDEX billing_invoices_ref ON billing_invoices (provider, provider_ref);

CREATE TABLE billing_webhook_events (
    provider    TEXT COLLATE "C" NOT NULL,
    event_id    TEXT COLLATE "C" NOT NULL,
    received_at TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (provider, event_id)
);
