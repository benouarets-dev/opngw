-- Invoices made by opngw per organization and period (ADR-0110), collected through the payment
-- provider; kept when the organization is deleted. Webhook events are processed once.
CREATE TABLE billing_invoices (
    id                TEXT PRIMARY KEY,
    organization_id   TEXT NOT NULL,
    organization_name TEXT NOT NULL,
    number            TEXT NOT NULL UNIQUE,
    period            TEXT NOT NULL,
    plan_name         TEXT NOT NULL,
    currency          TEXT NOT NULL,
    -- JSON array of {kind, description, quantity, unit, amount_cents}.
    lines             TEXT NOT NULL,
    total_cents       INTEGER NOT NULL,
    status            TEXT NOT NULL CHECK (status IN ('open', 'paid', 'failed', 'void')),
    provider          TEXT,
    provider_ref      TEXT,
    hosted_url        TEXT,
    issued_at         TEXT NOT NULL,
    due_at            TEXT NOT NULL,
    failed_at         TEXT,
    paid_at           TEXT,
    updated_at        TEXT NOT NULL,
    UNIQUE (organization_id, period)
);
CREATE INDEX billing_invoices_org ON billing_invoices (organization_id, issued_at);
CREATE INDEX billing_invoices_ref ON billing_invoices (provider, provider_ref);

CREATE TABLE billing_webhook_events (
    provider    TEXT NOT NULL,
    event_id    TEXT NOT NULL,
    received_at TEXT NOT NULL,
    PRIMARY KEY (provider, event_id)
);
