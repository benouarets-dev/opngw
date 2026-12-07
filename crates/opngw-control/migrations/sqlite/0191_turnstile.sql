-- Turnstile-like challenges (ADR-0160). A widget of a tenant: Cloudflare's fields, the secret sealed
-- ("turnstile-secret:<sitekey>") and its SHA-256 for siteverify, the previous secret's hash until
-- `previous_until` after a rotation, and the sealed key ("turnstile-key:<sitekey>") that signs the
-- widget's challenges and tokens. `difficulty` is the proof of work's leading zero bits.
CREATE TABLE turnstile_widgets (
    sitekey         TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    domains         TEXT NOT NULL DEFAULT '[]',
    mode            TEXT NOT NULL,
    difficulty      INTEGER NOT NULL DEFAULT 16,
    options         TEXT NOT NULL DEFAULT '{}',
    secret_hash     TEXT NOT NULL UNIQUE,
    sealed_secret   BLOB NOT NULL,
    previous_hash   TEXT,
    previous_until  TEXT,
    sealed_key      BLOB NOT NULL,
    created_at      TEXT NOT NULL,
    modified_at     TEXT NOT NULL
);
CREATE INDEX turnstile_widgets_tenant ON turnstile_widgets (tenant_id, created_at);
CREATE INDEX turnstile_widgets_previous ON turnstile_widgets (previous_hash);

-- Solved challenges and verified tokens until they expire (ADR-0160 §3–§4): one token per
-- challenge, one verification per token; `idempotency_key` and `answer` repeat a verification.
CREATE TABLE turnstile_spent (
    id              TEXT PRIMARY KEY,
    sitekey         TEXT NOT NULL,
    idempotency_key TEXT,
    answer          TEXT,
    expires_at      TEXT NOT NULL
);
CREATE INDEX turnstile_spent_expiry ON turnstile_spent (expires_at);
