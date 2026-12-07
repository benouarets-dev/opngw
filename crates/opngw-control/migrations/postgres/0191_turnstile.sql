-- PostgreSQL mirror of sqlite/0191_turnstile.sql (ADR-0150).
-- Turnstile-like challenges (ADR-0160). A widget of a tenant: Cloudflare's fields, the secret sealed
-- ("turnstile-secret:<sitekey>") and its SHA-256 for siteverify, the previous secret's hash until
-- `previous_until` after a rotation, and the sealed key ("turnstile-key:<sitekey>") that signs the
-- widget's challenges and tokens. `difficulty` is the proof of work's leading zero bits.
CREATE TABLE turnstile_widgets (
    sitekey         TEXT COLLATE "C" PRIMARY KEY,
    tenant_id       TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name            TEXT COLLATE "C" NOT NULL,
    domains         TEXT COLLATE "C" NOT NULL DEFAULT '[]',
    mode            TEXT COLLATE "C" NOT NULL,
    difficulty      BIGINT NOT NULL DEFAULT 16,
    options         TEXT COLLATE "C" NOT NULL DEFAULT '{}',
    secret_hash     TEXT COLLATE "C" NOT NULL UNIQUE,
    sealed_secret   BYTEA NOT NULL,
    previous_hash   TEXT COLLATE "C",
    previous_until  TEXT COLLATE "C",
    sealed_key      BYTEA NOT NULL,
    created_at      TEXT COLLATE "C" NOT NULL,
    modified_at     TEXT COLLATE "C" NOT NULL
);
CREATE INDEX turnstile_widgets_tenant ON turnstile_widgets (tenant_id, created_at);
CREATE INDEX turnstile_widgets_previous ON turnstile_widgets (previous_hash);

-- Solved challenges and verified tokens until they expire (ADR-0160 §3–§4): one token per
-- challenge, one verification per token; `idempotency_key` and `answer` repeat a verification.
CREATE TABLE turnstile_spent (
    id              TEXT COLLATE "C" PRIMARY KEY,
    sitekey         TEXT COLLATE "C" NOT NULL,
    idempotency_key TEXT COLLATE "C",
    answer          TEXT COLLATE "C",
    expires_at      TEXT COLLATE "C" NOT NULL
);
CREATE INDEX turnstile_spent_expiry ON turnstile_spent (expires_at);
