-- PostgreSQL mirror of sqlite/0120_github_oidc.sql (ADR-0150).
-- Deploys from GitHub Actions without stored secrets (ADR-0113): trust rules of an application,
-- the short-lived deploy tokens exchanged for GitHub's OIDC ID tokens, and the IDs of the ID
-- tokens already exchanged (replay protection).
CREATE TABLE github_deploy_trusts (
    id             TEXT COLLATE "C" PRIMARY KEY,
    tenant_id      TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    application_id TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    -- `owner/name`, lower case.
    repository     TEXT COLLATE "C" NOT NULL,
    -- Pattern of the `sub` claim, e.g. `repo:acme/shop:ref:refs/heads/main`.
    subject        TEXT COLLATE "C" NOT NULL,
    -- JSON array of environment names a push token may deploy; empty: every one but previews.
    environments   TEXT COLLATE "C" NOT NULL DEFAULT '[]',
    -- Pinned at the first exchange: GitHub's ids of the repository and its owner.
    repository_id  TEXT COLLATE "C",
    owner_id       TEXT COLLATE "C",
    -- The tokens act as this person, limited to the application.
    created_by     TEXT COLLATE "C" NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at     TEXT COLLATE "C" NOT NULL,
    last_used_at   TEXT COLLATE "C",
    UNIQUE (application_id, subject)
);

CREATE TABLE github_deploy_tokens (
    token_hash     BYTEA PRIMARY KEY,
    trust_id       TEXT COLLATE "C" NOT NULL REFERENCES github_deploy_trusts (id) ON DELETE CASCADE,
    tenant_id      TEXT COLLATE "C" NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    application_id TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    -- Pull request number of a preview token; NULL for a deploy token.
    preview        BIGINT,
    -- The checked claims (repository, ref, sha, run, workflow, actor).
    claims         TEXT COLLATE "C" NOT NULL,
    expires_at     TEXT COLLATE "C" NOT NULL,
    created_at     TEXT COLLATE "C" NOT NULL
);
CREATE INDEX github_deploy_tokens_expiry ON github_deploy_tokens (expires_at);

CREATE TABLE github_oidc_jtis (
    jti        TEXT COLLATE "C" PRIMARY KEY,
    expires_at TEXT COLLATE "C" NOT NULL
);
