-- Deploys from GitHub Actions without stored secrets (ADR-0113): trust rules of an application,
-- the short-lived deploy tokens exchanged for GitHub's OIDC ID tokens, and the IDs of the ID
-- tokens already exchanged (replay protection).
CREATE TABLE github_deploy_trusts (
    id             TEXT PRIMARY KEY,
    tenant_id      TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    -- `owner/name`, lower case.
    repository     TEXT NOT NULL,
    -- Pattern of the `sub` claim, e.g. `repo:acme/shop:ref:refs/heads/main`.
    subject        TEXT NOT NULL,
    -- JSON array of environment names a push token may deploy; empty: every one but previews.
    environments   TEXT NOT NULL DEFAULT '[]',
    -- Pinned at the first exchange: GitHub's ids of the repository and its owner.
    repository_id  TEXT,
    owner_id       TEXT,
    -- The tokens act as this person, limited to the application.
    created_by     TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at     TEXT NOT NULL,
    last_used_at   TEXT,
    UNIQUE (application_id, subject)
);

CREATE TABLE github_deploy_tokens (
    token_hash     BLOB PRIMARY KEY,
    trust_id       TEXT NOT NULL REFERENCES github_deploy_trusts (id) ON DELETE CASCADE,
    tenant_id      TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    -- Pull request number of a preview token; NULL for a deploy token.
    preview        INTEGER,
    -- The checked claims (repository, ref, sha, run, workflow, actor).
    claims         TEXT NOT NULL,
    expires_at     TEXT NOT NULL,
    created_at     TEXT NOT NULL
);
CREATE INDEX github_deploy_tokens_expiry ON github_deploy_tokens (expires_at);

CREATE TABLE github_oidc_jtis (
    jti        TEXT PRIMARY KEY,
    expires_at TEXT NOT NULL
);
