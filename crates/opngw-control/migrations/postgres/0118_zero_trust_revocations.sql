-- PostgreSQL mirror of sqlite/0118_zero_trust_revocations.sql (ADR-0150).
-- People whose Zero Trust sessions at the gateways end before they expire (ADR-0112): disabled,
-- deleted, deprovisioned, or all sessions ended. Gateways reject sessions and tokens of `user_id`
-- issued at or before `revoked_at` (Unix seconds); rows older than a day are no longer distributed.
-- No reference to realm_users: the row must outlive a deleted person.
CREATE TABLE realm_revocations (
    realm_id   TEXT COLLATE "C" NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    user_id    TEXT COLLATE "C" NOT NULL,
    revoked_at BIGINT NOT NULL,
    PRIMARY KEY (realm_id, user_id)
);
