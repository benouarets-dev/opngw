-- Signed audit checkpoints (M8, ADR-0037): the control plane's Ed25519 signature over the sequence
-- number and hash of the newest audit record. The signing key lives outside the database, so
-- rewriting the chain in the database cannot produce matching checkpoints.
CREATE TABLE audit_checkpoints (
    seq         INTEGER PRIMARY KEY,
    hash        BLOB NOT NULL,
    at          TEXT NOT NULL,
    signature   BLOB NOT NULL,
    public_key  TEXT NOT NULL
);
