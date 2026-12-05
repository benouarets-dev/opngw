-- The one-time setup token of an installation without users: only its SHA-256 is
-- stored, so the token survives restarts (automatic updates restart opngw-control) without the
-- plaintext ever being at rest. At most one row; the setup deletes it with the first user, and
-- `opngw-control setup-token --rotate` replaces it.
CREATE TABLE setup_token (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    token_hash BLOB NOT NULL,
    created_at TEXT NOT NULL
);
