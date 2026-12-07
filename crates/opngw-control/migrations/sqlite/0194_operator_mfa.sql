-- Operator MFA through the mobile apps, native push and pairing (ADR-0163).
-- App sessions remember the app they belong to and how their device is reached: `push_provider`
-- (`apns` device token, `relay` token of apn.opngw.com, legacy `expo`), the APNs environment and
-- the bundle id (the APNs topic).
ALTER TABLE app_logins ADD COLUMN client TEXT NOT NULL DEFAULT 'app' CHECK (client IN ('app', 'authenticator'));
ALTER TABLE app_logins ADD COLUMN push_provider TEXT CHECK (push_provider IN ('apns', 'relay', 'expo'));
ALTER TABLE app_logins ADD COLUMN push_environment TEXT CHECK (push_environment IN ('sandbox', 'production'));
ALTER TABLE app_logins ADD COLUMN push_bundle_id TEXT;

-- The MFA state of a browser session: NULL is complete, `challenge` waits for the app's approval,
-- `enroll` may only connect an app, `denied` may only sign out.
ALTER TABLE sessions ADD COLUMN mfa TEXT CHECK (mfa IN ('challenge', 'enroll', 'denied'));

-- One-time pairing codes behind the console's QR codes (SHA-256 of the code), 5 minutes, once.
CREATE TABLE app_pairings (
    code_hash  BLOB PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client     TEXT NOT NULL CHECK (client IN ('app', 'authenticator')),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX app_pairings_user ON app_pairings (user_id, client);

-- Notification contents per app session; the push itself is content-free and the app fetches them.
CREATE TABLE app_notifications (
    id           TEXT PRIMARY KEY,
    app_login_id TEXT NOT NULL REFERENCES app_logins (id) ON DELETE CASCADE,
    category     TEXT NOT NULL,
    title        TEXT NOT NULL,
    body         TEXT NOT NULL,
    data         TEXT NOT NULL DEFAULT '{}',
    created_at   TEXT NOT NULL
);
CREATE INDEX app_notifications_login ON app_notifications (app_login_id, created_at);
CREATE INDEX app_notifications_created ON app_notifications (created_at);

-- Sign-in requests answered in the app: the browser session waiting for them (SHA-256 of its
-- token), the number the browser shows and the three the app offers.
CREATE TABLE mfa_challenges (
    id           TEXT PRIMARY KEY,
    user_id      TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    session_hash BLOB NOT NULL,
    surface      TEXT NOT NULL CHECK (surface IN ('tenant', 'platform')),
    number       INTEGER NOT NULL,
    numbers      TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'expired')),
    browser      TEXT,
    os           TEXT,
    ip           TEXT,
    location     TEXT,
    created_at   TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    answered_at  TEXT,
    answered_by  TEXT
);
CREATE INDEX mfa_challenges_user ON mfa_challenges (user_id, created_at);
CREATE INDEX mfa_challenges_session ON mfa_challenges (session_hash);
