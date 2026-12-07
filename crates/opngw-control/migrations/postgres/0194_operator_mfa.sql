-- PostgreSQL mirror of sqlite/0194_operator_mfa.sql (ADR-0150).
-- Operator MFA through the mobile apps, native push and pairing (ADR-0163).
-- App sessions remember the app they belong to and how their device is reached: `push_provider`
-- (`apns` device token, `relay` token of apn.opngw.com, legacy `expo`), the APNs environment and
-- the bundle id (the APNs topic).
ALTER TABLE app_logins ADD COLUMN client TEXT COLLATE "C" NOT NULL DEFAULT 'app' CHECK (client IN ('app', 'authenticator'));
ALTER TABLE app_logins ADD COLUMN push_provider TEXT COLLATE "C" CHECK (push_provider IN ('apns', 'relay', 'expo'));
ALTER TABLE app_logins ADD COLUMN push_environment TEXT COLLATE "C" CHECK (push_environment IN ('sandbox', 'production'));
ALTER TABLE app_logins ADD COLUMN push_bundle_id TEXT COLLATE "C";

-- The MFA state of a browser session: NULL is complete, `challenge` waits for the app's approval,
-- `enroll` may only connect an app, `denied` may only sign out.
ALTER TABLE sessions ADD COLUMN mfa TEXT COLLATE "C" CHECK (mfa IN ('challenge', 'enroll', 'denied'));

-- One-time pairing codes behind the console's QR codes (SHA-256 of the code), 5 minutes, once.
CREATE TABLE app_pairings (
    code_hash  BYTEA PRIMARY KEY,
    user_id    TEXT COLLATE "C" NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    client     TEXT COLLATE "C" NOT NULL CHECK (client IN ('app', 'authenticator')),
    created_at TEXT COLLATE "C" NOT NULL,
    expires_at TEXT COLLATE "C" NOT NULL
);
CREATE INDEX app_pairings_user ON app_pairings (user_id, client);

-- Notification contents per app session; the push itself is content-free and the app fetches them.
CREATE TABLE app_notifications (
    id           TEXT COLLATE "C" PRIMARY KEY,
    app_login_id TEXT COLLATE "C" NOT NULL REFERENCES app_logins (id) ON DELETE CASCADE,
    category     TEXT COLLATE "C" NOT NULL,
    title        TEXT COLLATE "C" NOT NULL,
    body         TEXT COLLATE "C" NOT NULL,
    data         TEXT COLLATE "C" NOT NULL DEFAULT '{}',
    created_at   TEXT COLLATE "C" NOT NULL
);
CREATE INDEX app_notifications_login ON app_notifications (app_login_id, created_at);
CREATE INDEX app_notifications_created ON app_notifications (created_at);

-- Sign-in requests answered in the app: the browser session waiting for them (SHA-256 of its
-- token), the number the browser shows and the three the app offers.
CREATE TABLE mfa_challenges (
    id           TEXT COLLATE "C" PRIMARY KEY,
    user_id      TEXT COLLATE "C" NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    session_hash BYTEA NOT NULL,
    surface      TEXT COLLATE "C" NOT NULL CHECK (surface IN ('tenant', 'platform')),
    number       BIGINT NOT NULL,
    numbers      TEXT COLLATE "C" NOT NULL,
    status       TEXT COLLATE "C" NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'expired')),
    browser      TEXT COLLATE "C",
    os           TEXT COLLATE "C",
    ip           TEXT COLLATE "C",
    location     TEXT COLLATE "C",
    created_at   TEXT COLLATE "C" NOT NULL,
    expires_at   TEXT COLLATE "C" NOT NULL,
    answered_at  TEXT COLLATE "C",
    answered_by  TEXT COLLATE "C"
);
CREATE INDEX mfa_challenges_user ON mfa_challenges (user_id, created_at);
CREATE INDEX mfa_challenges_session ON mfa_challenges (session_hash);
