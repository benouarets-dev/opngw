-- PostgreSQL mirror of sqlite/0048_realm_attributes.sql (ADR-0150).
-- The value check uses jsonb where SQLite uses json_type/json_extract; like SQLite's json_type,
-- the cast raises an error for malformed JSON. 'integer' accepts JSON numbers without fraction
-- or exponent (SQLite's json_type 'integer').
CREATE TABLE realm_attributes (
    realm_id TEXT COLLATE "C" NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    key      TEXT COLLATE "C" NOT NULL,
    label    TEXT COLLATE "C" NOT NULL,
    kind     TEXT COLLATE "C" NOT NULL CHECK (kind IN ('text', 'integer', 'boolean')),
    PRIMARY KEY (realm_id, key),
    UNIQUE (realm_id, key, kind)
);

CREATE TABLE realm_user_attributes (
    realm_id TEXT COLLATE "C" NOT NULL,
    user_id  TEXT COLLATE "C" NOT NULL,
    key      TEXT COLLATE "C" NOT NULL,
    kind     TEXT COLLATE "C" NOT NULL,
    value    TEXT COLLATE "C" NOT NULL CHECK (
        CASE kind
            WHEN 'text' THEN jsonb_typeof(value::jsonb) = 'string' AND length(value::jsonb #>> '{}') <= 500
            WHEN 'integer' THEN jsonb_typeof(value::jsonb) = 'number' AND value ~ '^\s*-?[0-9]+\s*$'
            WHEN 'boolean' THEN jsonb_typeof(value::jsonb) = 'boolean'
            ELSE false
        END
    ),
    PRIMARY KEY (realm_id, user_id, key),
    FOREIGN KEY (realm_id, user_id) REFERENCES realm_users (realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, key, kind) REFERENCES realm_attributes (realm_id, key, kind) ON DELETE CASCADE
);

CREATE INDEX realm_user_attributes_definition ON realm_user_attributes (realm_id, key, kind);
