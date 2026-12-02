CREATE TABLE realm_attributes (
    realm_id TEXT NOT NULL REFERENCES realms (id) ON DELETE CASCADE,
    key      TEXT NOT NULL,
    label    TEXT NOT NULL,
    kind     TEXT NOT NULL CHECK (kind IN ('text', 'integer', 'boolean')),
    PRIMARY KEY (realm_id, key),
    UNIQUE (realm_id, key, kind)
);

CREATE TABLE realm_user_attributes (
    realm_id TEXT NOT NULL,
    user_id  TEXT NOT NULL,
    key      TEXT NOT NULL,
    kind     TEXT NOT NULL,
    value    TEXT NOT NULL CHECK (
        CASE kind
            WHEN 'text' THEN json_type(value) = 'text' AND length(json_extract(value, '$')) <= 500
            WHEN 'integer' THEN json_type(value) = 'integer'
            WHEN 'boolean' THEN json_type(value) IN ('true', 'false')
            ELSE 0
        END
    ),
    PRIMARY KEY (realm_id, user_id, key),
    FOREIGN KEY (realm_id, user_id) REFERENCES realm_users (realm_id, id) ON DELETE CASCADE,
    FOREIGN KEY (realm_id, key, kind) REFERENCES realm_attributes (realm_id, key, kind) ON DELETE CASCADE
);

CREATE INDEX realm_user_attributes_definition ON realm_user_attributes (realm_id, key, kind);
