-- realm_providers.sign_up was declared BOOLEAN, the only column of the store that is not TEXT,
-- INTEGER, REAL or BLOB; the Any driver (ADR-0150) cannot read that SQLite type. Flags are 0/1
-- INTEGER like everywhere else. Done without a table rebuild, which would cascade-delete the
-- federated identities.
ALTER TABLE realm_providers ADD COLUMN sign_up_flag INTEGER NOT NULL DEFAULT 0 CHECK (sign_up_flag IN (0, 1));
UPDATE realm_providers SET sign_up_flag = CASE WHEN sign_up THEN 1 ELSE 0 END;
ALTER TABLE realm_providers DROP COLUMN sign_up;
ALTER TABLE realm_providers RENAME COLUMN sign_up_flag TO sign_up;
