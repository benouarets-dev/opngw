-- GitHub connections of organizations and persons (ADR-0084): an installation belongs to an
-- organization (every tenant of it can use its repositories) or to one person (usable in the
-- tenants where that person works). Every installation bound to a tenant until now becomes an
-- installation of that tenant's organization.
CREATE TABLE github_installations_new (
    installation_id INTEGER PRIMARY KEY,
    scope           TEXT NOT NULL CHECK (scope IN ('organization', 'user')),
    organization_id TEXT REFERENCES organizations (id) ON DELETE CASCADE,
    user_id         TEXT REFERENCES users (id) ON DELETE CASCADE,
    account         TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    CHECK (
        (scope = 'organization' AND organization_id IS NOT NULL AND user_id IS NULL)
        OR (scope = 'user' AND user_id IS NOT NULL AND organization_id IS NULL)
    )
);
INSERT INTO github_installations_new
    (installation_id, scope, organization_id, user_id, account, created_at)
SELECT i.installation_id, 'organization', t.organization_id, NULL, i.account, i.created_at
FROM github_installations i
JOIN tenants t ON t.id = i.tenant_id;
DROP TABLE github_installations;
ALTER TABLE github_installations_new RENAME TO github_installations;
CREATE INDEX github_installations_organization ON github_installations (organization_id);
CREATE INDEX github_installations_user ON github_installations (user_id);

-- Whenever an installation goes (unbound, uninstalled on GitHub, its organization or person
-- deleted), the sources read through it stop building from it and stop deploying on push.
CREATE TRIGGER github_installations_detach_sources
AFTER DELETE ON github_installations
BEGIN
    UPDATE application_sources SET installation_id = NULL, auto_deploy = 0
    WHERE installation_id = OLD.installation_id;
END;
