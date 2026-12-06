-- PostgreSQL mirror of sqlite/0089_github_scopes.sql (ADR-0150).
-- GitHub connections of organizations and persons (ADR-0084): an installation belongs to an
-- organization (every tenant of it can use its repositories) or to one person (usable in the
-- tenants where that person works). Every installation bound to a tenant until now becomes an
-- installation of that tenant's organization.
-- SQLite rebuilds the table; here the scope columns are added, filled and tenant_id dropped.
ALTER TABLE github_installations
    ADD COLUMN scope           TEXT COLLATE "C",
    ADD COLUMN organization_id TEXT COLLATE "C" REFERENCES organizations (id) ON DELETE CASCADE,
    ADD COLUMN user_id         TEXT COLLATE "C" REFERENCES users (id) ON DELETE CASCADE;
UPDATE github_installations i
SET scope = 'organization', organization_id = t.organization_id
FROM tenants t
WHERE t.id = i.tenant_id;
DELETE FROM github_installations WHERE scope IS NULL;
ALTER TABLE github_installations
    ALTER COLUMN scope SET NOT NULL,
    ADD CONSTRAINT github_installations_scope_check CHECK (scope IN ('organization', 'user')),
    ADD CONSTRAINT github_installations_check CHECK (
        (scope = 'organization' AND organization_id IS NOT NULL AND user_id IS NULL)
        OR (scope = 'user' AND user_id IS NOT NULL AND organization_id IS NULL)
    );
DROP INDEX github_installations_tenant;
ALTER TABLE github_installations DROP COLUMN tenant_id;
CREATE INDEX github_installations_organization ON github_installations (organization_id);
CREATE INDEX github_installations_user ON github_installations (user_id);

-- Whenever an installation goes (unbound, uninstalled on GitHub, its organization or person
-- deleted), the sources read through it stop building from it and stop deploying on push.
CREATE FUNCTION github_installations_detach_sources_fn() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    UPDATE application_sources SET installation_id = NULL, auto_deploy = 0
    WHERE installation_id = OLD.installation_id;
    RETURN NULL;
END;
$$;
CREATE TRIGGER github_installations_detach_sources AFTER DELETE ON github_installations
FOR EACH ROW
EXECUTE FUNCTION github_installations_detach_sources_fn();
