-- PostgreSQL mirror of sqlite/0188_directory_schema_managed.sql (ADR-0150).
-- Roles, groups and custom profile fields a manifest defines in a user directory (ADR-0076
-- addendum "directory schema"): the application and its sign-in resource that manage them.
-- Deleting the application leaves them to people (the resource column stays as a record).
ALTER TABLE realm_roles ADD COLUMN managed_application TEXT COLLATE "C" REFERENCES applications (id) ON DELETE SET NULL;
ALTER TABLE realm_roles ADD COLUMN managed_resource TEXT COLLATE "C";
ALTER TABLE realm_groups ADD COLUMN managed_application TEXT COLLATE "C" REFERENCES applications (id) ON DELETE SET NULL;
ALTER TABLE realm_groups ADD COLUMN managed_resource TEXT COLLATE "C";
ALTER TABLE realm_attributes ADD COLUMN managed_application TEXT COLLATE "C" REFERENCES applications (id) ON DELETE SET NULL;
ALTER TABLE realm_attributes ADD COLUMN managed_resource TEXT COLLATE "C";

CREATE INDEX realm_roles_managed ON realm_roles (managed_application) WHERE managed_application IS NOT NULL;
CREATE INDEX realm_groups_managed ON realm_groups (managed_application) WHERE managed_application IS NOT NULL;
CREATE INDEX realm_attributes_managed ON realm_attributes (managed_application) WHERE managed_application IS NOT NULL;
