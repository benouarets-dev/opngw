-- PostgreSQL mirror of sqlite/0092_service_bindings.sql (ADR-0150).
-- Service bindings between applications of a tenant (ADR-0087): environment_bindings takes the
-- kind `service`, whose target is `<application id>/<environment>/<component>` and whose
-- `workload` is the target component's workload (the gateways forward to its ready instances).
-- SQLite rebuilds the table; here the kind check is replaced and the column added in place.
ALTER TABLE environment_bindings DROP CONSTRAINT environment_bindings_kind_check;
ALTER TABLE environment_bindings ADD CONSTRAINT environment_bindings_kind_check
    CHECK (kind IN ('bucket', 'sqlite', 'postgres', 'service'));
ALTER TABLE environment_bindings ADD COLUMN workload TEXT COLLATE "C";
CREATE INDEX environment_bindings_workload ON environment_bindings (workload);
