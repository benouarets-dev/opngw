-- PostgreSQL mirror of sqlite/0096_workflow_bindings.sql (ADR-0150).
-- Workflows started from code (ADR-0091): environment_bindings takes the kind `workflow`, whose
-- target is the workflow component and whose address is the control plane's bindings API as the
-- gateways reach it; instances get the id code gives them (`name`, unique per workflow and
-- environment; the engine's UUID otherwise) and can be paused.
-- SQLite rebuilds the table; here the kind check is replaced in place.
ALTER TABLE environment_bindings DROP CONSTRAINT environment_bindings_kind_check;
ALTER TABLE environment_bindings ADD CONSTRAINT environment_bindings_kind_check
    CHECK (kind IN ('bucket', 'sqlite', 'postgres', 'service', 'kv', 'queue', 'workflow'));

ALTER TABLE workflow_instances ADD COLUMN name TEXT COLLATE "C";
UPDATE workflow_instances SET name = id;
CREATE UNIQUE INDEX workflow_instances_name
    ON workflow_instances (application_id, environment, workflow, name);
-- Set while the instance is paused: the engine does not call it.
ALTER TABLE workflow_instances ADD COLUMN paused_at TEXT COLLATE "C";
