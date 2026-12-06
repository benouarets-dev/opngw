-- PostgreSQL mirror of sqlite/0131_workflow_calls.sql (ADR-0150).
-- Calls of a workflow instance (ADR-0087 addendum "Limits the engine enforces"): the engine counts
-- every call it makes of an instance and ends the instance `errored` (`invocation_limit`) once it
-- was called 10,000 times, so a component that never stops answering can never call itself in an
-- endless loop. Restart and retry start the count again.
ALTER TABLE workflow_instances ADD COLUMN calls BIGINT NOT NULL DEFAULT 0;
