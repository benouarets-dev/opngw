-- PostgreSQL mirror of sqlite/0226_runner_workloads.sql (ADR-0150).
-- The kinds of workload each runner's engine runs (RuntimeInfo.workloads, ADR-0169 addendum B2),
-- a JSON list such as ["applications"]. Empty: the runner sent none (an agent from before the
-- field) and runs everything, as the Docker Engine does.
ALTER TABLE runner_runtimes ADD COLUMN workloads TEXT COLLATE "C" NOT NULL DEFAULT '[]';
