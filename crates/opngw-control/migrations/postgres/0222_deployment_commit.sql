-- PostgreSQL mirror of sqlite/0222_deployment_commit.sql (ADR-0150).
-- The commit a deployment was built and configured from (ADR-0054 addendum 2026-12-08): resolved
-- once when the deployment starts; manifest, OpenAPI documents and builds all read it. Empty for
-- deployments without a connected repository and for those made before.
ALTER TABLE application_deployments ADD COLUMN commit_sha TEXT COLLATE "C";
