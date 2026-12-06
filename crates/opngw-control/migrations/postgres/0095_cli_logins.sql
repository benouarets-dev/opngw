-- PostgreSQL mirror of sqlite/0095_cli_logins.sql (ADR-0150).
-- Browser logins of the command line tool (ADR-0089): a login approved in the console for
-- `opngw login` also reaches the management API as its owner; registry logins (docker, `opngw
-- registry login`) and logins made with a management token keep reaching only the registry.
ALTER TABLE registry_logins ADD COLUMN api BIGINT NOT NULL DEFAULT 0;
