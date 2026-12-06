-- PostgreSQL mirror of sqlite/0045_realm_link_requests.sql (ADR-0150).
-- A sign-up link may resume its original, browser-bound authorization request.
ALTER TABLE realm_links ADD COLUMN request_id TEXT COLLATE "C" REFERENCES realm_requests (id) ON DELETE SET NULL;
