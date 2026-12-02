-- A sign-up link may resume its original, browser-bound authorization request.
ALTER TABLE realm_links ADD COLUMN request_id TEXT REFERENCES realm_requests (id) ON DELETE SET NULL;
