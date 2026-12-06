-- PostgreSQL mirror of sqlite/0101_application_previews.sql (ADR-0150).
-- Pull request previews (ADR-0100): one environment `<base>-pr-<number>` per open pull request of
-- a connected repository; the row goes when the pull request closes.
CREATE TABLE application_previews (
    application_id TEXT COLLATE "C" NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    number         BIGINT NOT NULL CHECK (number > 0),
    environment    TEXT COLLATE "C" NOT NULL,
    branch         TEXT COLLATE "C" NOT NULL,
    sha            TEXT COLLATE "C" NOT NULL,
    title          TEXT COLLATE "C" NOT NULL,
    url            TEXT COLLATE "C" NOT NULL,
    created_at     TEXT COLLATE "C" NOT NULL,
    updated_at     TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (application_id, number)
);
