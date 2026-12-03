-- Pull request previews (ADR-0100): one environment `<base>-pr-<number>` per open pull request of
-- a connected repository; the row goes when the pull request closes.
CREATE TABLE application_previews (
    application_id TEXT NOT NULL REFERENCES applications (id) ON DELETE CASCADE,
    number         INTEGER NOT NULL CHECK (number > 0),
    environment    TEXT NOT NULL,
    branch         TEXT NOT NULL,
    sha            TEXT NOT NULL,
    title          TEXT NOT NULL,
    url            TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    PRIMARY KEY (application_id, number)
);
