-- In-dashboard updates (ADR-0079): the release channel the platform console offers updates from.
-- One row at most; without it the channel is `final`.
CREATE TABLE platform_updates (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    channel TEXT NOT NULL CHECK (channel IN ('final', 'beta'))
);
