-- PostgreSQL mirror of sqlite/0121_email_zones.sql (ADR-0150).
-- Email alongside an existing mail provider (ADR-0108 §1, ADR-0111 §3 addendum).
--
-- A sending domain is chosen as a DNS zone plus an optional subdomain (`mail` of `example.com`);
-- `zone` is that zone (the domain itself for domains added before). `survey` is the last look at
-- the zone's existing mail records (JSON): what another provider owns there and opngw keeps as it
-- is, the DMARC policy that applies, MX hosts of another provider and a free subdomain for routing.
ALTER TABLE email_domains ADD COLUMN zone TEXT COLLATE "C" NOT NULL DEFAULT '';
UPDATE email_domains SET zone = domain;
ALTER TABLE email_domains ADD COLUMN survey TEXT COLLATE "C";

-- Routing receives at the sending domain or at a subdomain of it: `domain` is the name where mail
-- arrives, `subdomain` the labels in front of the sending domain (empty: the domain itself).
-- `takeover_apex` records that the tenant chose a name whose MX records pointed at another
-- provider.
ALTER TABLE email_routing_domains ADD COLUMN subdomain TEXT COLLATE "C" NOT NULL DEFAULT '';
ALTER TABLE email_routing_domains ADD COLUMN takeover_apex BIGINT NOT NULL DEFAULT 0
    CHECK (takeover_apex IN (0, 1));
