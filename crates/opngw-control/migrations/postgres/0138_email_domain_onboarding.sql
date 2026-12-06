-- PostgreSQL mirror of sqlite/0138_email_domain_onboarding.sql (ADR-0150).
-- Domain onboarding (ADR-0133): what a tenant asked for when it onboarded a domain in one flow.
-- `onboarding` is JSON (`purpose`: sending, routing or both; the routing subdomain and whether
-- another provider's MX may be taken over); NULL for domains added without the flow. The DNS
-- mode and provider stay in `dns_mode` and `dns_provider_id` (ADR-0108 §13).
ALTER TABLE email_domains ADD COLUMN onboarding TEXT COLLATE "C";
