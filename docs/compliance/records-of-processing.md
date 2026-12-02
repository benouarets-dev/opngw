# Records of processing activities (GDPR Art. 30) – template

The processing activities an opngw installation performs. Fill in the bracketed fields for your
organization. As a processor for customers (tenants), use the same activities for the record
under Art. 30(2).

- **Controller / processor:** [name, address]
- **Representative / data protection officer:** [name, contact]
- **Transfers to third countries:** [none / where and on which basis] – depends on where nodes and
  log export destinations run. Tenants pinned to a data region (ADR-0042) keep their traffic
  records and security events on the gateways of that region.
- **Technical and organizational measures:** see
  [technical-and-organizational-measures.md](technical-and-organizational-measures.md).

## 1. Console accounts

| | |
|---|---|
| Purpose | Administration of the installation and its tenants |
| Data subjects | Administrators and members of organizations and tenants |
| Data | E-mail address, display name, roles, passkey public keys and labels, session times, management token metadata, SSO subject of the identity provider |
| Recipients | Platform administrators; organization and tenant admins see members of their scope |
| Retention | Until the account is erased (Settings → Your data, or a data request); see ADR-0039 |

## 2. Audit log

| | |
|---|---|
| Purpose | Evidence of changes (accountability, security, legal obligations) |
| Data subjects | Acting accounts; accounts that changes refer to |
| Data | Account id, time, action, affected object, state before and after (may contain e-mail addresses of invited people) |
| Recipients | Auditors and admins of the tenant or organization; platform administrators; configured log export destinations |
| Retention | [operator's period, e.g. one year]; erased accounts remain as pseudonymous ids |

## 3. Traffic log

| | |
|---|---|
| Purpose | Operation, troubleshooting and security of the tenant's APIs |
| Data subjects | Clients calling the tenant's APIs |
| Data | Time, request id, route, API version, method, status, duration, API key id or OAuth client id, client network (/24 or /48), target address – no path, query, headers or bodies |
| Recipients | Members of the tenant; configured log export destinations |
| Retention | 14 days by default, 1–90 days per tenant (ADR-0038) |

## 4. Security events

| | |
|---|---|
| Purpose | Detection and defense of attacks |
| Data subjects | Clients whose requests matched a firewall or managed rule |
| Data | Time, request id, route, method, rule, action, matched location – no address, no content |
| Recipients | Members of the tenant; configured log export destinations |
| Retention | 90 days by default, 1–365 days per tenant (ADR-0038) |

## 5. Usage statistics and quotas

| | |
|---|---|
| Purpose | Planning the retirement of API versions; enforcing quotas |
| Data subjects | Holders of API keys and OAuth clients |
| Data | Requests per API version, credential id and day; quota counters per credential |
| Recipients | Members of the tenant |
| Retention | Usage 90 days by default (30–400 per tenant); quota counters 62 days after their last update |

## 6. Gateway access log (local)

| | |
|---|---|
| Purpose | Operation of the gateways |
| Data | As the traffic log, written to the gateway's standard output |
| Recipients | Whoever collects the host's logs |
| Retention | [operator's log rotation] |

## 7. User directories

| | |
|---|---|
| Purpose | Accounts, sign-in and organizations of the tenant's applications (the tenant is the controller) |
| Data subjects | People using these applications |
| Data | E-mail address, name, password hash (Argon2id), passkey public keys and labels, sealed second-factor secret, hashes of recovery codes, session times and sign-in method, organizations and roles |
| Recipients | Tenant admins and applications of the directory; members who manage an organization see its members; the mail server configured by the operator |
| Retention | Until the account is deleted, by an administrator or the person (account page); sessions and links until they expire; see ADR-0051 |
