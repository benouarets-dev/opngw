# ADR-0051: People of user directories – API for applications, export and deletion

- **Status:** accepted
- **Date:** 2026-11-24
- **Context:** PLAN §5.11, M17; extends ADR-0034, ADR-0039 and ADR-0048

## Context

Applications need to manage their people and organizations from the backend, e.g. create an organization when
a customer signs a contract. People have rights to their data (GDPR Art. 15, 17, 20).

## Decision

- **Applications use the management API with a scoped token** (ADR-0034), no second API: new scopes
  `people:read` (people, organizations, invitations) and `people:manage` (invite, change, disable, delete, sign
  out, organizations, members, roles of people, export). Such a token reaches nothing else of the tenant.
- **Not for tokens:** links and removals that take over an account (`recovery`, `totp`), defining roles, deleting
  a directory. These need a tenant admin.
- New permissions `PeopleRead` and `PeopleManage` belong to the tenant admin role, as before; editors configure
  directories and applications without seeing people.
- **Export** as JSON for administrators and for people themselves (account page): account, roles,
  organizations, passkeys, sessions; never hashes or secrets.
- **Deletion** by administrators and by people themselves (recent sign-in, address repeated). It removes
  everything; a person who alone manages an organization with other members hands it over first. A mail
  confirms it.
- **The audit log cannot be erased**, so it holds ids and masked addresses (`a…@example.com`) only.

## Consequences

- A token belongs to the tenant admin who created it and ends with their rights; a machine identity for
  applications with mTLS stays possible (PLAN §5.11).
- Applications must delete their own copies; they learn about a deletion through their API or when a refresh
  fails.
