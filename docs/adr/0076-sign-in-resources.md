# ADR-0076: Sign-in as a resource of the application manifest

- **Status:** accepted
- **Date:** 2026-12-02
- **Context:** an application that signs people in through a user directory of the tenant
  (ADR-0048) needed a directory, a registered OpenID Connect client with the right redirect URIs,
  and its issuer, client ID and secret copied into the application's inputs by hand

## Decision

- **`kind: oidc` resource.** `resources.<r>: { kind: oidc, directory, domain, component, redirect,
  scopes }` provides `${<r>-issuer}`, `${<r>-client-id}`, `${<r>-directory-id}` and the secret
  `<r>-client-secret`. Defaults: the directory is named like the application, the component is
  the only one with a route on a host, the redirect path is `/auth/callback`.
- **At every deployment** (`provision::sign_in`): the bound directory, else the tenant's directory
  of that name, else a new one on `domain` (refused with a clear message without it); the bound
  client, else a new web client named like the application whose redirect URIs are
  `https://<host><redirect>` for every route host of the component (wildcard hosts cannot be exact
  redirect URIs), sign-out and home address `https://<host>/`, and the manifest's scopes. Hosts
  and scopes added later are appended to the client; nothing is removed. The secret is stored as
  an application secret when the client is created; a bound client without one gets a new secret.
- **The binding** is kept as variables of the application per environment (`<r>-directory-id`,
  `<r>-client-id`), so it moves with tenant exports. The console (application settings) chooses
  another directory with a new client or an existing web client
  (`PUT …/applications/{id}/sign-in/{environment}/{resource}`); choosing drops the stored secret,
  so the next deployment issues one.
- **Domains the organization owns need no TXT record:** a directory created through the API or a
  deployment counts as verified when the tenant's organization has verified its domain or a
  parent domain.

## Consequences

- An application with sign-in deploys without manual inputs; the route access
  `oauth: { directory: <name> }` refers to the same directory by name.
- Choosing an existing client replaces its secret; other applications using that client need the
  new one (the console says so).
- Directories and clients outlive the application; removing them stays a decision in the console.

## Addendum (2026-12-06): organizations

A client created for a sign-in resource had `organizations: none`, so its tokens never carried
`org_id`. An application that picks its tenant from the organization (Manduo) then refused
everybody until someone changed the client in the console.

- `resources.<r>.organizations: none | optional | required` sets the client's mode (ADR-0050):
  `optional` adds the person's organization when they belong to one, `required` refuses people
  without one. Only `kind: oidc` resources have it.
- A new client gets the manifest's mode, `none` without the key. On every deployment an existing
  client is put back to the mode the manifest names (audited `realm.client_update`); without the key
  it keeps what the console set, so manifests written before this addendum change nothing.
