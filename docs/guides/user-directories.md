# User directories and sign-in pages

People of your applications sign in on a domain of your own, and applications get tokens with OpenID
Connect (ADR-0048). Gateways check these tokens without further setup.

## Operator: switch it on

```toml
# control.toml; needs [pki]
[login]
address = "127.0.0.1:8082"          # sign-in API, for the sign-in pages only
upstream = ["127.0.0.1:3002"]       # sign-in pages (login/), as gateways reach them
```

Start the sign-in pages (`login/`, image `opngw/login`) with `OPNGW_LOGIN_API_URL`. Neither is public: people
reach the pages through the gateways. Give the pages to gateways on the same host or a private network, or
use TLS (`upstream_tls`).

Mails (invitations, sign-up, regaining access, notices) need a mail server, see `[mail]` in
`deploy/config/control.example.toml`. For development use [Mailpit](https://mailpit.axllent.org), which shows
mails instead of delivering them (`brew install mailpit`, or `deploy/compose/single/compose.dev.yaml`):

```toml
[mail]
host = "127.0.0.1"
port = 1025
security = "none"
from = "no-reply@opngw.local"
```

## Tenant: create a directory

1. Tenant console → Identity → User directories → **New user directory**: name and domain, e.g.
   `id.example.com`. The domain is the issuer of all tokens and cannot be changed.
2. Create the DNS record that is shown, then **Verify**. Point the domain at your gateways.
3. Certificates → Public: request a certificate for the domain.
4. **Applications** → New application. Choose the kind:

   | Kind | Secret | For |
   |---|---|---|
   | Web application | yes | server-side applications (Next.js, Go, …) |
   | Browser application | no | single-page applications |
   | Mobile or desktop app | no | loopback or claimed `https` redirects |
   | Service | yes | `client_credentials`, no people |

5. **People** → Invite person: by mail, or a link that is shown once. Or let people create accounts themselves
   (Settings); they confirm their address by mail.
6. **Look**: name, colors, pictures, texts and legal links, for all applications or for one.
   Application branding overrides the directory branding. A custom application logo uses its own
   dark variant when supplied, or the application logo in both modes. The sign-in surface uses
   the same Kumo colors and typography as the console by default.

## Organizations, roles and permissions

For applications whose customers are organizations (ADR-0050):

1. **Roles** → New role: a name and permissions, e.g. `clerk` with `invoices:read`. Give at least one role
   *May manage the organization*.
2. **Organizations** → New organization, then invite its first person with that role. From there members
   invite each other on their account page.
3. **Applications** → Edit → Organizations: *If the person belongs to one* or *Required*.

Access tokens then contain `org_id`, `roles` and `permissions`. With several organizations people choose;
`organization=<id>` in the authorization request asks for one. Membership and roles are those of the moment a
token is issued or refreshed.

Clients that do not require an organization can send `organization=none` to get a token without one.
This lets a client with optional organizations serve an unbound portal even when its user belongs to another
organization. Discovery advertises the parameter value with `organization_none_supported`.

## Require multi-factor sign-in

In the directory's **Settings**, enable **Require multi-factor sign-in for applications**. A passkey
with user verification or a password followed by an authenticator app code meets the requirement.
People who still use a password alone can set up a factor on their account page and sign in again
to finish the application request. Recovery codes still open the account but cannot issue application
tokens. Once a factor is enrolled, a weaker session cannot change sign-in methods or manage an
organization. For a lost passkey, an administrator can issue a recovery link. A configured
authenticator app still has to be recovered or removed by an administrator.

The policy applies to new authorization codes and to exchanges of existing codes and refresh tokens.
An access token already signed by opngw remains usable until its 10-minute expiry. The policy does
not apply to service clients using client credentials.

## Directory groups

Create and delete groups under **Groups**, then choose a person's groups under **People**.
Group names use lowercase letters, digits and hyphens. A directory can have up to 100 groups
and a person can belong to 25. Deleting a group removes all memberships in that group.

To receive the `groups` claim, add `groups` to the application's allowed scopes and request it
during authorization. The ID token, access token and UserInfo response contain the group's
names. The claim in a newly issued or refreshed token reflects membership at issuance. The
management API exposes `groups` and `users/{user}/groups` under the directory. Account exports
include the person's groups.

## Custom profile attributes

Under **Profile attributes**, define a key and a label for each field. A directory can define up to
32 fields. Each field accepts text (up to 500 characters), an integer, or a Boolean. Edit the values
for each person under **People**. Leaving a value empty removes it. A label can change at any time.
Deleting a field removes its values from every profile in that directory.

Backend applications with `people:read` or `people:manage` use the directory's `attributes` and
`users/{user}/attributes` endpoints. Account exports include the values. OAuth and UserInfo omit
them.

## External OIDC sign-in

1. The operator configures `login.oidc_upstream_hosts` in `control.toml` with the trusted HTTPS
   hostnames for discovery, authorization, token exchange and signing keys. Hostnames match exactly.
   For example, a Google OIDC configuration can use `accounts.google.com`, `oauth2.googleapis.com`
   and `www.googleapis.com`. Localhost directories can use a loopback test provider when
   `allow_localhost` is enabled.
2. Register `https://id.example.com/federation/callback` as a web redirect URI with the provider.
   Enable the authorization code flow with PKCE S256. For a confidential client the provider has to
   support sending the client secret in the token request body (`client_secret_post`).
3. Under **Identity providers**, enter the exact OIDC issuer, client ID and optional client secret.
   The login page shows the provider's configured name.
4. Under **People**, link an existing local account to the confirmed upstream `sub` for that
   provider. For new accounts, automatic registration requires sign-up to be enabled on the
   directory and the provider, and the ID token must explicitly confirm the e-mail address.

Federated accounts keep their local subject, memberships and permissions. An existing e-mail
address never binds an account. A configured local TOTP factor remains required at sign-in, and
upstream claims do not satisfy the directory's local MFA policy on their own. Per-organization
enterprise connections with home-realm discovery are tracked under M20.

## Application: sign people in

Starters for Next.js and Go: [`opngw-auth/assets` in opngw-skills](https://github.com/benouarets-dev/opngw-skills/tree/main/opngw-auth/assets). Any OpenID Connect library works; everything comes from
`https://id.example.com/.well-known/openid-configuration`. PKCE (S256) is required for every application.

- Scopes: `openid`, `profile`, `email`, `offline_access` (refresh token) and the API scopes registered for the
  application.
- The access token is for your APIs behind opngw; send it as `Authorization: Bearer`. It is valid for 10
  minutes. Refresh tokens rotate: store the new one before using it. Applications with a
  secret may use the previous one for 30 more seconds (parallel requests).
- Identify people by `iss` and `sub`, never by e-mail address.
- `prompt=login` and `max_age` ask for a new sign-in, e.g. before something sensitive; check `auth_time`.

Account creation by mail resumes the original authorization request if the person opens the link in the
same browser within the request lifetime (30 minutes). Otherwise they finish creating the account and
arrive at the registered application home or the directory account page. To resume an application
invitation after that, the application must start a fresh authorization request and ask the person to
reopen the application invitation if its original context is unavailable.

## Route: accept the tokens

In a route's access choose the directory by its name, with the scopes to require:

```yaml
access:
  oauth: { directory: customers, scopes: ["orders:read"] }
```

Routes can also require permissions and an organization:

```yaml
access:
  oauth: { directory: customers, permissions: ["invoices:read"], organization: true }
```

The application behind it gets `X-Opngw-Identity` with `sub`, `issuer`, `organization` and `permissions`
(`identity-header.md`). It must still check that the data belongs to `organization`.

## Manage people from the application

Create a management token (console → Settings → API tokens) with `people:read` or `people:manage` for the tenant
and call the management API under `/api/v1/tenants/{tenant}/realms/{realm}`: `users`, `invitations`,
`organizations`, `organizations/{org}/members`, `users/{user}/roles`. Keep the token on the server.

## What people can do themselves

`https://id.example.com/account`: name, address, passkeys, password, authenticator app, recovery codes,
sessions, download of everything stored, deletion of the account. They regain access by mail (*Forgot password or lost passkey?*); an administrator can create the same
link, or remove a lost second factor. Changing how one signs in
needs a sign-in within the last 15 minutes.
