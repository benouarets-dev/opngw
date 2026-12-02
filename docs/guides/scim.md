# Provisioning people with SCIM 2.0

The identity provider of a tenant creates, changes and deactivates console members by itself
(ADR-0046). It complements single sign-on: SSO signs people in, SCIM decides who exists.

## Prerequisites

- The control plane has `public_url` under `[pki]`, reachable by the identity provider with a
  certificate it trusts; a proxy in front forwards `/scim/`.
- The tenant has an identity provider (**Access → Identity → Single sign-on**).
- The domain of the addresses is verified and its home is the tenant (**Settings → Domains**).
- Existing members to be managed are bound to the identity provider ("Enforce").

## Set up

1. Console → tenant → Single sign-on → **New SCIM token**. Copy the token (shown once) and the SCIM URL.
2. Enter both at the identity provider:

   | Provider | Where |
   |---|---|
   | Entra ID | Enterprise application → Provisioning → Automatic; Tenant URL, Secret Token |
   | Okta | Application → Provisioning → SCIM; Base URL, HTTP header authorization |
   | Others | SCIM 2.0 endpoint with bearer token |

3. Map `userName` to the e-mail address people sign in with. `displayName`, `active`, `externalId` and
   `emails` are used as well; other attributes are ignored.
4. Assign people and groups, and map the groups to roles (**Map group**). Use the group's name or its
   external id. Without a mapping new people get the role of the domain.

## What happens

| At the identity provider | In opngw |
|---|---|
| Person assigned | Account, organization member, role by group (or of the domain) |
| Added to or removed from a group | Role changes at once |
| Person disabled or unassigned | Tenant role and sessions end, no sign-in |
| Person enabled again | Role by group (or of the domain) again |
| Person deleted | As disabled; the account stays without access |

## Errors

| Answer | Cause |
|---|---|
| `401` | Token wrong, expired or revoked, or the URL belongs to another tenant |
| `400` "not in a verified domain" | Verify the domain and make this tenant its home |
| `409` "not bound to this identity provider" | The person has an account: bind it in the console |
| `403` "at most …" | Limit reached |

Renew the token before it expires: create a second one, enter it, revoke the first.
