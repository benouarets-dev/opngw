# Console single sign-on with SAML 2.0

Works for a tenant (**Access → Identity → Single sign-on**) and for the platform (platform console →
Administrators). Background: ADR-0047.

1. Choose **SAML 2.0**. Register opngw at the identity provider with the entity ID and the assertion consumer
   service URL shown, or with the downloaded metadata.
2. At the identity provider:

   | Setting | Value |
   |---|---|
   | Signature | Response or assertion (or both), RSA-SHA256 or better |
   | Encryption of assertions | off |
   | `NameID` | persistent id or e-mail address, not transient |
   | Attributes | e-mail address, display name, groups |

3. Paste the identity provider's metadata, enter the names of the attributes and save.
4. Bind the members ("Enforce"), or let people of a verified domain in just-in-time (Settings → Domains).
5. Map groups to roles if wanted.

Attribute names are compared exactly. Typical ones:

| Provider | E-mail | Groups |
|---|---|---|
| Entra ID | `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress` | `http://schemas.microsoft.com/ws/2008/06/identity/claims/groups` (object ids) |
| AD FS | as configured in the claim rules | as configured |
| Okta, Keycloak | as configured in the attribute statements or mappers | as configured |

Sign-in starts at opngw; a tile in the identity provider's portal should link to the console's sign-in page.

## Certificate rotation

Paste the new metadata (or add the new certificate next to the old one) before the identity provider switches.

## When a sign-in fails

The browser shows a general message; the control plane's log names the reason (`SSO sign-in rejected`):

| Reason | Do |
|---|---|
| does not match a configured certificate | Paste current metadata |
| uses an algorithm that is not accepted | Switch to SHA-256 and exclusive canonicalization |
| encrypted assertions are not supported | Turn encryption off |
| meant for another service | Entity ID (audience) at the identity provider |
| not confirmed for this request, address and time | Assertion consumer service URL, clocks (NTP) |
| does not name the e-mail address | E-mail attribute, or the address of the account |
