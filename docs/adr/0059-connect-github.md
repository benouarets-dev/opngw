# ADR-0059: Connect GitHub

- **Status:** accepted; superseded in part by [ADR-0084](0084-github-connections-of-organizations-and-persons.md)
  (installations belong to organizations or persons, the app to a GitHub organization)
- **Date:** 2026-12-01
- **Context:** M18 one-click hosting; builds on ADR-0058 (builds from repositories)

## Context

Tokens pasted per application are long-lived, hard to rotate and do not notice pushes. A
one-click deployment of a private repository needs opngw to read it with short-lived credentials,
list what a tenant may deploy, and react to pushes.

## Decision

- **One GitHub App per installation**, created by a platform administrator with GitHub's
  manifest flow: the platform console posts opngw's manifest (read access to contents and
  metadata, `push` events, webhook on `<tenant console>/api/github/webhook`, setup page
  `<tenant console>/github/setup`, OAuth during installation, public so any account can install
  it) to GitHub; the returned code is exchanged for app id, slug, client id/secret, private key
  and webhook secret, which are sealed with the vault (`github-app:*`). Audit `github.app.create`
  / `.delete`.
- **Installations per tenant:** the tenant console links to the app's installation page with the
  tenant as `state`. GitHub returns installation id and an OAuth code; because the session cookie
  is `SameSite=Strict`, the return lands on a same-site page where the person confirms. The
  control plane exchanges the code for a user token and binds the installation only if GitHub
  lists it among the person's installations (an installation id alone could be guessed); one
  installation belongs to one tenant. Audit `github.installation.bind` / `.unbind`.
- **Short-lived tokens:** the control plane signs an `RS256` JWT with the app key and exchanges it
  for an installation token (one hour) whenever it reads a manifest, lists repositories or hands
  out a build. Sources store the installation instead of a token.
- **Pushes:** the webhook (proxied unchanged by the tenant console, since the management API is
  not public) is accepted only with a valid `X-Hub-Signature-256`. A push to the branch of a
  source with automatic deployment deploys the environment that follows that branch, else the
  default environment; the deployment has no person as creator and records the delivery id. An
  `installation` `deleted` event unbinds the installation and turns automatic deployment off.
- **One-click link:** `<tenant console>/deploy?repository=…[&branch=…&path=…]` opens a prefilled
  import (with the connected installation when it can read the repository), after which the
  application page asks for missing inputs and deploys.

## Consequences

- Nothing long-lived from GitHub is stored per application; revoking the app or an installation
  on GitHub cuts access at once.
- Pull-request previews (environments with `pull_requests: true`) can build on the same webhook
  (`pull_request` events) later.
