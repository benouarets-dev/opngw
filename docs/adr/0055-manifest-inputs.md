# ADR-0055: Generated secrets and asked inputs in `opngw.yaml`

- **Status:** accepted
- **Date:** 2026-12-01
- **Context:** M18; extends ADR-0052 (manifest) and ADR-0054 (deployments, secrets)

## Context

Deploying an application suite by hand means inventing database passwords, session keys and
connection strings, and knowing which settings the application needs. For a one-click deployment
the repository has to say this itself: what opngw can create, what it computes, and what it has to
ask for.

## Decision

- **Top-level `secrets`** (format version 1, optional) declares the application's secrets by name:
  - `generate: password | hex | base64` with `length` (16–128; characters for passwords, bytes
    otherwise; default 32): opngw generates the value once per environment when a deployment
    starts and keeps it (audit `application.secret.generate`, no value);
  - `value: "…${name}…"`: a template over other secrets and variables, computed at every
    deployment and stored like any secret when it changed (audit `application.secret.compute`), so
    a connection string follows a generated password;
  - neither: an input that has to be provided (console or `opngw app secret set`), with an optional
    `description` shown when asked.
  Components reference secrets by name as before; a referenced but undeclared name is an input.
  Templates may only use declared names and must not refer to themselves through others.
- **Top-level `variables`** declares non-secret settings with `description` and `default`;
  component and override `env` values use them as `${NAME}`. Values are set per environment
  (`PUT …/variables/{environment}/{name}`, readable like the manifest, audit
  `application.variable.set`); without a value the default applies, without both the variable is
  missing. `$${` writes a literal `${`. Built-in values need no declaration:
  `${OPNGW_IDENTITY_AUDIENCE}` (the component's pool, the `aud` of the identity header the gateway
  signs for it), `${OPNGW_APPLICATION}`, `${OPNGW_ENVIRONMENT}`, `${OPNGW_COMPONENT}`.
- **Before every deployment** the control plane resolves the environment: missing inputs are
  refused with `422 missing_inputs` listing each one; generated secrets are created, templates
  recomputed. `GET …/inputs?environment=` lists declared and referenced secrets with their source
  and whether they are set, the variables with default and value, and what is missing — the
  console turns that into one form before the first deployment.

## Consequences

- A repository like Manduo's declares its database password, keys and `DATABASE_URL` and asks only
  for what a person must decide (domain, SMTP account).
- Changing a generated secret means setting it explicitly; opngw never regenerates a value that
  exists.
