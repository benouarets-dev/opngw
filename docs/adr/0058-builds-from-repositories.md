# ADR-0058: Builds from the application's repository

- **Status:** accepted
- **Date:** 2026-12-01
- **Context:** M18 one-click hosting; builds on ADR-0054 (deployments) and ADR-0057 (registry and
  BuildKit on the host)

## Context

Deployments so far needed images built elsewhere. For a one-click deployment opngw has to read the
manifest from a repository and build the components itself, including private repositories,
without the token ending up anywhere but in the clone.

## Decision

- **Source per application** (`application_sources`): HTTPS repository URL (no credentials in the
  URL), branch, directory of `opngw.yaml`, and an optional access token sealed with the vault
  (`application-source:<app>`), write-only (`PUT/GET/DELETE …/source`, `has_token` only).
- **Import**: `POST …/applications/import` reads `opngw.yaml` from a GitHub repository through the
  contents API (with the token for private ones), creates the application and connects the
  source. Other Git hosts: create from the manifest and connect the repository.
- **Builds instead of images:** a deployment for components built from source without an image in
  the request becomes `building` when a source is connected and `[hosting]` is configured
  (otherwise `422` as before). One build per component (`application_builds`): Git context
  `<repository>#<branch>:<path>/<build.context>`, the component's Dockerfile and build arguments,
  image `<build_registry>/<tenant>/<app>/<component>:<deployment>`. Presets without a Dockerfile
  are refused for now.
- **Runner API**: `Builds` streams queued builds of the runner (re-queued when the stream is
  opened again, because a restarted runner lost them), with the opened token; `BuildResult`
  reports digest or error and the end of the log (64 KiB). The runner runs `buildctl` against
  BuildKit (mTLS); BuildKit clones the repository itself and receives the token only as the
  build secret `GIT_AUTH_TOKEN.<host>`, so it never lands in a file, an argument or an image.
- **Driver**: when every build succeeded, the images become `<pull_registry>/<path>@<digest>`,
  the environment is prepared (secrets, variables) and the workloads are built; the deployment
  continues as `pending`. A failed build, or builds that take over an hour, fail the deployment;
  the live version stays.

## Consequences

- One click in the console (or `opngw app import` + `opngw app deploy`) builds and deploys a
  repository whose components have Dockerfiles.
- "Connect GitHub" (a GitHub App instead of tokens) and push-triggered deployments build on the
  same source and build model.
