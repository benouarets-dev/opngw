# ADR-0100: Pull request previews

- **Status:** accepted
- **Date:** 2026-12-04
- **Refs:** PLAN.md §6.9, ADR-0052 (manifest), ADR-0054 (deployments), ADR-0059 and ADR-0084
  (GitHub), ADR-0083 (bindings), ADR-0085 (scale to zero)

## Context

`opngw.yaml` lets one environment take pull request previews (`pull_requests: true`), but nothing
acted on it: the GitHub App only received pushes, and a deployment needed an environment named in
the manifest. Previews need their own containers, network and hostnames, must follow the pull
request's head and must disappear with it, without leaking the base environment's data or
secrets to code nobody reviewed.

## Decision

Every open pull request of a connected repository gets an environment `<base>-pr-<number>`, where
`<base>` is the environment with `pull_requests: true`; it is deployed from the pull request's
head on `opened`, `reopened` and `synchronize` and removed on `closed` (merged or not).

- **Trigger.** The GitHub App asks for `pull_requests: read` and the `pull_request` event. An
  application follows when its source has automatic deployment for the repository and the pull
  request's base branch (the same rule as pushes). Existing apps get the permission and event
  in their GitHub settings. Pull requests from forks are never deployed: their code would run
  with the environment's secrets.
- **Manifest and build.** The preview reads `opngw.yaml` from the head branch and does not
  replace the application's stored manifest. Builds and OpenAPI documents use the head branch.
  `Manifest::environment` resolves `<base>-pr-<n>` to the base environment's settings, so
  overrides, scale to zero and replicas apply as written for the previews environment.
- **Hostnames.** Each route host `a.example.com` is served as `pr-<n>-a.example.com` in the
  preview (wildcard hosts are left out). One wildcard DNS record `*.example.com` covers every
  preview; certificates are requested automatically like for other application hosts.
- **Inputs.** A preview starts with copies of the base environment's asked secrets and variables;
  generated secrets, templates and an own PostgreSQL instance (with its own volume) are its own.
  Buckets, SQLite databases and sign-in resources would be created per pull request and outlive
  it, so an application with one of them gets no previews until database branching (M31).
  ADR-0120 lifts this for SQLite: a preview gets a branch of the base's databases; its addendum
  gives buckets (own bucket, empty or copied) and sign-in resources (own empty user directory, or
  an own client of the base's) to previews, so no resource blocks previews any more.
- **Removal.** Closing the pull request (or `DELETE …/applications/{id}/previews/{number}`)
  supersedes the environment's deployments, removes its workloads from the runners and deletes
  its secrets, variables, replica overrides and preview record (`application_previews`, not part
  of tenant exports). Audit: `application.preview.set`, `application.preview.remove`.
- **View.** `GET …/applications/{id}/environments` lists the manifest's environments and the open
  previews with kind, branch, pull request, URLs, newest and live deployment.

## Alternatives

| Option | Pros | Cons |
|---|---|---|
| Preview hosts under a configured preview domain | one certificate pattern for all apps | an installation setting; links don't look like the app |
| Previews share the base environment's secrets in place | no copies | runner secret lookup is per environment; changes would leak between previews |
| Deploy forks with a separate approval | open-source friendly | needs an approval flow; later |

## Consequences

- Preview volumes of an own PostgreSQL instance are left to the runner's cleanup of removed
  workloads; data services with branching follow in M31. (Both done: ADR-0120 and its addendum,
  where the control plane tells runners which volumes are retired.)
- Status checks and comments on the pull request (the preview URL) need write permissions and
  are a follow-up.
