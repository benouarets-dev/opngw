# Plan: one-click hosting (M18, after phases 1–3)

Status: draft, 2026-12-01. Goal: one Ubuntu/Debian server (amd64 or arm64) runs all of opngw after
`install.sh`, and a whole application suite such as Manduo deploys from a GitHub repository (or a
link to a public one) with one click. Secrets opngw can create itself are generated; everything
else the application needs is asked for once. The console is about hosting first.

## Decisions (2026-12-01)

- Manduo lives in a private GitHub repository (`benouarets-dev/manduo`); opngw connects through a
  GitHub App ("Connect GitHub").
- Images are built in a separate BuildKit container on the same server and pushed to an internal
  registry; deployments use the resulting digests.
- The registry is part of the installation, reachable only inside the server's private network,
  with TLS from the opngw CA and credentials generated at install time.
- `install.sh` targets Ubuntu/Debian on amd64 and arm64 and runs everything with Docker Compose.

## Work packages (each one commit)

1. **Manifest inputs** (ADR-0055): top-level `secrets` with `generate` (password, hex, base64),
   `value` templates over other secrets and variables, or a description (asked); top-level
   `variables` (description, default) referenced as `${NAME}` in component variables. The control
   plane generates missing secrets per environment, computes templates at deployment time and
   reports missing inputs; the console asks for them before the first deployment.
2. **Sources and builds** (ADR-0056): an application has a source (Git URL, branch, optional
   subdirectory; GitHub installation or none for public repositories). A build job per component
   with a build section runs on a runner that has a BuildKit endpoint: BuildKit clones the
   repository itself (Git context, token as a build secret), builds the Dockerfile (presets later)
   and pushes to the internal registry; the runner reports the digest and the log. "Deploy" = build
   every built component, then deploy with the digests.
3. **Internal registry and BuildKit in the installation**: `registry` (distribution) and
   `buildkitd` services, TLS and credentials from the installer, runner configured to pull and
   build with them.
4. **`install.sh` all-in-one**: control plane, consoles, sign-in pages, gateway, runner, registry
   and BuildKit on one host; bootstrap setup keys for gateway and runner so nothing has to be
   joined by hand; output: URLs and the one-time setup token. More nodes join later with setup keys.
5. **Connect GitHub** (ADR-0057): GitHub App created from the console (manifest flow), installation
   per organization or account, repository picker, installation tokens for builds, push webhooks
   for automatic deployments of the default branch. Public repositories deploy from a link
   (`/deploy?repository=https://github.com/…`).
6. **Console for hosting** (in the spirit of Coolify, Dokploy and Cloudflare Workers): applications
   first (cards with status, domains, last deployment), "New application → Import Git repository",
   application tabs (Overview, Deployments, Logs, Variables & secrets, Domains, Settings); APIs and
   routes move under Hosting, and routes and APIs from applications are listed there as managed.
7. **Logs**: build logs and recent container logs in the console.
8. **Manduo**: Dockerfiles (Go image for serve/worker/migrate, Next.js standalone), `opngw.yaml` with
   generated secrets and asked inputs, repository on GitHub; then a real one-click deployment on a
   fresh server.
