# ADR-0079: In-dashboard updates with release channels

- **Status:** accepted
- **Date:** 2026-12-03
- **Context:** an installation made with `install.sh` (ADR-0057, ADR-0075) is updated by running
  `./install.sh --update` on the server. Operators want to see in the platform console (and later
  in the mobile app, ADR-0078) which version runs, what is new, and update with one action; and
  they want to try prereleases on some installations before a final release.

## Decision

### Releases and channels

- **A tag `vX.Y.Z` is a final release** (as before): a GitHub release, images
  `ghcr.io/benouarets-dev/opngw/<component>:X.Y.Z` and `:latest`.
- **A tag with a prerelease suffix, `vX.Y.Z-beta.N`, is a beta**: `release.yml` (and the fallback
  `scripts/publish.sh`) create it as a GitHub **prerelease** and tag the images `:X.Y.Z-beta.N`
  and `:beta`, never `:latest`. `Cargo.toml` carries the same version (`0.2.0-beta.1`); the
  workflow refuses tags that do not match it or are neither `X.Y.Z` nor `X.Y.Z-<suffix>`.
- **Two channels.** `final` offers the final releases only, `beta` every release including
  prereleases. "Newest" is the highest version in semver order (a release ranks above its
  prereleases; `beta.10` above `beta.2`), not the newest by date. Drafts are never offered.

### Installer

- `install.sh --version <tag>` installs or updates to exactly that release (fetches and checks out
  the tag, pulls its images). `--channel final|beta` sets the channel; it is kept in `.env`
  (`RELEASE_CHANNEL`, default `final`) like every other setting. `--update` without `--version`
  picks the newest release of the stored channel from the GitHub releases API.
- The installer writes `[updates]` into `control.toml` and `OPNGW_INSTALL_DIR` (its own absolute
  path) into `.env`.

### Updater container

- A compose service **`updater`** (image `<registry>/updater`, built from `deploy/updater` in
  `release.yml` and `publish.sh` like the other images: the Docker CLI with the Compose plugin,
  bash, git, curl, openssl, coreutils, jq) carries out updates. It mounts the Docker socket and the
  installation directory **at the host's absolute path** (so the bind mounts of the other
  services resolve when it runs `docker compose`), uses the host network (the installer checks the
  gateway's readiness on `127.0.0.1:9090`), and shares the volume **`updates`** with `control`
  only (`/updates` there, `/var/lib/opngw/updates` in `control`). It owns the volume and gives the
  directory to the control plane's user (65532).
- **Files in the shared directory:**
  - `request.json` (written by the control plane, atomically):
    `{id, version, channel, requested_by, requested_at}`
  - `status.json` (written by the updater): `{id, version, channel, requested_by, requested_at,
    state, started_at, finished_at, message}`, `state` one of `running`, `succeeded`, `failed`
  - `log.txt`: the installer's output of the current job (emptied when a job starts)
- **Loop** (`deploy/updater/updater.sh`): when `request.json` appears, the updater removes it,
  validates version and channel, writes `running`, runs
  `install.sh --update --version v<version> --channel <channel>` with `OPNGW_UPDATER=1` (output to
  `log.txt`, at most an hour), and writes `succeeded` only if the control plane then runs the
  requested version, else `failed` with the reason. One job at a time.
- **It does not end itself mid-update:** with `OPNGW_UPDATER=1` the installer recreates every
  service except `updater`, leaves host-level steps alone (AppArmor profile, `opngw-firewall`
  service: they stay as the last run on the host installed them) and refuses to recreate the
  `opngw` network (that stops everything; run `./install.sh --update` on the host instead). After
  writing the final status, the updater starts a short-lived helper container from its new image
  that runs `docker compose up -d --no-deps updater`, so the recreation survives the old
  container.
- **Interrupted jobs:** on start, a `running` status is settled: `succeeded` if the control plane
  runs the target version, else `failed` with "interrupted".
- **Manual only.** Nothing updates on its own; a platform administrator asks for each update.

### Control plane

- Optional section (install.sh writes it; without it the feature reports `available: false`):

  ```toml
  [updates]
  dir = "/var/lib/opngw/updates"   # the volume shared with the updater
  releases_url = "https://api.github.com/repos/benouarets-dev/opngw/releases"   # default
  ```

- The running version is `opngw_core::VERSION`. The channel is stored in the database (migration
  0083, table `platform_updates`, `final` until one is chosen). Releases are fetched from
  `releases_url` (`?per_page=50`) and cached for ten minutes (failures for one minute); a failure
  is reported, not fatal. Without `[updates]` nothing is fetched.
- **Platform API** (platform surface only; permission `PlatformManage`; plain JSON through the
  usual session or bearer authentication, so the platform console and a future app use the same
  endpoints; OpenAPI tag `platform`):

  `GET /api/v1/platform/updates` →

  ```json
  {
    "available": true,
    "current": "0.1.10",
    "channel": "final",
    "latest": {
      "version": "0.1.11", "name": "opngw 0.1.11", "notes": "…markdown…",
      "published_at": "2026-12-03T09:00:00Z",
      "url": "https://github.com/benouarets-dev/opngw/releases/tag/v0.1.11",
      "prerelease": false
    },
    "update_available": true,
    "releases": [ "…up to 10 of the channel, newest first, same shape as latest…" ],
    "job": {
      "id": "…", "version": "0.1.11", "channel": "final", "state": "running",
      "requested_by": "ops@example.com", "requested_at": "…", "started_at": "…",
      "finished_at": null, "message": null, "log": "…last 200 lines…"
    },
    "checked_at": "2026-12-03T10:00:00Z",
    "error": null
  }
  ```

  `job` is `null` before the first update; its `state` is `pending` (requested, not picked up),
  `running`, `succeeded` or `failed`. `error` names why releases could not be listed (then
  `latest` is `null` and `releases` empty). `checked_at` is `null` without `[updates]`.

  `PUT /api/v1/platform/updates/channel` `{"channel": "final"|"beta"}` → `204`; audit
  `platform.update.channel` (before/after).

  `POST /api/v1/platform/updates` `{"version": "0.1.11"}` (a leading `v` is accepted) → `202`
  with the pending job; audit `platform.update.request`. Errors (`{"error", "message"}`):
  `503 updates_unavailable` (no `[updates]`), `422 invalid_version`, `422 unknown_version` (not a
  release of the current channel), `422 downgrade`, `409 already_installed`, `409 update_running`
  (a job is pending or running), `502 releases_unavailable` (GitHub unreachable).

## Consequences

- Updating needs no shell on the server; the log of each run is visible in the console.
- The updater controls the host's Docker Engine like the runner does; its only input is the
  directory shared with the control plane, which only platform administrators can write to
  through the API, and it validates version and channel again before calling the installer.
- Host-level parts of an installation (firewall script, AppArmor profile, a new network subnet)
  are not renewed by in-dashboard updates; a release that changes them says so in its notes, and
  `./install.sh --update` on the host renews them.
- Installations from before this ADR get the updater with their next `./install.sh --update`.
- Downgrades are not offered: migrations only go forward.
- The `updater` package on ghcr.io must be made public once, like the others (ADR-0075).
