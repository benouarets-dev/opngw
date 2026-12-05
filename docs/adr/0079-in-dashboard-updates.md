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

## Addendum 2026-12-05: automatic updates, health gate, rollback, channel `dev`

- **Context:** the lab installation (TST) should run every green `main` build, through the same
  update path production uses, without GitHub; and an update that breaks an installation should
  undo itself instead of waiting for an operator. "Manual only" (above) is lifted as an opt-in.

### Channel `dev`

- A third channel. `dev` offers every release, including **dev builds** `vX.Y.Z-dev.N` (lab
  builds of `main`, `N` a UTC timestamp `YYYYMMDDHHMM`); `beta` keeps offering final releases and
  prereleases but **not** dev builds, so a dev build that reaches a feed never goes to beta
  installations. A dev build ranks like any prerelease: above `X.Y.Z-beta.N` (`dev` > `beta`),
  below `X.Y.Z`. Reusing `beta` was rejected for that reason: it would mix untested `main` builds
  into the channel operators use to try release candidates.
- `install.sh --channel dev`, `PUT /platform/updates/channel {"channel": "dev"}`, migration 0125
  (the channel's CHECK constraint). Releases of every channel can come from a private feed in the
  GitHub releases format (`--releases-api`, `[updates] releases_url`) and a Git mirror
  (`--repo-url`), see the self-hosting guide "Updates".

### Automatic updates (opt-in per installation)

- Off by default. `[updates] auto = true` (install.sh `--auto-updates on`, kept in `.env` as
  `AUTO_UPDATES`) is the default until a platform administrator switches it in the platform
  console: `PUT /api/v1/platform/updates/auto {"enabled": true|false}` → `204`, audit
  `platform.update.auto`, stored in `platform_updates.auto_update` (migration 0125). Likewise
  `[updates] channel` (install.sh writes `RELEASE_CHANNEL`) is the channel until one is chosen.
- The control plane looks every `[updates] auto_interval_secs` (default 900, at least 30;
  install.sh `--auto-update-interval`) at the release list, fetched fresh, and requests the
  **newest release of the channel that is newer than the running version and not marked bad**
  — like a manual request, with `requested_by: "auto"`, `auto: true` in `request.json` and the
  audit record `platform.update.request` (no actor). Nothing is requested while a job is pending
  or running. Never a downgrade.
- `GET /api/v1/platform/updates` adds `auto`, `auto_interval_secs`, `history` (finished jobs,
  newest first, at most 20), `bad` (versions rolled back here) and `bad` per release. Jobs carry
  `auto`, `previous` (the version that ran before) and `gate` (the failed check).
- The outcome of every finished job (manual or automatic) goes to the audit log once:
  `platform.update.result` (before: previous version; after: version, state, gate, message,
  auto, requested_by), deduplicated by job id (`platform_update_results`).

### Health gate and rollback (every update, manual or automatic)

- **Before** the installer runs, the updater copies the control database (SQLite online backup
  with `sqlite3 .backup`, run as the control plane's user in a throwaway container with the
  control container's volumes, into the shared directory's `snapshot/`). Without SQLite or a
  control container no copy is taken and a rollback keeps the database.
- **After** the installer, the gate waits up to `OPNGW_UPDATER_GATE_TIMEOUT` (300 s) for all of:
  the control plane runs the version (image tag), the control plane answers `GET /readyz`
  (new, no credential: `200 {"ready": true}` when its database answers, else `503`), the
  gateway's admin `/readyz`, and **through the gateway** (TLS, the installation's host names
  resolved to the local listener) `https://<console>/login` and `https://<platform>/login`
  answer 2xx/3xx and `https://<registry>/v2/` answers 401.
- **When the installer fails or times out, or the gate fails:** the version is added to
  `bad.json`; the control plane is stopped, the database copy put back (WAL files removed), the
  previous version installed again with `install.sh --update --version v<previous>` (no
  downgrade guard in the installer) and gated the same way. Outcome `rolled_back` (message names
  the failed check and that the previous version runs again with the database as before), or
  `failed` if the rollback failed too. `status.json` gains `previous` and `gate`; finished jobs
  are kept in `history.json` (newest first, 20).
- A bad version is never requested automatically again; a newer release is. An administrator
  may still request it by hand.
- The updater that supervises an update is the one of the running (known good) version: a
  release cannot switch off its own gate. Its new image takes over after the job, as before.
- Host-level steps (firewall, AppArmor) stay as before: the updater does not touch them, so they
  need no rollback.

### Consequences

- The lab follows `main`: `scripts/publish-lab.sh` (workstation) pushes the five repositories'
  branches to the dev host, which builds `X.Y.Z-dev.<timestamp>` (binaries report it through
  `OPNGW_BUILD_VERSION`, read by `opngw_core::VERSION`), pushes the images to the lab registry,
  tags the lab Git mirror and adds the release to the lab feed; installations on channel `dev`
  with automatic updates install it within `auto_interval_secs`. `--break <component>` publishes
  a deliberately broken build to exercise the gate and the rollback.
- Production uses the same code path with GitHub's releases API, ghcr.io and the `final` channel.
- Rolled-back migrations: the database copy is the rollback; data written between the copy and
  the rollback (minutes) is lost. That is the trade-off for an installation that keeps working.
