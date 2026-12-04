# ADR-0106: PostgreSQL minor upgrades

- **Status:** accepted
- **Date:** 2026-12-04
- **Context:** M19 data services, "rolling minor upgrades" of managed PostgreSQL (open since
  ADR-0068); builds on ADR-0068 (instances), ADR-0069/0070 (backups, restore), ADR-0080
  (exports) and ADR-0081 (standalone databases)

## Context

`[hosting] postgres_images` pins one image per major version by digest; `install.sh` resolves the
digests again on every update. A standalone database kept the image it was created with forever,
while an application's instance took whatever image was configured at its next deployment: a
minor upgrade happened silently with an unrelated deploy, without a backup first and without a way
back if the new image did not start.

## Decision

- **Pins.** Every instance is pinned to an image (`postgres_pins`: workload, major version,
  image). A deployment gives an application's PostgreSQL resource its pin when the major version
  matches, else the configured image, which becomes the pin. A standalone database keeps its image
  in its workload as before. A newer configured image therefore only reaches an instance through
  an upgrade.
- **Planned upgrades.** `POST /tenants/{tenant}/postgres/{instance}/upgrades` with the resource
  name as confirmation and an optional start time (up to 30 days ahead) plans an upgrade from the
  current image to the configured one (`config:deploy`, audited
  `[application.]postgres.upgrade.schedule`). `GET …/upgrades` shows the current and configured
  image, whether an upgrade is possible, and the last 20 upgrades; `DELETE …/upgrades/{id}`
  cancels one that has not started. One upgrade at a time per instance.
- **Steps, driven by the hosting loop:**
  1. `scheduled` until its time; it is cancelled when the instance's image changed meanwhile.
  2. `backing_up`: an export of the database (ADR-0080, `pg_dump -Fc`, kept seven days like any
     export) runs first. If it fails, nothing changes and the upgrade `failed`. The continuous
     WAL archive (ADR-0069) keeps covering the instance as well.
  3. `switching`: the instance gets the new image — a standalone database's workload, or the pin
     and a new deployment of the application environment with the images of its newest
     deployment (audited as a deployment by the control plane). The runner replaces the container
     on the same volume (the data format is the same within a major version).
  4. `succeeded` once a container of the changed workload (another fingerprint than before the
     switch) has been running for 30 seconds. If it fails, exits or turns unhealthy, if the
     deployment fails, or if nothing runs after 15 minutes, the old image is rolled out again the
     same way (`rolled_back`, with the reason).
  Every step is audited (`…upgrade.switch|succeed|rollback|fail|cancel`). A step is claimed with a
  conditional update, so two control-plane instances do not switch twice.
- **Rolling** means one instance at a time on its own schedule: an instance is a single
  container; there are no replicas to roll through, so the database is unavailable for the
  container restart (seconds) and, after a failure, for the rollback.

## Consequences

- After `install.sh` updates the configured digests, instances keep running their image until
  someone plans the upgrade; `GET …/upgrades` says which ones can be upgraded.
- Major upgrades stay out of scope: a different version in the manifest starts a new pin, and
  moving data between majors is an export and import (ADR-0080).
- The console shows nothing of it yet; the API is the interface (the PostgreSQL detail page can
  add the hook later).
