# ADR-0092: Backups of Durable Objects, and restore onto another runner

- **Status:** accepted
- **Date:** 2026-12-04
- **Context:** M25 (ROADMAP item 2); ADR-0091 (Durable Objects in workerd, storage on the runner,
  the environment pinned to that runner), ADR-0067 (continuous SQLite backups), ADR-0069 and
  ADR-0070 (PostgreSQL backups and restore by a request on the workload), ADR-0086 (isolate hosts)

## Context

ADR-0091 keeps every Durable Object as one SQLite file in the runner's `objects` volume
(`<tenant>/<application>/<environment>/<uniqueKey>/<id>.sqlite`, plus `metadata.sqlite` with the
namespace's alarms) and pins the environment to that runner. When the runner is gone, deployments
of the environment fail with `409 object_storage_unavailable` and the objects are lost with its
disk. ADR-0091 §4 sketched backups every 15 minutes and a restore that is also the manual failover;
this ADR decides how, after checking what is safe with workerd's files.

**What workerd does with the files** (workerd 1.20261113.1, the `opngw-workerd` image, on the
development Docker host: Linux, ZFS-backed Docker volume; workerd as user 65534 like an object host,
a reader as 65532 like the runner):

- Objects use **SQLite's own file locking** (POSIX locks) in **WAL mode with a shared-memory
  index** (`-wal` and `-shm` next to each file). A write lock held from another process
  (`BEGIN IMMEDIATE` in the `sqlite3` shell) made the next call to the object fail at once with
  `SQLITE_BUSY` (an `Internal Server Error` to the client): **workerd sets no busy timeout**.
- workerd **closes an evicted object's database** (10 s after its last request): it checkpoints
  the WAL into the file and **deletes `-wal` and `-shm`**. The files are created `0644` by user
  65534 in a namespace directory `0755` of that user, so the runner (65532, no capabilities) can
  read the files but cannot write the `-shm` nor create one.
- A **read-only connection** of the runner to an **open** object works with the read-only `-shm`
  (SQLite reads WAL databases with a read-only index since 3.22): its online backup copied a
  committed state while workerd wrote. To a **closed** object it fails (`unable to open database
  file`), because SQLite would have to create `-shm`.
- **Measured:** 9,290 snapshots of four objects and `metadata.sqlite` within 75 s, while 1,000
  increments ran in bursts that let the objects be evicted and opened again in between: 6,549 online
  backups, 2,741 file copies of closed objects (below), no retry, no failure, every copy passed
  `PRAGMA quick_check`, and no call to an object failed. Before that, 300 online backups while 4,000
  increments ran: no failure, no corrupt copy, no failed call; one online backup took 2.9 ms (p50).
- **Restore:** the copies put into a new, empty volume (files `0666` of user 65532 in directories
  `0777`, as a runner without `CAP_CHOWN` writes them) were opened by a new workerd: counters went
  on from their backed-up values, and an alarm set before the backup fired after the restore.

## Decision

### 1. A snapshot is consistent per object and taken online

- **No quiescing.** Stopping the object host for a copy would fail requests and close every
  WebSocket of the environment every interval; the files can be read safely while it runs.
- **The runner never opens an object's database for writing**, never checkpoints and never takes
  a write lock: workerd would answer the object's next call with `SQLITE_BUSY`.
- **An open object** (`-wal` or `-shm` present): SQLite's online backup API from a read-only
  connection, the whole database in one step, i.e. inside one read transaction: a committed
  state including the frames still in the WAL.
- **A closed object** (neither present): a plain copy of the file. A closed WAL database changes
  only through a connection, and workerd's first access creates `-wal` before any page of the file
  can change (only a checkpoint writes it). The copy is kept when the file's inode, size and
  modification time are the same before and after it and no `-wal` appeared; otherwise the
  runner tries again (up to five times, then the online way if the object opened meanwhile).
- **Every copy is checked** with `PRAGMA quick_check` before it is uploaded.
- **Consistency is per object**, as on Cloudflare: objects are independent databases, and a
  backup is a set of per-object snapshots taken one after the other within seconds, not one
  instant across objects. A namespace's `metadata.sqlite` (alarms) is copied the same way. After a
  restore an alarm can fire again that had already fired after the backup (workerd fires overdue
  alarms when it starts): alarms are at least once, as on Cloudflare.
- The same rule fixes the runner's read of the earliest alarm (ADR-0091 §6): of a closed
  `metadata.sqlite` it could not open the file read-only (no `-shm`) and so never started a stopped
  host for its alarm; it now reads a closed file as immutable.

### 2. Where backups go

- **The runners' backup bucket** (`opngw-postgres-backups`, ADR-0069) below
  `objects/<tenant>/<application>/<environment>/`. Runners already receive it (`BackupTarget`);
  a restore onto another runner needs to read another runner's backups, so a key of its own for
  objects would give every runner the same reach and add no isolation. The bucket's name stays.
- **Content-addressed files and a manifest per backup:**
  - `…/files/<sha256>` — one object's (or `metadata.sqlite`'s) database, named by the SHA-256 of
    its bytes; an object unchanged since an earlier backup is not uploaded again, so backups are
    incremental by construction;
  - `…/backups/<unix ms>.json` — `{"version": 1, "taken_at_ms", "runner", "request"?, "files":
    [{"path": "<uniqueKey>/<file>", "sha256", "size"}]}`; the backup's id is its time.
- No compression in this version (the runner has no compressor; the storage nodes encrypt the
  bucket with its data key, ADR-0067).
- Dot-directories in the environment's directory (`.opngw-…`, below) are never backed up.

### 3. Schedule and retention (the control plane decides when)

- **The control plane keeps the schedule and the records.** A new runner call `ObjectBackups`
  (unary, called by the runner every 15 s) carries the runner's reports and returns the
  environments due: those pinned to it (`object_storage`) whose last check is
  `[hosting] objects_backup_minutes` ago (default **15**, `0` turns scheduled backups off) or that
  have a requested backup. Each due environment carries its tenant, application, environment and
  the request's id.
- **A backup is written only when something changed:** the runner remembers, per file, inode,
  size and modification times of the database and its `-wal` at the last backup, and snapshots
  only changed files; with nothing changed it reports `unchanged` and writes no manifest. The
  control plane still records the check, so the next one is an interval later.
- **Records:** each report of a written backup becomes a row of `object_backups` (migration 0099:
  application, environment, id, runner, time, files, bytes, uploaded bytes, request); the API
  lists them without reading the bucket. The manifests stay the source of truth for a restore.
- **Retention** (by the runner, after each backup it writes, like ADR-0069): manifests older than
  seven days are removed, the two newest are always kept, and files no kept manifest names are
  removed. The runner reports the removed ids, and the control plane deletes their rows. An
  environment whose runner is gone keeps all its backups until a restore moves it.
- **On demand:** `POST …/environments/{environment}/objects/backups` records a request (its id
  and time on `object_storage`); the runner takes it on its next call (within 15 s) even when the
  interval has not passed, and always writes a backup (sharing every unchanged file with the
  previous one) that carries the request's id.

### 4. Restore, and moving to another runner

- **An explicit action, never automatic.** `POST …/environments/{environment}/objects/restore`
  `{"backup"?: "<id>" | "latest" | "none", "runner"?: "<node id>"}` (permission `config:deploy`,
  audited as `application.objects.restore`). Reasons:
  - only an operator knows whether a runner is gone or only unreachable (a reboot, a network
    split); a runner that comes back holds newer data than any backup, and an automatic move would
    fork the objects' history: two hosts each with "the one" instance of an object, alarms fired
    twice, and up to an interval of writes silently lost;
  - losing a runner is already an explicit state in the control plane (the node removed or its
    approval revoked, which makes deployments fail with `object_storage_unavailable`), and the
    error now names this call;
  - automatic failover is workerd's cluster mode (ADR-0091 §3), revisited when it is not
    experimental.
- **In place** (no `runner`, the pinned runner available): the environment's objects go back to
  the backup; every change after it is lost.
- **Onto another runner** (`runner`, or chosen like a first placement when it is left out): only
  when the pinned runner is not an approved runner any more (removed, or its approval revoked);
  otherwise `409 object_storage_available` — a runner that runs can still write, so it must be
  taken out first. The pin (`object_storage.node_id`) moves to the new runner (which must host
  isolates, ADR-0086) in the same transaction as the request.
- `backup` defaults to `latest` (resolved to an id when the request is recorded, so the runner
  cannot pick another one); `none` is allowed only with a move and starts the environment's
  objects empty on the new runner (no backup was ever taken, or none is wanted).
  `404 backup_not_found`, `409 no_backup` (no backup and not `none`).
- **Delivery, as ADR-0070:** the request (`id`, `backup`) is recorded on `object_storage` and the
  environment's latest deployment is rolled out again (to the pinned runner). Deployments put it
  on every isolate workload of the environment as the variable
  `OPNGW_OBJECTS_RESTORE={"id", "backup"}` (the runner never passes `OPNGW_` variables other than
  its own three into isolates). It changes the isolates' fingerprints, so the object host gets a
  new generation, which never overlaps (ADR-0091 §1): the old one has stopped first.
- **On the runner, before the new generation's container starts**, once per request id: it
  downloads the manifest and every file into a staging directory in the environment's directory
  (checking each file's SHA-256), moves the current namespace directories to
  `.opngw-replaced/` (replacing an older one there; inside the environment's directory since the
  addendum below), moves the staged ones in, makes them
  writable for workerd (owned by user 65534, or `0777`/`0666` without `CAP_CHOWN`, as ADR-0091), and
  writes the request id to `.opngw-restored` in the environment's directory. The marker lives
  next to the data, not in the runner's state directory: a runner whose state is lost but whose
  objects survived must not restore over newer data, and one whose objects are gone restores again.
- **A failed restore** (a missing or damaged file, an unreachable bucket) leaves the current data
  untouched and starts no host: the isolates report the error, and the deployment fails; another
  backup can be requested. (The runner reports the outcome and the deployment fails at once since
  the addendum below.)
- Backups and a restore of the same environment never run at the same time (one lock in the
  runner for the `objects` volume).

### 5. The data-loss window

- **A restore loses every change after the backup it uses.** With the default schedule that is
  at most 15 minutes plus the time to copy and upload changed objects (milliseconds to seconds),
  for an environment whose runner is lost. A backup on demand before risky work narrows it.
- **Not continuous:** following workerd's WAL like ADR-0067 does for its own databases is not
  possible from outside: workerd checkpoints and deletes the WAL itself, and taking control of
  checkpoints would need the write lock that fails its calls. Point-in-time restore is to the
  backups kept (every interval with changes, seven days).
- Alarms are at least once across a restore (§1); WebSockets of the environment close when the
  object host is replaced, as on every deployment of it.

### 6. API

Below `/api/v1/tenants/{tenant}/applications/{id}/environments/{environment}/objects`:

- `GET …/objects` → `{"runner": {"id", "name"?, "available"}, "backup_minutes",
  "last_check_at"?, "last_error"?, "backup_requested_at"?, "restore"?: {"id", "backup",
  "requested_at", "state", "error"?, "finished_at"?}, "created_at"}` (`state` and the outcome
  since the addendum); `404` when the environment never had Durable Objects.
- `GET …/objects/backups?limit=&cursor=` → `{"backups": [{"id", "taken_at", "runner",
  "files", "bytes", "uploaded_bytes", "request"?}], "cursor"?}`, newest first (limit 1–100,
  default 50); `files` counts the objects' databases and each namespace's `metadata.sqlite`.
- `POST …/objects/backups` → `202 {"id", "requested_at"}` (`config:deploy`, audited as
  `application.objects.backup`).
- `POST …/objects/restore` → `201` with the deployment (as ADR-0070).

### 7. Out of scope

- Point-in-time restore between backups; restoring single objects or namespaces; downloading a
  backup through the API.
- Moving an environment between two runners that both run (draining a runner): it needs the old
  host stopped before the last backup is taken, a step of its own.
- Removing an application's object backups together with the application (see Consequences).

### Verified on a real Docker host

`scripts/e2e-devhost.sh` step `restore` (2026-12-04; the development Docker host of ADR-0083:
Docker 29, x86_64, 2 CPUs, 2 GB; opngw 5c8e0e6, agent 1a09ea6 reporting 0.1.5, workerd
1.20261113.1), after the whole run of the other steps (`E2E_RUNS=3`), on the isolate app `rooms`:

- **Schedule:** the first check right after the first deployment found no object yet and was
  recorded as answered; with objects present a backup comes at the next interval or on request.
- **Backup on request:** two counters written (1, 2, 3 and 1), `POST …/objects/backups`; the
  backup was listed 11.0 s later (the runner asks every 15 s): 5 files (the counters, two objects
  of the `objects` step, `metadata.sqlite`), 72 KiB, taken in 54 ms while the object host ran.
  One more increment after it (4) was the change a restore loses.
- **Runner loss:** the runner container, its state volume and the `objects` volume removed, its
  node deleted through the platform API: a deployment of `rooms` was refused with
  `409 object_storage_unavailable`, `GET …/objects` showed the runner unavailable.
- **Restore onto another runner:** a new runner joined with an empty disk (a new node);
  `POST …/objects/restore {}` chose it, moved the pin and rolled out: the runner put the 5 files
  in place in 10 ms before the object host started; the deployment succeeded 6.0 s after the
  request and the first counter answered 6.2 s after it, with the backup's values (3 and 1; the
  increment after the backup was lost, as designed); the next increment gave 4.
- **The new runner backs up from then on:** its first backup (due at once after the move) came
  14 s after the restore and uploaded 24 KiB of 72 KiB: only the files that changed since, the
  rest shared with the earlier backup.
- The whole run stayed green (cold starts hello p50 641 ms, edge 24 ms); the host was cleaned,
  including the compose volumes the isolate hosts still mounted when compose went down (left over
  by earlier runs).

## Consequences

- An environment with Durable Objects survives the loss of its runner with at most an interval
  of writes lost, through one call that also moves it; nothing moves by itself.
- Runners need an agent with object backups (the control plane's `ObjectBackups` call is
  answered `Unimplemented` by older control planes, and the runner tries again later; older
  runners never call it, and their environments get no backups).
- A new environment's first scheduled check can come before its first object exists; its first
  scheduled backup then follows an interval later (a backup on request does not wait).
- Backups cost the bucket space of the changed objects per interval for seven days; the API
  shows each backup's size and what it uploaded.
- An environment's backups stay in the bucket when its runner is gone and no restore follows,
  and when the application is removed (no runner prunes them then); removing them with the
  application is left for later.

## Addendum: a restore on the runner that holds the objects, and its outcome (2026-12-04)

**What went wrong.** A restore in place failed on its first try with `Permission denied (os error
13)` and the deployment that carried it waited for the rollout timeout (15 minutes) while requests
to the environment ran into `cold_start_timeout`; the status API kept showing the restore as
requested. The e2e run only restored onto an empty new runner, so it never met the case:

- workerd (user 65534) creates each namespace directory itself, `0755`. The runner (65532, no
  capabilities, ADR-0091) could read it but not write it, and **moving a directory into another
  directory needs write access to the moved directory itself** (its `..` entry changes; Linux and
  macOS alike). §4's move into `.opngw-replaced/` was such a move. It also could never have
  removed the replaced files later: deleting a file needs write access to its directory.
- The runner reported the error only as the isolate's container state, which the rollout does not
  treat as final (a container may still become ready), and nothing reported the restore itself.

**Decision: the runner makes the namespace directories, and guards them by their mode.**

- Before an object host starts, the runner creates each namespace directory of the plan
  (`<uniqueKey>`), so workerd only ever creates files in them. Owned by user 65534 when the runner
  may `chown`; otherwise (the Compose runner) the runner's own with mode **`0577`**: workerd
  ("others") reads and writes, the runner (the owner, whose bits alone apply to it) only reads and
  lists. (The group is the runner's own; no other process of the host uses it.) A directory
  restored from a backup gets the same.
- With the host stopped and the `objects` lock held, a restore takes a guarded directory back
  (`chmod 0755`, which an owner may do without any capability), and **moves every namespace only
  inside the environment's directory**, to `.opngw-replaced.<uniqueKey>` (renaming within one
  directory needs write access to that directory only). The restored namespaces come in from the
  staging directory (the runner's), then are guarded. The set an earlier restore replaced is
  removed first; one the runner cannot remove (a directory workerd made under agent 0.1.5) is
  renamed to `.opngw-stale-<unix ms>-<n>` once, for an operator to delete. After its first restore
  every namespace directory of an environment is the runner's, so this happens at most once per
  namespace. Agent 0.1.5's `.opngw-replaced/` directory is removed the same way. Alarms in
  replaced namespaces are ignored (directories starting with `.`).
- **Why the guard:** a read-only SQLite connection on a database in WAL mode creates `-wal` and
  `-shm` when they are missing and it may write the directory (checked with SQLite 3.54 on the
  development machine: a read-only connection to a closed WAL database left both files behind; with
  the directory `0577` it failed instead and created nothing). Created by the runner (65532,
  `0644`), workerd could not write them and the object would fail its writes. Before this
  addendum workerd's own `0755` directories prevented that by accident (§1 relies on it for the
  online backup racing an eviction), and a directory restored with `0777` did not. The rule that
  the runner never writes into files workerd uses is now enforced by the file system. Its
  read-only connections also open `-shm` read-only (`readonly_shm=1`) whatever its mode: a
  restored database is `0666`, and so are the `-wal` and `-shm` workerd creates next to it, which
  the runner could otherwise open for writing; that keeps §1's measured behaviour.

**Alternatives considered.**

- *Run the swap as workerd's user* (a short-lived container of the workerd image, user 65534, with
  the environment's directory mounted): the image is distroless without `mv` or a shell, so it
  would need another image or a mode of the agent binary, and the runner would start containers
  that run commands on tenants' data. More moving parts and more privilege than renaming files.
- *A group or default ACL the runner shares with workerd:* workerd creates directories `0755`
  (Docker cannot set a container's umask, and workerd has no wrapper that could), so a group would
  get no write bit; default ACLs depend on the file system (ZFS, as on the development Docker host,
  has them off by default). Giving workerd the runner's group would also widen what workerd may
  touch.
- *`0777` namespace directories (as §4 restored them):* the runner could move and remove them,
  but its read-only connections could create the files described above.

**The outcome is reported** (ADR-0092 §4 said "the deployment fails"; now it does, at once):

- `Runner/ObjectBackups` carries `repeated ObjectRestoreReport restores = 2` (application,
  environment, restore id, error — empty when applied — and the files put in place). The runner
  sends it with the next call, which a restore's outcome triggers at once instead of waiting for
  the 15 s tick, and again after a restart for every applied restore its assignment still carries
  (read from the marker); the control plane takes each once.
- Migration 0130: `object_storage.restore_state` (`pending` | `applied` | `failed`; `NULL` from
  before reads as pending), `restore_error`, `restore_finished_at`. A report counts only from the
  runner the environment is pinned to and for the current restore; an applied restore stays
  applied, a failed one can still become applied (a retry that raced the report).
- **Only a pending restore rides on later deployments.** An applied or failed one stays as the
  environment's last restore in `GET …/objects` — `"restore": {"id", "backup", "requested_at",
  "state", "error"?, "finished_at"?}` (schema `ObjectRestoreState` for the state) — until the next
  request replaces it. A runner whose marker is lost therefore never goes back to an old backup.
- **A failed restore fails its deployment at once** with `the restore of Durable Objects failed on
  the runner: <reason>` (the hosting loop runs right after the report), which assigns the live
  version again: the object host starts with the data it had (a failed restore leaves it
  untouched). Before, the deployment waited for the rollout timeout with the host stopped.
- An agent before 0.1.6 reports nothing: its restores stay `pending` and a failed one still ends
  with the rollout timeout.

**Verified on a real Docker host** (`scripts/e2e-devhost.sh`, step `restore`, 2026-12-04; opngw
HEAD 715801b with this change, agent 734332b reporting 0.1.6-dev, workerd 1.20261113.1,
`E2E_RUNS=3`; the whole run green):

- Backup on request listed 10.5 s later (5 files, 72 KiB); one increment after it (4).
- **Same runner, over workerd's own directories:** the namespace directory set to user 65534,
  `0755` first (as agent 0.1.5 left it). The restore in place: deployment succeeded 2.0 s after the
  request, the counters were the backup's (3 and 1), `restore.state` `applied` 2.0 s after the
  request (runner: 5 files in 8 ms); workerd's directory sat in `.opngw-replaced.<uniqueKey>`
  (65534, `0755`), the restored one was the runner's `dr-xrwxrwx` (`0577`) and workerd wrote to it
  (the next increment gave 4).
- **Same runner again:** the same result (2.1 s to `applied`); workerd's old directory could not
  be removed and went to `.opngw-stale-<ms>-0`, the runner's replaced set was its own `0755`.
- **Failed restore:** with the storage node stopped, the deployment failed 2.0 s after the
  request with `the restore of Durable Objects failed on the runner: client error (Connect)`,
  `restore.state` `failed` with that error, and `rooms` answered again 3.1 s after the request
  with the data it had (4).
- **Onto a new runner** (as before): deployment succeeded 4.0 s after the request, counters 3 and
  1, `restore.state` `applied`; the new runner's first backup uploaded nothing new (all 5 files
  shared). Host cleaned afterwards (only `strata-test-pg` and its volume and image left).
