# Stability from 1.0

**Status:** draft. This is what nex-db is to promise once 1.0 is released.
1.0 has not been released and has no date. Until then the 0.x rules below
hold, and this draft may change.

## Until 1.0

- The API may change in a 0.x release. Every change is in `CHANGELOG.md`,
  with the steps to move to it.
- Every persistent format carries a number. A format changes only behind a
  new number, and a version that does not know a number keeps the database
  closed and changes no file: from 0.9.29 with `Error::NewerFormat`
  (NEX-1015), before that sometimes as damage (`docs/RECOVERY.md`, "After
  going back to an older version").
- An upgrade may move a database to formats older versions do not read, at
  its first open or through an explicit step. Each such step is listed in the
  changelog under "Upgrading". Every database written by 0.8.1 or later
  opens in the current version; `tests/upgrade.rs` checks it from 0.8.1
  fixtures, and from 0.9.48 fixtures with every one-way step taken.

## What 1.x is to promise

### The API

- Semantic versioning. Nothing public is removed or changed in a breaking
  way within 1.x; additions come in minor releases.
- A deprecated item stays until 2.0.
- The enums marked non-exhaustive (`Error`, `Change`, `Value`, `Feature`,
  and the others the rustdoc marks) may gain variants in a minor release.
- Each error code (`NEX-nnnn`) keeps its meaning and is never reused. The
  wording of a message may change; match on the variant or the code.
- The Cargo features listed in `docs/API.md`, Setup, stay, with what they
  turn on.

### The formats

- Every format in [FILE_FORMATS.md](./FILE_FORMATS.md) and
  [LOG_FORMAT.md](./LOG_FORMAT.md) is frozen at 1.0 at the number it has
  then (see the table below). Every 1.x version reads every database any 1.x
  version wrote.
- Opening a database never moves it to a format an older 1.x version cannot
  read. A new format number in 1.x comes only behind an explicit, documented
  step (such as `Database::enable`), off by default. An older 1.x version
  refuses a database after that step with `NewerFormat` and changes no file.
- A database written by the last 0.x release opens in every 1.x version.
- Backups and signed audit exports follow the same rule: a 1.x version
  reads what an older 1.x version wrote. Replica shipments too: a 1.x
  replica reads what an older 1.x primary ships, so replicas are upgraded
  before their primary.
- The building blocks that own a format (wal-db for the commit log, lsm-db
  for the stores) keep it frozen for their own 1.x lines.

### Supported Rust

- Rust 1.85 or later for every feature but `device`, which needs 1.87.
- Raising the minimum is a minor release, stated in the changelog.

## Not covered

- `Debug` output, message wording, and log lines.
- Items hidden from the rustdoc (`#[doc(hidden)]`), which exist for tests.
- Builds under the test and measurement cfgs: `outage`, `fuzzing`, and the
  `nex_*` names `build.rs` declares.
- Items `docs/API.md` lists as planned, until they are released.
- Performance figures. The benchmarks and the figures in `docs/API.md`
  describe one machine; they are not limits.
- The engine contract, which stays inside the crate.
- The messages between the application and its auth process with split
  auth. Since 0.9.47 the hello carries their protocol number; two builds
  with the same number work together, and a different number is refused at
  the open (`docs/API.md`, Auth messages).
- Value files (`enable_value_files`) are not for production until the
  power-cut runs on ext4 and XFS cover them; their format is lsm-db's.

## Formats at the freeze

The numbers each format has in 0.9.49. Where two are written, the higher one
is written only after the step named, so a database that never took it keeps
the lower one. "Read" lists the older numbers the current version still opens.

| Format | Written | Read | Where |
|---|---|---|---|
| Commit log framing | wal-db's (wal-db 1.x) | | [LOG_FORMAT.md](./LOG_FORMAT.md), Framing |
| Log record | 2 | 1 | LOG_FORMAT.md, Record |
| Catalog section and `core/catalog.ckpt` | 2; 3 after `enable_commit_keys`; 4 after `enable` | | LOG_FORMAT.md and [FILE_FORMATS.md](./FILE_FORMATS.md) |
| Auth section | 2 | 1 | LOG_FORMAT.md |
| Content section | 2 | 1 | LOG_FORMAT.md |
| Commit keys section | 1 | | LOG_FORMAT.md |
| `auth/keys` | 1 | | FILE_FORMATS.md |
| `auth/keyring` | 2; 3 on a replica during a re-key | 1 | FILE_FORMATS.md |
| `auth/account-keys` | 2 after a re-key, else 1 | 1 | FILE_FORMATS.md |
| `auth/sessions.ckpt` | 2; 3 while a device-bound session lives | 1 | FILE_FORMATS.md |
| Account record | 3 | 1, 2 | FILE_FORMATS.md |
| Realm policy | 2 when the listing budget is not the default, else 1 | | FILE_FORMATS.md |
| TOTP, passkey, recovery, API key, device, roles rows | TOTP 2, the others 1 | TOTP 1 | FILE_FORMATS.md |
| Session token | 1 | | FILE_FORMATS.md, Tokens |
| Entity head | 6; 7 after `Feature::DraftReferences` | 2 to 5 | FILE_FORMATS.md |
| Entity record (0.1 to 0.3) | | 1 | FILE_FORMATS.md |
| Revision, route | 1 | | FILE_FORMATS.md |
| Space settings | 1; 2 after `Feature::RevisionPolicy` with a policy set | | FILE_FORMATS.md |
| Types | 3; 4 after `Feature::RevisionPolicy` with a policy set | 1, 2 | FILE_FORMATS.md |
| Release head and item | 1 | | FILE_FORMATS.md |
| Content stores, account stores | lsm-db's (lsm-db 1.x); its version 2 manifest after `enable_value_files` | | FILE_FORMATS.md, The engine stores |
| Backup manifest `BACKUP` | 1, 2 (0.9.52: the archive starts below the base) | | FILE_FORMATS.md, Backups |
| Replica shipment | 2 | 1 | FILE_FORMATS.md, Replica shipments |
| Signed audit export | 1 | | FILE_FORMATS.md, Signed audit exports |

## The freeze rehearsal

Done for 0.9.45: every format number in the code was listed and checked
against FILE_FORMATS.md and LOG_FORMAT.md, with every file a database or a
backup directory holds, and every format older versions refuse.

- Every number the documents gave matched the code but one: the TOTP row
  had been written in format 2 since 0.8 and was documented as 1.
- Missing from the documents and added with this draft: entity head 7,
  space settings 2, types 4, catalog feature bits 3 to 5 and catalog op 4,
  the checkpoint's value-files fields, auth ops 18, 20, and 21, content
  op 16, five kinds of content store row, `core/SYNC_FAILED`, value files,
  `SWITCH` and `LOCK` in a backup directory, and the layouts of replica
  shipments and signed audit exports.
- The one-way steps a version makes are now named at each format, with
  what an older version does when it meets one.
- The torn group commit is decided (`dev/PLAN.md` D-186, D-197 and D-203):
  the open keeps refusing it with `LogDamaged`, and no format changes.
- A fixture per format: databases 0.9.48 wrote with every one-way step
  taken (`dev/PLAN.md` D-204), and a replica shipment 0.9.49 wrote
  (D-206), described below. The release before 1.0 writes them again, and
  every 1.x release is tested against those.

## The step fixtures

`tests/fixtures/steps-0.9.48` is a database written by 0.9.48 with every
one-way step taken, and closed. `steps-0.9.48-stopped` took the same steps
and a few commits more, and its process exited without closing it, so its
log holds commits the stores have not taken. `steps-0.9.48-backup` is the
backup `enable_value_files` took, and `steps-0.9.48-audit.bin` a signed
audit export. The four take 222 KiB (closed 100 KiB, stopped 100 KiB,
backup 21 KiB, export 1.9 KiB). The content is made up for the test, and
the databases are re-keyed to a test key that protects nothing else.

They were written from the repository root with this command (Rust 1.87
or later, for the `device` feature), which prints the values
`tests/upgrade.rs` checks:

```text
cargo run --release --features totp,passkey,device,audit-export --example write_fixture -- tests/fixtures
```

The test passes straight after a run: the generator confirms the TOTP
factor with the previous 30-second step's code, so the code the test signs
in with is for a later step than the last one taken, however soon it runs.

`tests/upgrade.rs` opens a copy of each database, checks that what every
step wrote reads back, takes the one-time steps once, writes, and checks
again after two reopens. It restores the backup, verifies the export, and
reads from the files the format numbers the steps write: catalog 4 with
every feature bit, key ring 2, account keys 2, sessions checkpoint 3, and
lsm-db's version 2 manifest with a value file.

| Step | Since | What it writes |
|---|---|---|
| `Keys::secret` after a re-key | 0.9.15, 0.9.17 | key ring 2, account keys 2 |
| A bound device and a device-bound session | 0.9.25 | device rows, sessions checkpoint 3 |
| `enable_commit_keys` | 0.9.29 | catalog 3, commit keys section |
| `Feature::Releases` | 0.9.30 | catalog 4, release head and items |
| `Feature::SealedAudit` | 0.9.31 | catalog bit 2, sealed audit records |
| `Feature::DraftReferences` | 0.9.39 | entity head 7 |
| `Feature::RevisionPolicy` with policies set | 0.9.40 | types 4, space settings 2 |
| A realm listing budget other than the default | 0.9.14 | realm policy 2 |
| `enable_value_files` | 0.9.44 | lsm-db's version 2 manifest, value files |

CI builds only the current version, so a build from before each step was
tried by hand (`dev/PLAN.md` D-204), each opening a copy of both
databases. None changed a file but `LOCK`:

| Build | Before | Refused with |
|---|---|---|
| 0.9.24 | device-bound sessions | `Corrupt` (NEX-1007), the catalog checkpoint |
| 0.9.28 | commit keys | `Corrupt` (NEX-1007), the catalog checkpoint |
| 0.9.29 | releases | `NewerFormat` (NEX-1015), the catalog checkpoint, format 4 |
| 0.9.30 | sealed audit records | `NewerFormat` (NEX-1015), a catalog feature |
| 0.9.38 | draft references | `NewerFormat` (NEX-1015), a catalog feature |
| 0.9.39 | revision policies | `NewerFormat` (NEX-1015), a catalog feature |
| 0.9.43 | value files | `NewerFormat` (NEX-1015), a catalog feature |
| 0.9.47 | (none: 0.9.48 changed no format) | opens both |

Builds before 0.9.29 report any newer format as damage
(`docs/RECOVERY.md`, "After going back to an older version"). Each build
refuses at the catalog, the first file it reads.

## The shipment fixture

`tests/fixtures/shipment-0.9.49-backup` is a backup of a new database with
commit keys, an account, and a published page, and `shipment-0.9.49.bin`
the shipment of its commits after that backup, in format 2: an account
with recovery codes and a session, an account made and erased, and a
published page. The two take 7 KiB. `tests/upgrade.rs` restores the backup
as a replica, receives the shipment, reads the account, its session, and
the page, finds the erased account gone, and promotes the replica: the
account signs in and its recovery code works. The generator writes them
with the step fixtures, or alone with `--shipment`:

```text
cargo run --release --features totp,passkey,device,audit-export --example write_fixture -- --shipment tests/fixtures
```

Format 1, which 0.9.48 and earlier ship, carries no account keys: a
replica that received one cannot read an account it created (0.9.49 fixed
this, `dev/PLAN.md` D-206). 1.x reads it as 0.9.49 does.

## Before 1.0

- The 0.10.x milestone in `dev/ROADMAP.md`: every accepted gap, deferred
  item, and known issue fixed or explained, a tuning pass, and another pass
  over security and edge cases.
- The 1.0 readiness note lists what is still open.
- 1.0 has no date.
