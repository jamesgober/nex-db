# nex-db - 0.10.x review

> The first item of the 0.10.x milestone in [`ROADMAP.md`](./ROADMAP.md): every accepted gap, deferred item, known issue, and missed target, with what happens to it before 1.0. Decisions are in [`PLAN.md`](./PLAN.md). This list is kept current as items close; the 1.0 readiness note is drawn from what is still open here.

Status words: **fix** (done in a 0.10.x change), **done** (closed, with the version), **why not** (stays as it is, for the reason given), **after 1.0** (additive on the frozen API, so it can wait), **held** (waits on something outside this repository).

---

## 1. Functional gaps and deferred features

| Item | Source | Status |
|---|---|---|
| Deprecated aliases and the `Memory` getters that always return 0 are still there; D-124 said the aliases go in 0.9 | D-124 | **done** (D-207): removed, so 1.0 does not carry them to 2.0 |
| Failed background compactions were never reported | D-132 | **done** (D-208): `StorageEvent::CompactionFailed`, with the store's running count, to the observer from `health()` and every checkpoint, and `Database::compaction_failures()`; `health()` itself stays `Ready`, since reads and writes go on |
| `docs/API.md` says every limit outside a format can be set in the builder; the builder has six settings | NFR-5, D-025 | **done** (D-207): the text says which limit the builder sets; `max_snapshot_age`, `commit_queue`, and `hashing_slots` stay fixed through 1.0, each additive after it |
| A first backup reads each whole store into memory while writes wait | D-103 | **done** (D-209): the dump reads pages of about 8 MiB through `scan_limit`; a byte bound in lsm-db would tighten the worst page (**held**, recorded as an ask) |
| The backup archive grows until the operator starts a new chain, and an open reads all of it | D-180 | **why not**: `docs/API.md` (Backup and restore) says when to start a new directory and that nex-db does not rotate them; rotation by nex-db would be additive after 1.0 |
| `allowed` reads and opens the account record on every call | D-067 | **why not** (D-210): `auth/allowed` measures 2.0 us against 0.24 us for a session check, small beside a request; a roles cache would have to follow commit visibility exactly, and a stale role is a security fault. The benchmark stays for the tuning pass |
| The split auth process keeps lsm-db's default caches, outside `memory_budget` | D-152 | **done** (D-212): the auth process takes a quarter of the budget, carried in the hello (auth messages 2) |
| Audit export is refused with split auth | D-127 | **done** (D-214): the auth process makes and signs it, one message of at most 16 MiB (about 200,000 events), and the application checks the signature |
| Incremental session checkpoints were moved to 0.6 and never scheduled again; each checkpoint writes the whole sealed table | D-065 | **done** for latency (D-211): a checkpoint (0.8 s at 1,000,000 sessions) now runs on its own thread, not on the commit that crosses the mark; incremental checkpoints themselves **after 1.0** (a format change for disk bandwidth and replay only) |
| The search index is in memory, built at open from every searchable body, and outside the budget | D-100, D-150 | **done** (D-215): measured, and the heap per searchable post is less than half (1,249 bytes at 1,000,000 posts, 1.2 GiB); open time at 1,000,000 is 132 s against 8 s without searchable fields, and a persisted index is after 1.0 with those numbers |
| `drop_collection` | API.md | **after 1.0** |
| Entry accessors `display_date`, `created_by`, `updated_by`, `published_by`, `body`, `alternates` | D-036 | **after 1.0**; the `*_by` fields need storage, which is additive |
| `Float`, `Time`, and `Blob` values; `indexed`, `translatable`, `copied_from` on fields | API.md | **after 1.0** |
| `Account` fields indexed both ways; `Entity::references` | API.md | **after 1.0**; the text already says only `Entity` fields are built |
| Replicas: no split auth on either side, no priority stream for revocations, no log kept on a replica for a replica after it | D-126 | **after 1.0** (replica groups) |
| A listing read in a serializable transaction can still skew: ranges are not tracked | D-086 | **why not**: reads by key are checked; range tracking would cost every listing read. `docs/API.md` says listings are not checked |
| `device` needs Rust 1.87 while the crate's MSRV is 1.85 | D-167 | **held**: a pure-Rust P-256 in crypt-io |

## 2. Durability and known issues

| Item | Source | Status |
|---|---|---|
| Value files are not for production until power-cut runs on ext4 and XFS cover them | D-194 | **held**: the power-cut runs, which are ongoing |
| A torn group commit opens as `LogDamaged` and needs the steps in `docs/RECOVERY.md` | D-186, D-197, D-203 | **why not**: decided in D-203, with the evidence and the cases that would reopen it |
| lsm-db and wal-db power-cut runs | 0.9.41 | **held**: ongoing; the readiness note states where they stand |
| A store an earlier version left damaged recovers only through `docs/RECOVERY.md` | 0.9.41 | **why not**: the damage happened before the fix; the steps are tested |
| A directory cannot be synced on Windows through the standard library, so store directories are synced on Unix only | D-178, D-188 | **why not**: documented; nothing in std or the building blocks offers it without `unsafe` |
| No crash points inside wal-db and lsm-db | D-138 | **why not**: their own tests cover their internals, and nex-db's simulated-disk tests (D-178, D-186, D-194) cover the files they leave; restated in the readiness note |
| State lost at a restart: lock-outs since the last checkpoint, last use, the listing-budget count, and kept rotation tokens | D-059, D-129, D-156, D-177 | **why not**: each is soft state whose loss widens a limit for one checkpoint interval and never lets a revoked session or a wrong password through |
| Builds before 0.9.40 ignore the stopped-write mark; builds before 0.9.13 ignore the sealed mark | D-189, D-155 | **why not**: a mark cannot bind a build written before it |
| The 0.1 exit asked for 10,000 kill-test iterations; 1,000 (Linux) and 500 (Windows) are recorded | ROADMAP 0.1 | **done**: 10,000 iterations passed on Windows on 0.9.49 plus D-208 to D-210 (61,460 commits, 2 h 14 min, seed 1797560075914896701) and again with D-211 (46,184 commits, 2 h 11 min, seed 1797573366230059501); 10,000 on Linux and 2,000 on macOS pass in CI, which runs them weekly and on each change to the core |
| D-181 says a restore to a point before a revocation brings the session back, while FR-14 says a restore never undoes a revocation | D-181, D-103 | **done** (D-207): D-181 corrected; a restore applies every later revocation again from the archive (D-103, `tests/backup.rs`) |

## 3. Security limits

Each is documented where it applies and stays as it is; the readiness note lists them together.

| Item | Source | Status |
|---|---|---|
| Code running as the same user can read the key files, with split auth too; code in the process can unseal; a backup taken while sealed restores unsealed | D-110, D-155 | **why not**: outside what a library in the process can stop; `Keys::secret` and `Keys::vault` keep the key out of the directory |
| Secure deletion does not reach copy-on-write file systems, flash remapping, snapshots, or backups; value files keep dead values until a rewrite | D-161, D-194, D-101 | **why not**: below the file API |
| Metadata stays readable: content section sizes, ids and times in store keys, audit times and actors, which assets share a file | D-160, D-162, D-173, D-174 | **why not**: hiding them costs every range scan; documented |
| Digest keys, the audit chain key, the export signing key, the shipment key, and the content index key never rotate; old backups keep old keys | D-157, D-162 | **why not**: rotating them would change every stored digest; documented |
| Shipments carry account data keys and should be kept no longer than the log; replicas that followed a primary before 0.9.49 must be seeded again | D-206 | **why not**: documented in the 0.9.49 notes |
| Copies in the operating system's pipe buffer are not wiped, nor replies over 4 KiB | D-130 | **why not**: outside the process |
| Passkey attestation is not checked | D-095 | **why not**: most authenticators send none; documented |
| Rate limits on sign-in and reset requests are left to the application; a revoked token reads `Unknown` after a day | D-131, D-181 | **why not**: documented |
| `DIRECTIVES.md` says a read hit takes no lock; the entry cache and session checks take read locks | NFR-4, D-113, D-155 | **done** (D-213): the rule and NFR-4 say shared, striped locks, with the measured figures; lock-free caches only if the tuning pass finds a shard lock on a hot path |

## 4. Performance

| Item | Source | Status |
|---|---|---|
| Spread reads with a budget smaller than the block indexes | D-153 | the tuning pass; the change it needs is in lsm-db (**held** for that part) |
| A hot listing-page cache was to be revisited with the memory budget | D-146 | **done** (D-217): not added; a warm page of 10 takes 7.6 us at 100,000 posts and 25 us at 1,000,000, nearly all the row scan, and a cache that stays right must follow every head change of the type and commit visibility; after 1.0 if a profile shows it |
| A regression over 5% blocks a change, but no CI step checks it | NFR-7 | **why not** for CI (shared runners vary more than 5%); the rule stays a local A/B run, stated in `DIRECTIVES.md` |
| Benchmarks for prefix routes, cold entity reads, recovery at 10,000,000 entities, and memory per route are missing | D-119 | **done** (D-218): measured at 1,000,000 and 10,000,000 pages; prefix routes wait for the feature, after 1.0 |
| The session table loses to a standard map under a lock in a read-only benchmark | D-119 | **done** (D-216): with writers on eight threads the table does 2.0 to 4.4 times the map's operations; one thread reading alone is still faster through the map (257 to 308 ns against 414 to 502 ns) |

## 5. Documents out of date

Done (D-207): `README.md` named version 0.8; the roadmap's milestone line; the dependency table in `PLAN.md`; the defence ideas table stopped at 0.2 (it now points to the decisions); D-043 named a 0.9.x review; `docs/STABILITY-1.0.md` gave 0.9.45 for its format table; `docs/API.md` on audit export with split auth and on builder limits.

Done (D-213): the open decisions in `PLAN.md` that have been acted on have their status: OD-2 and OD-5 done, OD-3 and OD-4 acted on, OD-10 held (James's files).

## 6. Held on James

- OD-1: when to publish.
- OD-8: which languages beyond English get stemming.
- OD-9: whether the standalone crates (fixed-key table, timer wheel, text index, channel) become their own repositories.
- The 0.3 and 0.4 exits ask for a confirmation on James's site; the 0.8 exit asks for two weeks in production with a follower.
- 1.0.0 itself.
