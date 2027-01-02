# nex-db - Roadmap

> One milestone at a time, each ending with something that runs. Work only on the current milestone. Requirements (FR, NFR) are in [`PLAN.md`](./PLAN.md).

**Current milestone: the 0.10.x review, its list in [`REVIEW.md`](./REVIEW.md); the 0.10.0 items shipped in 0.9.13 to 0.9.49. Still open from before: the 0.8 exit run (two weeks in production). 0.1.0 to 0.9.49 are released (GitHub pre-releases).**

---

## 0.1.0 Scaffold and walking skeleton

- [x] Repository, `Cargo.toml`, `src/lib.rs` with `VERSION`, CI, `cargo deny` configuration, plan files.
- [x] Core: commit log on wal-db with the engine-tagged record header; sequencer; visible sequence; catalog; recovery replay (FR-1, FR-2, FR-4, FR-5).
- [x] Auth: sessions in a standard map behind the hot-table seam (replaced in 0.3); accounts and identifiers in lsm-db; Argon2id through crypt-io; `validate`, `issue_session`, `revoke`, `create_account`, `hash_password`, `sign_in`.
- [x] Content: entities in lsm-db; routes in a standard map behind the route-index seam (replaced in 0.4); `create`, `get`, `resolve`.
- [x] `db.commit` across both engines (FR-3).
- [x] `examples/site.rs`: sign up (account and profile in one commit), sign in, validate, resolve, reopen.
- [x] Kill test: the process is killed at random points in a loop; every reopen matches the last acknowledged commit.
- **Exit:** the example runs on all three platforms; the kill test passes 10,000 iterations.
- Seams in 0.1, each replaced later behind the same calls: sessions in a standard map (hot table, 0.3), routes in standard maps (route index, 0.4), the root key file (key-vault, 0.3), one commit lock with a sync per commit (group commit, 0.3), full log replay at open (checkpoints and truncation, 0.3).
- [x] wal-db 1.0 truncated the log at the first damaged record when it opened (`PLAN.md` D-027). Closed with wal-db 1.1 strict open (D-041; done in 0.2).
- [x] Move to crypt-io 1.2.2 and drop the `cargo audit` ignore (`PLAN.md` D-029, D-035; done in 0.2).
- Run on macOS: the repository is public, so CI runs the full matrix again (`PLAN.md` D-042). The example and kill test on macOS are still to be seen there.

## 0.2.0 Design lock

- [x] `docs/API.md` (whole public API, Tier 1 first), `docs/LOG_FORMAT.md`, `docs/FILE_FORMATS.md`.
- [x] The engine contract as code with documentation; a toy third engine in the tests (`PLAN.md` D-030 to D-033).
- [x] Building-block checks done (`PLAN.md` D-038, D-039).
- [x] Upstream requests filed (2026-10-29, on James's go): crypt-io, lsm-db, txn-db, index-db, audit-trail, key-vault; wal-db strict open shipped in wal-db 1.1; dependency clean-ups wait on OD-5 (`PLAN.md` D-040).
- [x] **Exit:** James approves `docs/API.md` (2026-11-05, `PLAN.md` D-044).
- Blockers recorded for 0.3, each requested from its crate:
  - crypt-io has no AEAD call that takes the caller's nonce, which sealed auth sections need (`PLAN.md` D-039).
  - lsm-db 1.1 has no checksum on its manifest (a damaged manifest can drop runs without an error) and drops the memtable when a flush fails.
  - txn-db 1.0 needs `drain_through` and its oldest-reader mark for the account-store overlay.
- macOS: store-io 0.4 has no macOS backend (it arrives in store-io 0.5). Direct I/O on macOS waits for it.

## 0.3.0 Core and auth

- Full commit pipeline (snapshot isolation, serializable option, group commit, bounded queue, fsync halt), write classes, snapshots and versioned overlays, checkpoints, log truncation, catalog locks.
  - [x] Group commit with a bounded queue; a failed write, sync, or apply halts writes (`PLAN.md` D-045).
  - [x] Snapshots: `db.read` with versions kept for running snapshots (`PLAN.md` D-052).
  - [x] Checkpoints and log truncation (`PLAN.md` D-056).
  - [x] Audit chain (`PLAN.md` D-057).
  - [x] Session payload, idle limit, and recheck time (`PLAN.md` D-059).
  - [x] Loom models of the table's slots and the commit pipeline's ordering (`PLAN.md` D-063).
- Key hierarchy through key-vault and crypt-io; sealed auth sections.
  - [x] Sealed and padded auth sections in the log (`PLAN.md` D-047).
  - [x] Sealed account records in the account store (`PLAN.md` D-048).
  - [x] Key sources outside the directory and a key check (`PLAN.md` D-053); the OS keychain source in 0.4.
- Hot table, timer wheel, epoch table, tombstones, checkpoints; standing, counters, lockout, audit chain, revocation journal (FR-6, FR-7).
  - [x] Epoch table, `revoke_all`, `rotate` (`PLAN.md` D-049).
  - [x] Standing, failure counters, and lock-out (`PLAN.md` D-050).
  - [x] Fixed-key session table with lock-free reads (`PLAN.md` D-061) and the timer wheel (D-062); `Builder::max_sessions` (D-064).
  - [x] Benchmarks `auth/validate_hit` (1, 1 million; 10 million with `NEX_BENCH_LARGE`), `auth/issue_durable`, `auth/revoke_durable`, `core/commit_throughput`, and `table/get_hit`.
- Moved (`PLAN.md` D-058, D-065): named realms, `commit_serializable`, and catalog locks to 0.4; the revocation journal to 0.5; incremental session-table checkpoints to 0.6.
- **Exit:** James's site signs users in on nex-db. Released 2026-11-07 with this open: the site's adapter to nex-db comes with 0.4, so `examples/site.rs` stands in for it (sign up, sign in, validate, reopen) and runs on Linux, macOS, and Windows in CI. James confirms on his site.

## 0.4.0 Content and adapters

- Types, revisions, statuses, scheduling, locales, route index, redirects, references, reverse index, listings, change feed (FR-9, FR-10).
  - [x] Drafts, revisions, publishing, statuses, visibility; redirects on a path change (`PLAN.md` D-069, D-070).
  - [x] Change feed (`PLAN.md` D-071).
  - [x] Listings by site and type, two orders, cursors (`PLAN.md` D-072).
  - [x] Locales: per-locale drafts, publishing, and paths, fallback chains (`PLAN.md` D-074).
  - [x] Types: declared field kinds, unique fields, singletons (`PLAN.md` D-075, fixed in D-081).
  - [x] Trash, restore, delete with gone routes (`PLAN.md` D-076).
  - [x] References of entity fields, `referenced_by`, and their rules on delete (`PLAN.md` D-078).
  - [x] Page tree (`children`, `ancestors`) and authors with `by_author` listings (`PLAN.md` D-083); descendant paths following a move still to come.
  - [x] Terms as entities, list values, terms fields, and `term` listings (`PLAN.md` D-084).
  - [x] Scheduled publishing and unpublishing per locale (`PLAN.md` D-085).
- [x] `commit_serializable` (from 0.3, `PLAN.md` D-086).
- [x] Named realms and spaces with `RealmPolicy` (from 0.3, `PLAN.md` D-087), and catalog locks (D-088).
  - Blocker recorded: lsm-db 1.1 scans materialize the whole range, so derived indexes stay in memory and are rebuilt at open; a lazy, bounded scan is requested from lsm-db.
- Auth extras (FR-8). Metrics and health hooks.
  - [x] Health and observers (`PLAN.md` D-073); the `metrics` feature (D-093).
  - [x] `account`, `add_identifier`, `remove_identifier` (from 0.3, `PLAN.md` D-066), roles (D-067), `set_password` (D-068).
  - [x] Single-use tokens (`PLAN.md` D-077).
  - [x] Session listing and `revoke_session` (`PLAN.md` D-089), API keys (D-090), recovery codes (D-091).
  - Waiting: TOTP and passkeys need crypt-io 1.5 (HMAC-SHA1, ES256 and RS256 verification); in 0.4 if it is out first, else 0.5 (`PLAN.md` D-092).
- **Exit:** James's site serves its pages from nex-db. Released 2026-11-08 with this open: the site's adapter is built against 0.4, so `examples/site.rs` stands in for it (sign up, sign in, publish, resolve, reopen) on Linux, macOS, and Windows in CI. James confirms on his site.
- Moved to 0.5: TOTP and passkeys (they wait for crypt-io 1.5, `PLAN.md` D-092; a 0.4 patch release if it lands first), devices, descendant paths following a moved parent, sticky posts, `revert`, releases, `get_many`, `Keys::vault`, and assets.

## 0.5.0 Feature complete

- Split auth (FR-11), per-account keys and erasure (FR-12), search (FR-13), backup and restore (FR-14).
  - [x] Split auth: the auth engines in their own process, feature `split-auth` (`PLAN.md` D-104 to D-110).
  - [x] Search: per-locale text index, BM25 over weighted fields, English stemming (`PLAN.md` D-100).
  - [x] Per-account data keys and `erase_account` (`PLAN.md` D-101).
  - [x] Backups and point-in-time restore; revocations survive a restore (`PLAN.md` D-102, D-103).
- From 0.4: sticky entities, `get_many`, outdated translations, `stream`, `add_redirect` and `remove_route`.
  - [x] Sticky entities and `sticky_first` (`PLAN.md` D-097).
  - [x] `Listing::outdated` (D-098); `add_redirect`, `remove_route`, `get_many`, `stream` (D-099).
- From 0.4: TOTP and passkeys (crypt-io 1.5), released in 0.4.1.
  - [x] TOTP, feature `mfa` (`PLAN.md` D-094).
  - [x] Passkeys, feature `mfa` (`PLAN.md` D-095).
- **Exit:** every P0 and P1 item in `docs/API.md` exists. Released 2026-11-09.
- Moved to 0.6: devices, `revert`, descendant paths following a moved parent, releases, assets, `Keys::vault` (P2 or ungraded); the shared-memory channel for split auth (`validate` over the pipe measures about 55 us).

## 0.6.0 Optimisation

- Benchmarks for every hot path with baselines; zero allocations on read hits proved.
  - [x] Session table: cells that never move, one index probe per lookup (`PLAN.md` D-111); token parsing by table (D-112).
  - [x] Published entries cached decoded, `Entry` shares its heap parts (`PLAN.md` D-113); snapshot reads read the store before the overlay (D-114); allocation tests for the read hits (D-115); two snapshot overlay fixes (D-116).
  - [x] Split auth channel: buffered reads, one write per reply (`PLAN.md` D-117).
  - [x] Benchmarks for memory per session and page, recovery, uncached reads, and the standard map comparison (`PLAN.md` D-119); smaller last table chunk (D-118).
- [x] Defence idea: canary routes (`PLAN.md` D-120).
- **Exit:** every performance target met, or the gap recorded with a plan. Released 2026-11-09. Targets not met yet, each with a plan: the session check (warm and at scale), the split-auth check, durable commit latency and throughput on the development machine's disks, route resolution, memory per session, and the session table against a standard map read-only.
- Moved to 0.7: the remaining measurements (overlay flush cadence, sequencer throughput, group-commit window, route index against compiled routers, co-located locales, per-account key unwrap); the preview index for drafts; device-bound sessions; the P2 items moved from 0.5 (devices, `revert`, descendant paths, releases, assets, `Keys::vault`).

## 0.7.0 Hardening

- Fuzz targets for every decoder; attack tests for every threat; soak tests; kill tests on all three platforms.
  - [x] Fuzz entries for every decoder, a cargo-fuzz target, and attack tests (`PLAN.md` D-121).
  - [x] Soak test (`tests/soak.rs`: an hour on Linux, 42,602 rounds); kill tests on Linux, macOS, and Windows in CI (25 rounds each), 1,000 rounds on Linux and 500 on Windows before release.
- [x] Upstream dependency removals adopted (OD-5): error-forge 1.1, wal-db 1.2, lsm-db 1.2 (`PLAN.md` D-123).
- [x] Defence idea: decoy tokens (`PLAN.md` D-122).
- **Exit:** no third-party runtime dependency outside crypt-io's audited cryptography. Met; released 2026-11-10.
- Moved to 0.8: sealed mode, per-operation budgets for admin listings, online re-keying, secure deletion at compaction (the remaining hardening items of the private design), and the items moved to 0.7 from 0.6 (measurements, the preview index, device-bound sessions, the P2 items).

## 0.8.0 Alpha

- [x] API simplified: one-line Tier 1 (`put`, `sign_up`), plain names, one way to do each thing (`PLAN.md` D-124).
- [x] Read replica following the log (FR-15): `ship`, `open_replica`, `receive`; a deterministic simulation of a primary and a replica (`PLAN.md` D-126).
- [x] Verifiable audit export: `audit_export`, signed with Ed25519, feature `audit-export` (`PLAN.md` D-127).
- [x] Split auth: the check over the channel at its target (median 5.6 to 6.0 us on Linux, 11 to 27 us on Windows; `PLAN.md` D-125).
- [x] lsm-db 1.3 and wal-db 1.4 adopted: prefix scans seek (`scan_prefix`); every log segment flushed by a sync and at open.
- [x] Security fixes: guessing defences (D-129), split frames (D-130), session room, key holds, TOTP re-enrolment, and hash cost (D-131). Blocked: sealing the audit chain needs deterministic sealing in crypt-io first; the docs say the chain is plaintext.
- Moved to 0.9 (`PLAN.md` D-128): sealed mode, per-operation budgets for admin listings, online re-keying, secure deletion at compaction, the preview index (`resolve_draft`), device-bound sessions, the P2 items.
- Released 2026-11-12 as 0.8.0.
- **Exit:** two weeks in production on James's site with no data issue, with a follower; runs from the 0.8.0 release.

## 0.9.0 Deploy

What a first production deploy on a shared host needs.

- [x] Features `totp` (pure Rust, no C compiler; builds for musl) and `passkey`; `mfa` is both (`PLAN.md` D-133).
- [x] `issue_session` refuses an account whose standing blocks sign-in (D-134).
- [x] `add_totp` refused while TOTP is on (D-135).
- [x] `Session::id()` (D-136) and `api_keys(account)` (D-137).
- Released 2026-11-20 as 0.9.0.
- [x] 0.9.1: a collection defined after log truncation, then a kill, no longer leaves a database that refuses to open; crash points and a crash-point sweep in CI (D-138).
- [x] 0.9.2: a snapshot from before a commit that deletes an entity reads that entity whole, and a plain `resolve` reads the visible commit (D-139).
- [x] 0.9.3: less heap per content entity: one route version in the map slot, listing rows without the id (D-140).
- [x] 0.9.4: routes from the store behind a bounded cache of 65,536 per space; a commit no longer leaves its keys tracked until the next commit (D-141).
  - Building-block ask recorded: lsm-db point reads decode a whole block into owned pairs on a block-cache miss (about 5 µs); a block searched in place would make route cache misses cheaper.
- [x] 0.9.5: the type index counts kinds without a set of every entity (D-142); `Database::memory` (D-143); versions kept for snapshots capped at 64 MiB, and reclaimed when the oldest snapshot ends (D-144); the memory budget deferred until listings are in the store (D-145).
- [x] 0.9.6: listings read from the store, a page a bounded scan (D-146).
  - [x] lsm-db 1.5 `scan_limit` (the blocker recorded under 0.4): a scan whose cost follows the rows it returns.
- [x] 0.9.7: `Memory` reports what the stores hold now, the ship buffer, and the change feed (D-147); the change feed holds at most 4 MiB (D-148).
- [x] 0.9.8: the stores' write buffers hold keys and values in chunks (lsm-db 1.8, D-149).
- [x] 0.9.9: unique values, the page tree, and schedules read from the store; nothing in memory grows with the number of entities but the search index (D-150).
- [x] 0.9.10: short store scans (children, due schedules, listing pages) start from the block cache (lsm-db 1.9, D-151).
- [x] 0.9.11: `Builder::memory_budget`: one shared block cache, write buffers, and byte-bounded entry and route caches split from one figure across the realms and spaces (lsm-db 1.10, D-152).
- [x] 0.9.12: the stores' block indexes, the part that still grew with the data (about 16 bytes per entity), read in partitions of 64 entries through the shared block cache so the budget bounds them; a top level per run stays in memory, about a 64th of the index (lsm-db 1.11, D-153). wal-db 1.4.2 required, for a log whose files end before its head after a power loss (D-154).
  - [x] lsm-db 1.11: `LsmConfig::cache_index`, index partitions through the block cache, with no change to the run file format. Per-partition bloom filters are not needed yet: nex-db builds lsm-db without them.
  - [x] lsm-db 1.6 (in-place block search on a cache miss) and 1.7 (`Lsm::memory`; a compaction drops the removed runs' cached blocks).
- [x] 0.9.13: sealed mode, the version's defence idea: `Database::seal` drops every auth key from memory and auth calls return `Error::Sealed` until `Database::unseal` fetches the root key again; the mark `auth/sealed` keeps a database sealed across restarts; split auth included (D-155).
- [x] 0.9.14: per-operation budgets for admin listings, the version's defence idea: `RealmPolicy::listing_budget` bounds the items a realm's `sessions`, `api_keys`, and `passkeys` return a minute (10,000 by default), refusals raise `SecurityEvent::ListingBudgetExhausted` (D-156).
- [x] 0.9.15: online re-keying, the version's defence idea: `Database::rekey` and `Replica::rekey` move to a new root key while the database serves calls; the key ring `auth/keyring` keeps the keys that cannot change (digest and audit keys) and the previous encryption keys until nothing is under them; a replica refuses commits under keys it does not hold before writing them (D-157).
- [x] 0.9.16: a limit on the sessions one account keeps, the version's defence idea: `SessionSpec::max_per_account(n)` revokes the account's oldest sessions beyond `n` in the commit that issues a new one, as `RevokeReason::Displaced`, and holds under concurrent sign-ins (D-158).

- [ ] **For 0.9.60: repair at open, reads change nothing.** Since 0.9.22 `read_optional` renames a lone `.next` into place whenever it finds no file, the repair after a crash between the two renames of `write_atomic` (FAT and exFAT, and a crash on any file system between the renames). A read at run time therefore changes the directory while a writer may be between its renames (D-373). Move the repair to the places that take a directory's lock: the open (database, auth directory in the auth process) puts every lone `.next` of the files `write_atomic` writes in place once, flushed, before anything is read; a backup, restore or verify does the same in a backup directory under its lock. After that `read_optional` only reads, and a missing file is missing. `write_atomic` keeps its own `put_next_in_place`, run by the one writer of that file. FAT needs only that the repair runs before the first read after a crash, which the open gives; a `.next` left by a crash while running is found at the next open, as now. Cost: one listing of each directory at open (a few files). Tests: the power-cut tests on the simulated disk with the repair at open, and a read at run time that leaves a `.next` where it is.
- [ ] **First for 0.9.60.** A restore's pass whose removals make a commit larger than 16 MiB refuses the first open, every time (since 0.9.59 with a text that names the size and a later restore point as the way back). It fails closed: the backup is untouched, and a restore to the latest point needs no pass. But a later point may already hold the change the restore was meant to undo. Apply the removals in several commits that each stay under the limit, with a mark of how far the pass got, so an interrupted pass goes on where it stopped and nothing is served until the last is applied; then the limit goes (D-365, D-371).

## 0.10.0 Beta

- [x] Sealed mode, in 0.9.13 (D-155).
- [x] Per-operation budgets for admin listings, in 0.9.14 (D-156).
- [x] Online re-keying, in 0.9.15 (D-157).
- [x] A limit on sessions per account, in 0.9.16 (D-158).
- [x] 0.9.17: `Keys::secret`, a root key supplied by the caller and held only in memory; backups taken after moving off the in-directory key hold no key material (D-159).
- [x] 0.9.18: content encryption at rest under the root key and the key ring: content values and log sections sealed under per-generation keys, an online re-key covering content, and an online, crash-safe, resumable in-place conversion of a plaintext store with progress in `key_status` (D-160). Store keys (paths, index entries) stay readable in this step, documented in `docs/API.md`.
- [x] 0.9.19: secure deletion: files a compaction replaces and the log a checkpoint drops are overwritten before removal (lsm-db 1.12, wal-db 1.5), always on; `Database::compact` forces a checkpoint and a full merge, and with split auth reaches the auth process; it removes the plaintext a conversion leaves in older store files and the log (D-161).
- [x] 0.9.20: keyed store keys: route, unique value, and listing rows keyed by keyed BLAKE3 digests of their names under a per-space index key that re-keys keep (key ring format 2); no range scan runs over the digested parts, so none costs more, and ordered indexes keep working because the times, ids, and orders they sort by stay in the key; a store moves at its first open, and versions before 0.9.20 refuse it afterwards (D-162).
- [x] 0.9.33: `related(id, limit)`: declared relations, then shared terms from the term listing rows; a `related` field detaches a deleted entity by default (D-175).
- [x] 0.9.36: a later backup copies commits before writes wait; one backup at a time per directory (D-180).
- [x] 0.9.37: every revocation's tombstone ends a day after it at the latest (D-181).
- [x] 0.9.38: `Memory::session_bytes`, the session table's heap (D-182).
- [x] 0.9.39: `Feature::DraftReferences`: a draft unchanged since its publish stored as a mark naming the published revision, so a publish writes its fields once (D-183).
- [x] 0.9.40: `Feature::RevisionPolicy`: a revision policy per type with a space default, `Revisions::All` (the default) or `Revisions::Keep(n)`; older revisions removed in the commit that records a revision, never one a locale publishes (D-184). `Error::LogDamaged` (NEX-1016), `preview_log_cut`, and `docs/RECOVERY.md` for a torn record with whole ones after it (D-186). Store directories synced just before lsm-db opens them, and recovery steps for a store whose old manifest names wiped runs (D-188); a failed write or sync stops the database until it is copied, `Error::SyncFailed` (D-189).
- [x] 0.9.41: lsm-db 1.13.2 and wal-db 1.8.2 required, for their power-cut fixes; `Error::StoreDamaged` (NEX-1018) for a store lsm-db refuses while another run may hold its data; no format change, value separation not turned on (D-191).
- [x] 0.9.42: every check a store fails at open is `StoreDamaged` (NEX-1018), matched on lsm-db's error kind; tests for a store with every run zeroed and for a missing manifest (D-192).
- [x] 0.9.43: lsm-db 1.14.0 key-only reads: revision-policy pruning checks revisions by key without reading their bodies, and key-only index scans skip their values (D-193).
- [x] 0.9.45: every supported feature set built, linted, tested, and documented in CI on its own; the auth-only and content-only builds fixed; the value-file write cost stated as measured on Windows only (D-195).
- [x] 0.9.46: a re-key no longer fails commits while it switches keys (D-200); `preview_log_cut` copies the log's `synced` file last (D-199); the format freeze rehearsal and the `docs/STABILITY-1.0.md` draft (D-198).
- [x] 0.9.47: the split auth hello carries a protocol number, with the nex-db version for the error text, and the two processes refuse each other only when the numbers differ (D-201), the last code change the freeze rehearsal left open.
- [x] 0.9.48: wal-db 1.9.0 required with `CutUnsynced` off, and a CI step that keeps it off. It stays off while nex-db writes its log from one thread at a time (D-202, D-203).
- [x] 0.9.49: replicas read every account their primary creates: shipment format 2 carries the per-account data keys the log never holds; replicas are upgraded first (D-206).
- [x] 0.9.51: the split auth process takes a quarter of the memory budget (D-212) and serves audit export (D-214), auth messages 2; the search index numbers its words and documents (D-215); the kill test commits on four writers and its planted-bug leg counts again (D-211).
- [x] 0.9.52: a first backup copies the stores while writes go on and holds writes only at its base and for its last commits; a dump keeps what a write replaces, up to 64 MiB; backup manifest format 2 (D-219).
- [x] 0.9.50: checkpoints on a thread of their own, tested against kills, power cuts on ext4 and XFS, and two planted checkpoint bugs (D-211); failed compactions reported with a running count (D-208); backup dumps read a page at a time (D-209).
- [x] 0.9.44: value files: `enable_value_files(backup_dir)` backs up into an empty directory, then content stores keep values of 8 KiB and more in lsm-db value files; one way, off by default, not for production until power-cut runs on ext4 and XFS cover them; power-cut and crash-point tests; write cost measured (D-194).
- [x] 0.9.35: rotation without growth: a session keeps the two tokens it replaced last, for a day at most; a kept one presented after its successor was used revokes the session (D-177). Directory names made durable at open, wal-db 1.6.1 (D-178). `Keys::vault` on macOS fails closed instead of waiting for a Keychain prompt, key-vault 1.3.1 (D-179).
- [x] 0.9.34: `Keys::vault(name)` behind feature `vault`: the root key from Credential Manager, the Keychain, or systemd credentials through key-vault 1.3's `OsFetch`; no crate but key-vault added (D-176).
- [x] 0.9.32: assets: the `Asset` builder, `Entry::asset()`, `assets_with_hash` from keyed hash rows written with the head, and variants deleted with their original (D-174).
- [x] 0.9.31: sealed audit records, behind `enable(Feature::SealedAudit)` (D-173).
- [x] 0.9.30: content releases, and `Database::enable(Feature)` with the catalog feature mask (D-172).
- [x] 0.9.29: `commit_with` and idempotency keys, behind the explicit one-way step `enable_commit_keys` (D-171).
- [x] 0.9.28: external identities: `link_external`, `unlink_external`, and `find_external` for OpenID Connect and OAuth sign-in, as identifier digests in a domain of their own (D-170).
- [x] 0.9.27: `routes(id)` from path rows written with each route write, and descendants' paths following a moved parent in its locale (D-169).
- [x] 0.9.26: `revert(id, revision)`, the first of the P2 items: an old revision copied into its locale's draft (D-168).
- [x] 0.9.25: device-bound sessions (feature `device`): sessions bound to a P-256 or Ed25519 device key, valid only while a proof of the key holds in the process; one-way once a device is bound (D-167).
- [x] 0.9.24: the preview index: `resolve_draft` answers drafts at their own paths from draft route rows in each content store, written with the head and built at the first open (D-166).
- [x] 0.9.23: `compact_due()` says when a compaction is due after content was sealed or its store keys were moved to keyed digests, from a record in each content store written with the conversion (D-165).
- [x] 0.9.22: files written whole survive a crash on FAT and exFAT: the synced file is renamed to `<name>.next` before it is renamed over the old one, and a read that finds only the `.next` copy takes it (D-164).
- [x] 0.9.21: a re-key finishes on exFAT and FAT: the data key file's handle is closed before the new file is renamed over it, and an open after a crash that left only the new file takes it (D-163).
- Moved from 0.8 (`PLAN.md` D-128): secure deletion at compaction (0.9.19), the preview index (`resolve_draft`, 0.9.24), device-bound sessions (0.9.25), the P2 items.
- [x] lsm-db 1.4 (its data-safety fixes: no run deleted without a manifest, a directory lock, a checked footer, no stale write-ahead log replay), in 0.8.1.
- [x] Seal the audit chain once crypt-io offers deterministic sealing (0.9.31, D-173).
- [x] Format freeze rehearsal; documentation complete; `docs/STABILITY-1.0.md` drafted (after 0.9.45, D-198). Fixtures with every one-way step taken, written by 0.9.48 and `examples/write_fixture.rs`, opened by `tests/upgrade.rs` (D-204); the release before 1.0 writes them again.
- [x] A replica reads accounts created on its primary after its seed backup (found while adding a shipment fixture, D-205): 0.9.49 ships the per-account keys in shipment format 2, which joins the freeze with a fixture (D-206).
- **Exit:** every 0.8 database opens, and a downgrade is refused cleanly.
  - [x] Tested from 0.8.1 fixtures, closed and stopped without closing; 0.8.1 refuses an upgraded database without changing a file, with a message `docs/RECOVERY.md` explains (D-190).

## 0.10.x Review

Before any 1.0 release candidate (`PLAN.md` D-043):

- Revisit every accepted gap, deferred item, known issue, and missed target, and fix it or say why not: the list, with each item's status, is [`REVIEW.md`](./REVIEW.md) (D-207).
- A fresh performance tuning pass.
  - Open trade-off from 0.9.12 (D-153): with a budget smaller than the stores' block indexes, a read spread across a large store costs more (26.2 to 37.8 us at 10,000,000 entities and 64 MiB), since it often reads an index part from the file first. To try: keep the second index level in memory too when the budget has room for it, or a small cache of hot parts per run.
  - A cold resolve at 10,000,000 pages costs 360 us against 42 us at 1,000,000, while a cold get goes from 17 to 23 us (D-218): find out why before 1.0.
  - [x] During a first backup at 100,000 pages one commit in four runs took 517 ms while the backup held writes for 17 ms (D-219): found (D-220). The commit waited in its own log write or sync on a disk busy with other writes; a small synced write to another file waited as long at the same moment. No lock, checkpoint, or backup bookkeeping in nex-db took part. Syncing the store dumps every 8 MiB made it worse and was not taken.
  - Commits wait on the disk while other heavy writes run (D-220): up to 0.39 s after 200 MiB of bulk writes with no backup, 0.12 s during a first backup, 0.56 s while a 2 GiB directory is deleted on the same disk. To try: pacing a backup's store dumps by rate rather than by sync, and log segments that skip the system's write throttling on Windows (a wal-db change, measured first).
    - [x] A first backup's store dumps paced at 128 MiB/s while writes go on (D-221): on Linux, p99 during the backup 1.1 to 1.3 ms against 3.2 to 60 ms; no change on Windows.
    - [x] The stores' background compaction paced (lsm-db 1.15 `compaction_rate`), at a rate measured on Linux with the probe: measured, not taken; no rate changed the waits beyond the order of the runs (D-222).
    - [x] Log segments and Windows write throttling (wal-db), measured first: measured, not taken. An unbuffered log waits as long as a cached one, so the waits are at the drive and no way of opening the log avoids them; write-through costs 30 to 45% of commit throughput (D-230). What helps is in `docs/OPERATIONS.md`.
    - [ ] The commit log on a drive of its own (`Builder::log_dir`), the one change that takes other writers off a commit's path (D-231). Cost: none on the commit path; one more directory locked, synced, and checked at open, and backup, restore, and replicas reading the log where it is.
- [x] An account takes its roles and standing in the commit that creates it, so a sign-up is one commit (D-223).
- [x] A restore before an erasure gives the account nothing back (D-224); a backup of a sealed database restores sealed (D-225); a missing log tail fails the backup, a failed first backup removes what it wrote, a later backup pins the log, and pacing stops past half the cap (D-226).
- [x] A session issued in a commit gives its id there, so a record of it lands in the same commit (D-228).
- [x] A backup says how long writes waited for each of its steps; the ten-times hold test prints it on every run (D-229).
- Only if something needs a listing by directory that a parent can't give: content records listed by the directory of their path. Route and path rows are keyed by keyed digests of their site and path (0.9.20), so no range scan runs over paths; a listing would add one derived row per routed path, keyed by a keyed digest of its directory, so a directory lists in one range scan (directories only, not any string prefix, which would put plain paths in key order). Cost: one more row of about 60 to 90 bytes and one digest per path write, in the same batch (1 to 2 us per write, estimated). On disk: a new tag of derived rows, built from the heads at the first open after a version without them, as path rows were in 0.9.27; nothing existing changes. Until then, a parent entity and `try_children` list one parent's records in one range scan.
- The security and edge-case review run again.
  - [x] Second-factor guessing across challenges, sign-ins that raced a password change, the session table's room, removals after a restore, API keys and their account's standing, quick rotations, what a lock-out or a ban tells, listings per account, redirects and visibility, a damaged data key slot and a re-key past one, a restored database opened without passkeys, links or non-portable paths in a backup, and the re-key guide after a leak (D-234 to D-248).
  - [x] 0.9.56: split auth's read turn and request lengths, passkey sign-in challenges that carry their own time and tag, a session's last use after a clock set back, temporary names and owner-only directories, identifier rows checked against the sealed record, recovery codes counted toward the code lock-out, a failed unseal, a reset's lock-out ends in both parts of apply, work staged after an erasure, a damaged data key slot put back from a backup or erased by id, and backups that keep a whole copy of the data key file (D-249 to D-263).
  - [x] 0.9.57: authenticated state (a keyed digest of each account store's rows, a state record, a record in each backup), plaintext refused wherever it is read, refused opens that change no data, a re-key that starts using the new key at one moment and keeps the previous keys only for values at rest, replicas during a re-key, and re-keys an earlier version left unfinished (D-293 to D-338).
  - Blocker recorded: Windows has no owner-only access list for the database directory without a Windows API call this crate cannot make (D-254); requested from store-io as an additive minor.
  - [x] 0.9.58: a session that ends keeps only the last two tokens its rotations replaced, and a bound session's other replaced tokens end an hour after their rotation, or after the session's proof time if that is longer, instead of a day; unbound live sessions keep the 0.9.55 rule (D-341).
  - [x] 0.9.58: the directory lock is released before its file is closed, so a child process holding a copy cannot keep a reopen out (D-342).
  - [x] 0.9.59: a session rotated and ended in one transaction (`rotate` with `revoke_all`) is trimmed as well, as is one whose new token found no room (D-345). A per-account limit evicts only sessions already in the table, never the one a rotation stages, so it leaves no rotation unlinked.
  - [x] 0.9.59: an unbound session's thief who rotates a stolen token twice, waits an hour and rotates once more drops the owner's token from the chain, so its reuse is missed (also before 0.9.58): stated on `rotate` and in `docs/API.md`, pinned by a test (D-347).
  - [ ] For 0.10: a session token names its session's chain id with a keyed tag, so reuse of any replaced token is found while the session lives; a token without a valid tag stays `Unknown` (D-347).
  - [x] For 0.9.59: a re-key's content pass that goes on where it stopped after a restart (each open starts it from the beginning, about 4,096 rows per checkpoint), and a shipment key per key generation (the shipment key does not change at a re-key, D-333).
  - [x] Also for 0.9.59: one function for the key ring's checks at open, used by the application process and the auth process alike (D-338); the same error with and without split auth when both state files are missing (now `WrittenByOlderVersion` embedded and `Unauthenticated` with split auth); the text of `RekeyUnfinished` names `reauthenticate` as the next step; the upgrade notes name the one directory going back does not take (a replica's in its own 0.9.57 re-key, which 0.9.56 and 0.9.55 report as damaged); and tests for a second re-key refused while one finishes and for going back in the middle of a 0.9.57 re-key; and a crash sweep that opens with split auth (D-349, D-348, D-352; the sweep found D-353).
  - [x] 0.9.59: the stopped-backup unit tests run their cases side by side; the `slow-unit-tests` CI job stays, as a Windows runner's cores are too few to fit them back into the `test` job (D-343).
  - [x] 0.9.59: the TOTP-only CI step runs the unit tests and the integration tests with a `passkey` or `totp` cfg; the whole set runs in long.yml, weekly and on the release commit (D-344).
  - [x] For 0.9.59 (measured, not changed, D-354): the first open after a restore, which reads every restored file once (2.3 to 3.7 s at 265 MB against 1.0 to 1.4 s before), made to hash while the restore writes, or to hash files in parallel, so a large database does not pay the full read twice.
  - [x] 0.9.59, before its release: a restore's pass removes a TOTP secret, a passkey and an API key by their rows and logged digests, never by a record an erasure or damage made unreadable, and raises no event for an account a later commit erases (D-357); every failure of a checkpoint marks, and a checkpoint with writes held stops writes (D-358); an unseal whose pass fails seals again (D-359); a failed-sync mark under its `.next` name counts (D-360); a replica's re-key and receive wait for each other (D-361). A test of random account operations restores to every point and opens each. A clear error for a replica that missed a whole re-key needs the key generation in the shipment's preamble (a new shipment version): 0.10.
  - [x] 0.9.59, found by its release CI: a seal while a checkpoint ran could stop writes until a reopen (since 0.9.57); the keys are now dropped only with checkpoints held off (D-367). A restore's pass staged each update with a scan of what came before; each account's update and epoch raise are now kept by account, and a test counts the pass's work rather than timing it (D-368). The docs of every feature set build in the local gate (D-369). A later backup after a re-key and a re-key back to the same root key is refused as from before a re-key, no longer as a damaged backup record (D-370). A restore's pass larger than one commit may be names the size and a later restore point (D-371). A first backup whose sealed mark goes before it is read ends as a seal's turn, not as a storage error (D-372). A write whose new copy a read put in place between its two renames counts as done, and such a read reads the file once more (D-373). The Windows crash-point job, past its 60 minutes with the split-auth sweep, runs as three jobs side by side (D-374).
- [x] A kill child with a second writer, so the kill test reaches checkpoint races too, its catch rate for the planted `checkpoint_not_durable` bug measured over several CI runs. Its leg counts again once it catches the plant in at least 9 of 10 runs within its time budget (D-211): four writers caught it in 15 of 15 runs, each within its first 130 iterations, and the leg counts.
- A power-cut test that reaches checkpoint races without thousands of acknowledged commits: an outage build with one hold point that pauses a checkpoint while a commit is numbered but not yet applied, and a `dm-log-writes` mark only there. The planted `checkpoint_not_durable` bug then runs under the power-cut test as well (D-211).
- **Exit:** the 1.0 readiness note, for James, lists whatever is still open.

## 1.0.0 release candidates

- **Exit:** two release candidates with no API change between them.

## 1.0.0 Stable

- Full audit recorded; API frozen until 2.0; formats frozen for 1.x. James approves.

## After 1.0

Log engine, blob engine, hot engine, server mode, replica groups, sharding, multi-region (order: OD-4). Each is additive on the frozen API.
