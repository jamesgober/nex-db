# Changelog

All notable changes to `nex-db` are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

## [0.9.59] - 2026-12-30

- A primary's re-key replaces the key that seals shipments to read replicas. Shipments under the new key are version 3, which 0.9.58 and earlier do not read: upgrade replicas first, re-key each replica with the same root key at every re-key of its primary, and let it receive a shipment before the next one.
- A seal while a checkpoint ran could stop writes until the database was reopened (since 0.9.57). No data was lost.
- The first open after a restore to an earlier point applies again what later commits took away in time in proportion to it; it grew with the square of it, and 400,000 password changes ran past the 60 s a commit may take.
- After re-keying back to an earlier root key, a backup into a directory taken before the re-keys reported damage where there was none (NEX-1019, since 0.9.57). It is now refused as a backup from before a re-key, as after one re-key: back up into a new directory.
- A first backup during a seal or an unseal could fail as a storage error ("check the disk, then restart the process") instead of asking to take it again.
- A seal while a backup ran could fail as a storage error, with the same text, and not take effect. No data was touched.
- With split auth, an auth process that ends during a commit no longer leaves the database closed. The split auth protocol is 7: an auth program deployed apart from the application is upgraded with it.
- After a restore to an earlier point, a TOTP secret removed after that point is removed again at the first open; before, it came back. The first open raises `SecurityEvent::RestoreRemovedSecondFactor` for each account whose second factor it removed again. A restored database opened sealed serves no auth call, and refuses a backup, until its unseal has applied these removals, and is sealed again if the unseal cannot; when the seal cannot be written either, the keys are dropped from memory.
- A directory holding `core/SYNC_FAILED.next` alone, which an earlier version opened all the same, is refused at the upgrade with `SyncFailed`: follow its steps in `docs/RECOVERY.md`.
- A crash while a database file was replaced, right after an earlier crash in the same place, could take the only copy of that file. A write now puts the remaining copy in place first.
- An auth operation or session checkpoint written by a newer version is refused as `NewerFormat`, no longer as damage.
- Takes wal-db 1.10 and lsm-db 1.16.

### Changed

- **A re-key replaces the shipment key of read replicas (D-351).** A primary's re-key takes a new shipment key from the new root key; before, the key stayed, so whoever held a previous root key could still seal shipments. A replica re-keyed with the same key takes its previous shipment key and the new one, and the first shipment under the new one makes it the only one, so a replica can still be re-keyed before or after its primary. A replica not re-keyed yet answers `KeyUnavailable` at the first shipment after the primary's re-key, before anything of it is written (before, the commits ahead of the re-key arrived first). Shipments under the new key are version 3, which 0.9.58 and earlier do not read: upgrade replicas first, as before. A replica of this version follows a primary of an earlier version with the shipment key that primary keeps. A replica that receives nothing between two re-keys of its primary holds neither shipment key the primary then uses and cannot take the newer one while its own re-key is unfinished: it answers `KeyUnavailable` and is seeded again (up to 0.9.58 it followed). So re-key each replica at every re-key of its primary and let it receive a shipment before the next one. A replica promoted to primary before it took its new shipment key goes on shipping under the previous one until its own next re-key. A replica's re-key and a shipment it receives wait for each other, so a shipment is opened, and the next shipment key taken, under one root key.
- **A TOTP secret removed after a restore point stays removed (D-356).** A restore to an earlier point applies again what later commits took away; a removed TOTP secret was not among them, so the secret the user or an administrator had removed came back. It is now removed again at the first open, as a removed passkey or device is. A commit that removes a TOTP secret is now in the priority class, like the other removals. The removal is decided by the stored row and needs no key, so it also applies to an account erased later in the same commits, whose data key the erasure destroyed; a removed passkey is found by its row and a revoked API key by the key its commit names, so one damaged record no longer keeps the restored database closed (D-357). A build without the `totp` feature refuses to open such a restored database, and refuses its unseal, rather than keep the secret. A second factor enrolled after the restore point is not given back, so an account that replaced its secret or passkey after the point has none afterwards: the first open raises the new `SecurityEvent::RestoreRemovedSecondFactor { account }` for each account it removed one of and that no later commit erased, so the application can ask for a new enrolment. A crash right after that commit loses the event, and the next open does not raise it again. Realm policies are as at the restore point, stricter or not, and are documented as such: set them again after a restore to an earlier point.
- **An auth operation or session checkpoint from a newer version is a newer format (D-355).** A log section holding an auth operation past the last one this version knows, or a session checkpoint in a later format, is refused as `NewerFormat` (NEX-1015), as a newer catalog is; before it was reported as damage (`Corrupt`), which reads as if a backup had to be restored. The database stays closed either way.
- **A re-key's content pass goes on after a restart (D-350).** A re-key stopped after its switch is finished by the checkpoints, a few thousand values each. Each open started that pass again from the first value; it now goes on from where the last checkpoint left it. The position is kept in the content store, under a name earlier versions ignore.

### Fixed

- **A seal beside a checkpoint no longer stops writes (D-367).** Since 0.9.57, a checkpoint that started after a seal's own checkpoint, and before the seal dropped the keys, found the keys held and then fetched them again for its mark or its session checkpoint. When the seal dropped them in between, the checkpoint failed with `Sealed` and writes stopped ("writes stopped after an earlier failed write") until the database was reopened. No data was lost: every acknowledged commit was in the log, the failed checkpoint cut none of it, and the reopen came back sealed with every write. The seal, its undo, a failed unseal, and the drop of the keys after a failed restore pass now wait for a checkpoint under way, and no checkpoint starts while they drop the keys. Cost: a seal waits for at most one checkpoint to end; after 64 MiB of log a whole seal took 0.03 s on a GitHub-hosted Linux runner and 0.8 s on a Windows one.
- **A restore's pass takes time in proportion to what it applies (D-368).** Each password change or block the first open applied again looked through everything staged before it, so the pass grew with the square of its records: 220,000 password changes took 26 s on a fast PC, and 400,000 ran past the 60 s a commit may take, which refused the open. Each account's last update and epoch raise are now kept by account. On a GitHub-hosted runner (ubuntu-latest and windows-latest, release build), 200,000 password changes now take 0.7 s and 1,760,000 take 5 to 6 s.
- **A backup from before a re-key and back is named as such (D-370).** Since 0.9.57 a backup's record is keyed from the key generation, and a later backup into a directory taken before a re-key is refused because the key check differs. After a re-key and a re-key back to the root key the backup was taken under, the key check is the same again, so the later backup went on, and its record, keyed from the earlier generation, failed its check: `Unreadable` ("the backup record failed a check"), which reads as damage. It is now refused with `Invalid` ("a backup of another database, or from before a re-key: back up into a new directory"), before anything is written, as after one re-key: the key generation in the key ring's header is compared as well. The backup was never damaged: it restores, and opens with the key it was taken under.
- **A file written while a read looks for it (D-373).** A file is written under a temporary name, renamed to its `.next` name, and then to its own name; since 0.9.22 a read that finds no file puts a lone `.next` in place itself, the repair after a crash between the two renames. A read between the two renames of a write therefore took the new copy to its name, and the write's own second rename failed: `Storage` ("replacing a database file", NEX-1008). The sealed mark is written at each seal while a backup may look for it, so such a seal failed with that text and was undone: the database stayed unsealed with its keys and went on serving. The other order answered that there was no file: a read that found none, and then no `.next` because the write had just put it in place, said so; for the sealed mark, "not sealed". A write now counts as done when its second rename finds the `.next` gone and the file holds its bytes, and such a read reads the file once more.
- **A first backup that meets a seal's turn says so (D-372).** A first backup of a sealed database copies the sealed mark. An unseal removes the mark, and a seal renames the copy it writes first, and neither waits for a backup, so a mark gone between the backup's look at it and its read failed the backup with `Storage` ("reading a file to back up", NEX-1008), whose text says to check the disk and restart the process. It now answers `Invalid` ("the database was sealed or unsealed while the backup ran; take it again"), as the backup's later look at the seal's turn does. A failed first backup removes its directory, as before; no data was touched.
- **An auth process that ends during a commit no longer keeps the database closed (D-353).** With split auth, when the auth process ended in the middle of a commit or a checkpoint, the database was marked `SYNC_FAILED`, and the restart that should take it again answered `SyncFailed` until the mark was removed by hand. It is no longer marked: what was not acknowledged is in the log, and the next open replays it. A failed disk write keeps marking it, as before, also when the auth process ended at the same time: every failure of a checkpoint is looked at, not only the first (D-358).
- **The same error with and without split auth for a missing state record (D-348).** With split auth such an open answered `Unauthenticated`; it now answers `WrittenByOlderVersion`, naming the missing record, as without. The split auth protocol is now 7: an auth program deployed apart from the application (`AuthMode::separate_process_program`) is upgraded with it.
- **`RekeyUnfinished` names the next step (D-348).** After the earlier version finishes its re-key, the text now says to run `reauthenticate`, as `docs/RECOVERY.md` does, rather than to open the database.
- **A file written while only its `.next` copy was left (D-346).** A crash between the two renames that replace a database file (the catalog checkpoint, key ring, key check, key file, sealed mark, session checkpoint, backup manifest) leaves the new file whole under its `.next` name, which a read puts in place. A write that came first renamed its own new file over that copy; where that rename is two steps, a crash in it took the only copy. A write now puts the copy in place first.
- **An unseal that cannot apply a restore's removals seals again (D-359, D-362).** A restored database opened sealed applies the removals made after the restore point at its unseal. Only a refusal (`RestoreRefused`) sealed it again; any other error, including a build without `totp` meeting a TOTP removal, left it serving auth with the removals not applied, and other threads were served while the pass ran. Now auth calls answer `Sealed`, and `is_sealed` says true, from the open until the pass has applied them; only the pass itself uses the keys, and an observer it tells is answered as any other caller. After any error of the pass the database is sealed again; when the sealed mark cannot be written either (writes stopped, for one), every key is dropped from memory without a write, and the next open applies the removals before it serves anyone. With split auth the same, through a new message of protocol 7.
- **The end of a restore's pass is one step (D-364).** After the pass that applies a restore's removals had committed, `core/reapply` was deleted file by file. A stop between two of its 16 MiB segments left part of it, and the next open applied that part again: a password replaced after the restore point could work again, with no error, or the database stayed closed (`NEX-1007`) though nothing was wrong. Once the pass's commit is synced, a mark is now written into the folder and synced before anyone is served; a folder with the mark is never read again, and is renamed and then removed. A removal that cannot finish (a file another program holds) is reported as `StorageEvent::LeftoverKept` and finished by a later open. An error while looking for the folder counts as removals waiting: the open, a backup and a re-key fail, and an unseal stays sealed; before, it read as none.
- **A backup is refused until a restore's removals are applied (D-363).** A restored database opened sealed could be backed up before its unseal applied the removals made after the restore point. The backup held the state at the restore point, the removals were not in it, and its restore gave back what they took away (a revoked API key answered `Valid`). Such a backup is now refused with `Invalid` until an unseal applies them, before anything is written.
- **A failed-sync mark left under its `.next` name (D-360).** A crash between the two renames that write `core/SYNC_FAILED` can leave it only as `core/SYNC_FAILED.next`, and the next open took the database. That name now keeps it closed as the mark does; `docs/RECOVERY.md` says to remove both. A directory an earlier version left with that name alone is refused at the upgrade: copy it, follow the `SyncFailed` steps, and check the newest data against a replica or a backup.
- **A checkpoint with writes held stops writes after a failed flush (D-358).** The checkpoint of a first backup that holds writes, including that of each store it copies whole (the auth process's with split auth), and of a re-key, now stops writes and marks the database after a failed flush, as every other checkpoint does.
- **A replica's observer may call back into the replica (D-361).** A re-key told observers with the replica's receive lock held, and a receive its storage events, so an observer that called `receive` or `rekey` waited on itself. Both are now told once the lock is let go. A replica's re-key waits at most 5 seconds for a receive under way (its sender may have stalled) and then answers `Busy`, with nothing changed.
- **A restore's pass that runs out of time says so (D-366).** The pass that applies again what the commits after a restore point took away is one commit, and a commit may run for at most 60 s. A pass longer than that answered `Conflict` ("retry later"), which no retry cured. It now answers `Invalid` on "restored database", saying the time ran out, that nothing was applied, that the backup is not damaged, and that a restore to the latest point applies nothing again.
- **A restore's pass too large says so (D-371).** The same pass may not make a commit larger than 16 MiB. Past it the open answered `Invalid` on "commit" ("larger than 16 MiB"), which named neither the restore nor a way back. It now answers `Invalid` on "restored database", saying the size was reached, that nothing was applied, that the backup is not damaged, and to restore again, into a new directory, to a later point, the latest of which applies nothing again.
- **A session rotated and signed out in one transaction (D-345).** A `rotate` and a `revoke_all` for the same account in one commit left the tokens the session's earlier rotations replaced in the session table until their own time, up to a day. They now go but the last two, as when any session ends.

### Documented

- **Reuse of a token of a session without a device key (D-347).** A stolen copy of such a session's token is noticed only if its owner comes back within about an hour of the thief's last burst of rotations; after that the owner's token reads as `Unknown`. Bind sessions to a device key where that matters; without one, a shorter idle limit and lifetime bound how long a stolen session can be used. See `AuthTx::rotate`.
- **What `Content::resolve` answers for a deleted or moved entity.** A deleted entity's paths resolve as `RouteKind::Gone` and a moved entity's old path as `RouteKind::Redirect`, both naming that entity: only `RouteKind::Page` means it is served there.

### Known issues

- The first open after a restore to an earlier point applies again, in one commit, what the commits after that point took away, and a commit may not be larger than 16 MiB. Past that the open fails with `Invalid` on "restored database", naming the size; nothing is applied and the backup is not damaged. Measured on GitHub-hosted runners (ubuntu-latest and windows-latest): 60,000 accounts that each changed their password after the point fit and 70,000 did not; 350,000 sign-outs of sessions from before the point fit and 400,000 did not. The way back is to restore again, into a new directory, to a later point, which applies less again; the latest point applies nothing again. A later point can include the change the restore was meant to undo. The same open is limited to 60 s, which is no longer reached first: on a GitHub-hosted runner 1,760,000 password changes of 1,000 accounts took 5 to 6 s.

## [0.9.58] - 2026-12-27

- Sessions keep fewer entries in the session table: a session bound to a device keeps the tokens it replaced for an hour, or as long as a proof of it holds if that is longer, instead of a day, and a session that ends keeps only the two it replaced last.
- On Unix, a database reopened at once by a program that starts other processes is no longer refused as locked.
- Upgrade at any time; nothing to do. The file format did not change, and going back to 0.9.57 works.

### Changed

- **Fewer session table entries for bound sessions and ended sessions (D-341).** A session bound to a device now keeps a token its rotations replaced, past the last two, for an hour after its rotation, or as long as a proof of the session holds if that is longer, instead of a day; rotations within that time keep it too. A session keeps at most 64 replaced tokens, as before: past that the oldest goes, even within its time. A session that ends (revoked, signed out everywhere, evicted for a newer one, or past its expiry or idle limit) now keeps only the two tokens it replaced last. A page that proves its device every four minutes holds 16 entries while it proves and 3 an hour after it stops, where 0.9.55 to 0.9.57 kept the 16 for a day; a visitor who signs out leaves 3. On those versions the default table of 1,000,000 entries filled at about 55,000 such visitors a day, and a full table refuses new sign-ins.
- **No longer reported.** These tokens now read as `Validation::Unknown` instead of `Revoked { reason: Rotated }`, and raise no `SecurityEvent::RevokedSessionPresented`:
  - for a session bound to a device, a copy of a token presented after that time, past the last two. A bound session is rotated only while a proof of its device holds, and a copy rotated under that proof works only until the proof ends, so after that time such a copy gives nobody the session. This holds when the application rotates a bound session only right after a proof (see `AuthTx::rotate`);
  - for any session that has ended, a copy of a token older than the two it replaced last. So a thief who rotates a stolen token three times and then signs out leaves the owner's copy reading `Unknown`, with no event: the thief can choose to end the session. The session is still ended, and a copy of a token the owner holds can no longer use it.
  - Unbound sessions that are still live keep the rule of 0.9.55, so every reuse found before is still found for them.
- A database written by 0.9.55 to 0.9.57 may hold many day-long entries of replaced tokens. They are not shortened at the upgrade: the links between a session's tokens are not saved in a checkpoint, so these entries run out within a day of their rotation. Nothing to do. The file format did not change.

### Fixed

- **On Unix, a database reopened at once could be refused as locked (D-342).** The lock on a database directory belongs to the open lock file, and a child process holds a copy of every open file from its start until it runs its program. A program that starts other processes (split auth does) and opened a database right after closing it could get `Error::Locked` (NEX-1006) for a moment: up to 348 of 2,000 opens in a test beside a thread starting processes. The lock is now released before the file is closed, which lets go for every copy at once; none of the 2,000 opens is refused. Windows, and builds with Rust older than 1.89 (which lock with a process id file), were not affected.

## [0.9.57] - 2026-12-27

- A security release: the database now notices many changes made to its files, or to a backup's files, by someone who can write them but does not hold the key, and stays closed.
- Every database should upgrade. From 0.9.55 or 0.9.56 it is one step (Upgrading, below). Finish any re-key under way before you upgrade, and upgrade the primary and every replica before the next re-key.
- The first open after the upgrade is refused (`Unauthenticated`) until you run `reauthenticate` once, on a directory you know to be intact.
- Backups made before 0.9.57 are not added to: start new backups in an empty directory.
- Going back to 0.9.56 or 0.9.55 works; coming forward again needs `reauthenticate` once more.
- It also fixes a rare fault that could leave a database closed after a stopped re-key.

### Upgrading

- **The first open of a database an earlier version wrote answers `Error::Unauthenticated` (NEX-1021).** That is expected, once per database. If you know the directory is intact, run once, with the database closed (`dev/PLAN.md` D-296, D-305, D-325):

  ```rust
  let accepted = nex_db::reauthenticate("data/site", keys)?;
  ```

  It checks the whole directory first and writes last, so if it is stopped part way you run it again. A refused run changes no data; like any open, it first finishes what a stop left in the log (a torn tail cut, unsynced bytes written again, its synced mark) and removes temporary files and a stale lock file, and it can complete a key check a stop left unfinished. It raises `SecurityEvent::Reauthenticated` and returns each store it accepted. Then open as usual. If you do not know the directory is intact, do not run it: it would accept a change made by someone else. Restore a backup taken before the change instead. There is no dry run; to see what it answers, run it on a copy first. It is needed once per database at the upgrade from 0.9.56 or earlier: every database an earlier version wrote answers `Unauthenticated` at its first open. The database is closed while it runs, so the application is stopped for that time. It reads the whole directory, so the time grows with the size of the database. Measured on Windows with a release build: 1.1 to 2.1 s for a database of 1,000 accounts with 5 sessions each and 5,000 pages of about 2 KB (32 MB on disk), and 6.2 to 8.6 s for ten times that (265 MB); a plain open of the same directories takes 0.15 to 0.3 s and 0.9 to 1.3 s.
- **Finish a re-key before upgrading.** With the version you run now, open the database under the new key and call `encrypt_content()` once (`compact()` without the `content` feature); then `db.key_status().unwrap().finishing()` is `false` (`dev/PLAN.md` D-330, D-336):

  ```rust
  let db = nex_db::Database::builder("data/site").keys(new_keys).open()?;
  db.encrypt_content()?;
  assert!(!db.key_status().unwrap().finishing());
  ```

  Opening and closing is not enough when the database holds much content, and without the `content` feature it does not finish the re-key at all. With split auth `key_status()` reports nothing: after `encrypt_content()` returns, open the database once with that version without split auth, under the same keys, and check `finishing()` there. A database whose re-key an earlier version began and did not finish is refused by 0.9.57, under `reauthenticate` too, with `Error::RekeyUnfinished` (NEX-1026), before any store is opened (no data is changed): finish it this way with that version, then upgrade. A re-key 0.9.57 began is never refused this way. A replica in the middle of its re-key finishes once it has received a commit under the new key from its primary.
- **Upgrade the primary and every replica before a re-key.** A 0.9.57 replica of a 0.9.56 primary can stop at the primary's re-key (`Unreadable`, "past the re-key's switch") and must then be seeded again from a new backup. A 0.9.57 primary is not affected (`dev/PLAN.md` D-333, D-334).
- **From 0.9.55, upgrade straight to 0.9.57**, in one step:
  1. Finish any re-key under way (above), on the primary and on every replica you upgrade.
  2. Only if the database may hold content from before 0.9.18: seal it with 0.9.56 first (next point). Otherwise no 0.9.56 step is needed.
  3. Stop the application, replace the build with 0.9.57.
  4. Run `reauthenticate` once (above), then start the application.
  5. Start new backups in an empty directory (see backups below).
  Everything 0.9.56 changed applies too: read the 0.9.56 notes' "Upgrading" (`Unreadable`, owner-only directories on Unix, restore locks, split auth protocol 5).
- **Content from before 0.9.18, and data written by 0.1 or 0.2 in plain form, is refused** (`Corrupt`), under `reauthenticate` too: plaintext cannot be told from a value written without the key. A database that still holds plaintext content (one started on 0.8.1, or never sealed) must be sealed first: open it with 0.9.56, run `encrypt_content` and `compact`, close it, then upgrade. On 0.9.56, `db.key_status().unwrap().content_sealing()` is `false` once nothing is left to seal. Plain auth data from 0.1 or 0.2 has no way forward (`dev/PLAN.md` D-293, D-297).
- **Backups made before 0.9.57 have no record and answer `BackupBeforeAuthentication` (NEX-1023)**, both for a later backup into them and for `restore`. Start new backups in an empty directory. To restore an old backup, use a copy you trust: `restore_unauthenticated`, then `reauthenticate` the restored directory (`dev/PLAN.md` D-298).
- **One flipped bit in a backup's copy of a key file now refuses the whole restore** (`Corrupt`, naming the file), where 0.9.56 refused only the account it held. Restore with `restore_unauthenticated` from a copy you trust, `reauthenticate`, then repair that account's slot (`docs/RECOVERY.md`) (`dev/PLAN.md` D-298).
- **Going back to 0.9.56 or 0.9.55 works.** 0.9.56 and 0.9.55 open a database 0.9.57 wrote, and add to its backups. Coming forward again, the first open answers `WrittenByOlderVersion` (NEX-1022), and a backup an earlier version added to answers `BackupExtendedByOlderVersion` (NEX-1025): run `reauthenticate` on the database, and start a new backup directory. A re-key run by 0.9.56 also ends in `WrittenByOlderVersion` (`dev/PLAN.md` D-296).
- **Split auth is now protocol 6**: an auth program deployed apart is upgraded with the application, as in 0.9.56. Stop the application, replace both builds, start it (`dev/PLAN.md` D-301, D-317).
- **Extra time at open**: each account store is read once at open to check its digest. Measured on Windows with a release build: +130 to 170 ms at 100,000 accounts; at 1,000 accounts it is lost in the noise. A commit's time did not change (password change on 100,000 accounts with a 4 MiB cache, p50 2.2 to 4.1 ms on both versions) (`dev/PLAN.md` D-294, D-337).
- **The first open after a restore reads every restored file once** to check it against the backup's record, before any store opens. This happens once per restore, and the time grows with the size of the database. Measured on Windows with a release build: 0.4 to 1.2 s for the 32 MB database above, against 0.2 to 0.4 s for 0.9.56, and 2.3 to 3.7 s for the 265 MB one, against 1.0 to 1.4 s.
- **A re-key holds writes once, briefly,** while it writes every store to disk and the records for the new key. The longer work (the new copies of the data key files, and counting each account store) runs before that, while writes go on. Measured on Windows with a release build at 100,000 accounts, with one account created at a time beside it, five runs: the re-key took 1.25 to 1.37 s, and the longest single commit during it took 153 to 257 ms (26 to 35 ms before it). It can run on a live site (`dev/PLAN.md` D-315, D-319).
- **A re-key now refuses an account store that was changed while the database ran** (`Unreadable`), before it writes anything. So does a backup (`dev/PLAN.md` D-308).
- **A re-key keeps the previous keys until the stores show nothing is left under them.** At the checkpoint that ends a re-key, every account store and content store is read once more; a value still under the previous key keeps it, and the re-key goes on at the next checkpoint. Estimated cost: about as long as the open's read of the account store (0.1 to 0.2 s at 100,000 accounts), with writes going on (`dev/PLAN.md` D-332).
- **A read replica in the middle of its own re-key** (re-keyed before its primary, and not yet sent a commit under the new key) opens only as a replica: a normal open answers `RekeyUnfinished` (NEX-1026) before any store is opened. To make it the primary before then (a failover), run `reauthenticate` on it with the new key, only when its files are known to be intact; it drops the previous key for the log, so commits the old primary made before it moved to the new key and the replica had not received are never read. Then open it as usual (`dev/PLAN.md` D-333, D-338).
- **A re-key that fails after it wrote the key ring stops writes**, as any failed write does: the next open answers `SyncFailed` until the cause is fixed and `core/SYNC_FAILED` removed (`docs/RECOVERY.md`). It then takes the new key only and finishes the re-key; the previous key is refused (`dev/PLAN.md` D-327).
- New errors: `Unauthenticated` (NEX-1021), `WrittenByOlderVersion` (NEX-1022), `BackupBeforeAuthentication` (NEX-1023), `AlreadyAuthenticated` (NEX-1024), `BackupExtendedByOlderVersion` (NEX-1025), `RekeyUnfinished` (NEX-1026). New event: `SecurityEvent::Reauthenticated`. `Error` and `SecurityEvent` are `#[non_exhaustive]`, so a match already has a catch-all arm (`dev/PLAN.md` D-296, D-330).

### When `reauthenticate` is needed

- The first open after upgrading from 0.9.56 or earlier.
- After going back to 0.9.56 or 0.9.55 and coming forward again, or after a re-key run by 0.9.56 that has finished (one that has not finished is refused until it has; see Upgrading).
- To make a replica in the middle of its re-key the primary (see Upgrading).
- A directory restored with `restore_unauthenticated` (a backup made before 0.9.57, or one whose key file copy is damaged).
- Never after a crash: a stop at any point, in a commit, a checkpoint, a re-key, a backup, or `reauthenticate` itself, opens without it.
- Never on a directory you do not know to be intact.

### What this protects against, and what it does not

See `dev/PLAN.md` D-300, D-310 and D-311 for the accepted limits.

Detected, when someone who can write the database's files but does not hold the key makes the change. The database stays closed:

- A row of an account store added, removed, or put back at an older value (a second factor removed, an identifier pointed at another account, the policy row changed). Each account store keeps a keyed digest of all its rows; a mismatch keeps the database closed (`WrittenByOlderVersion`).
- A store copied back from an older copy, or emptied: a state record (`auth/state`) holds each store's position and the catalog's digest.
- Plaintext where sealed data belongs, in the auth stores and log, and in the content stores and log.
- A backup's files changed: each backup keeps a record (`AUTH`) with the digest of every file it wrote and of its log, and `restore` checks every file it reads.

During and after a re-key (moving the database to a new key with `rekey`):

- A re-key starts using the new key at one moment, when it writes the new key ring; from then on only the new key opens the database. After that moment the previous key is kept only to read what was already stored under it (account data, the data key file, and content), until the re-key has sealed those again under the new key. Nothing sealed with the previous key after that moment is accepted as a new or changed state: such a state record, account row, or session checkpoint is not read, and such a part of the log keeps the database closed.
- A replica re-keyed before its primary keeps the previous key for the log until the first commit it receives under the new key, in any realm or content space; that moment then counts for all of them and is written to disk before the next commit is applied. A primary stopped right after it moved to the new key marks every realm when it next opens, so its replicas learn the moment in each.
- Once the re-key has finished, a key ring from before it, put back, keeps the database closed.
- Content values are sealed again under the new key one by one after that moment. Until each has been, it is read as stored, so whoever holds the previous key and can write the files can change it in that time. Every 0.9 version so far has this; a later version closes it. What you can do: keep the directory writable only by the application's account, and follow the re-key with `key_status` until it reports it has finished.
- Backups taken before a re-key still open with the previous key, and whoever holds the previous key can still read them. What you can do: after a key may have leaked, restore each older backup into a new directory and re-key it, or destroy it.

Not detected. Each case says what it means for you and, where there is one, what you can do:

- **The whole directory put back from an older copy.** The database cannot tell an older copy of itself from the current one: it opens as it stood then, and everything since is gone, including bans, revoked sessions, and changed passwords. What you can do: keep the directory writable only by the application's account.
- **A single recent change undone.** Someone who can write the files can make one change disappear, such as a ban, a revoked session, or a changed password, while every change after it stays. Records of the log are not yet tied to the one before them. What you can do: keep the directory writable only by the application's account.
- **Files from another copy of the same database.** A restored backup, a staging copy, or any copy of the directory shares this database's id and key, so its account files count as this database's own: a password set in that copy works here once those files are put in. What you can do: re-key every copy that is used apart from the database; a re-key gives it keys of its own.
- **An older data key file.** It is in no record: the database opens, and the accounts created since cannot be read (their checks fail). What you can do: keep backups outside the database's directory, so you can restore.
- **Catalog changes in the recent log.** A catalog change, such as a realm's policy, added to the log since the last checkpoint is not detected. What you can do: keep the directory writable only by the application's account.
- **Content put back at an older value.** One content value, or a whole content store, put back from an older copy opens: content values are sealed one by one, with nothing over the whole store. What you can do: keep the directory writable only by the application's account, and keep backups outside it.
- **Split auth in a build without the `content` feature** keeps no state record, so no backup record either. Each account store still checks its own rows, but a store or the catalog put back from an older copy, and the state record removed, are not detected (`docs/API.md`). What you can do: build split auth with the `content` feature.
- **A restored directory's log shortened before its first open.** It opens as a restore to that earlier point, without the later changes. Any other change to that log is refused at the first open. What you can do: open a restored database right after restoring it.
- **Files saved during a re-key and put back after it.** Someone who also holds the previous key can get changed content accepted this way, losing the account changes made since. Earlier versions have the same limit, more widely. What you can do: keep the directory writable only by the application's account while a re-key runs.
- **A replica's own directory saved before it learned that its primary moved to the new key.** Put back as that replica's directory, it accepts log parts under the previous key from someone who holds that key and can write its files, until the replica next learns the moment from its primary. What you can do: keep the directory writable only by the application's account.
- **The shipment key does not change at a re-key.** Someone between a primary and a replica who holds the previous key can send the replica commits under it until the replica has learned that the primary moved to the new key. What you can do: carry shipments over a channel that authenticates both ends.
- **The audit export signing key and the audit chain's key do not change at a re-key**: whoever holds a previous root key can still sign an export that verifies. An audit chain written again from its start is refused when it is read. What you can do: treat exports signed after a key may have leaked as unverified.
- **Anyone holding the current key** can write everything, and nothing here detects it. What you can do: keep the key outside the database's directory, and re-key if it may have leaked.

### Fixed

- Someone who could write the database's files could change account rows (remove a second factor, point an identifier at another account, put a password back at an older value) or copy a store back from an older copy, and the database opened. Each account store now keeps a keyed digest of all its rows, and a state record holds each store's position and the catalog's digest (`dev/PLAN.md` D-294, D-295).
- Plaintext planted in an auth row, an auth log section, a content store, or a content log section was read as data. It is refused wherever it is read (`dev/PLAN.md` D-293, D-297).
- A backup's files could be changed without the key and restored. Each backup now keeps a record that `restore` checks, and a restored database's first open checks the files once more before it opens (`dev/PLAN.md` D-298, D-306, D-324).
- A refused open could change a file: it cut each realm's audit chain back to its last checkpoint. A later open wrote those records again from the log. Versions 0.3 to 0.9.56 have this. A refused open now changes no data; like any open it first finishes what a stop left in the log (a torn tail cut, unsynced bytes written again, its synced mark) and removes temporary files and a stale lock file, and it can complete a key check a stop left unfinished (`dev/PLAN.md` D-312).
- No normal use is known to cause this: a re-key stopped right after it wrote the new key ring could leave a database that no open would take (`KeyUnavailable`). It took three things together: the last commit before that moment changed accounts, the re-key stopped there (a crash or a kill), and a checkpoint then cut the log before any commit since the open. The open then read that last commit with a key the re-key had already dropped. Versions 0.9.15 (the first with re-keying) to 0.9.56 have this. No public call of 0.9.55 or 0.9.56 was found to end a re-key that way: a commit, `encrypt_content`, `compact`, a close, a seal, or a backup after the stop each finished the re-key or left it finishing. An open now skips a commit the stores already hold (`dev/PLAN.md` D-313).

  To open a database stuck this way: upgrade to 0.9.57, run `reauthenticate` once with the new key (the one the re-key was given), then open with that key. Nothing is lost: the commit it could not read is already in the stores. A backup taken after that restores and opens.

### Added

- `nex_db::reauthenticate(path, keys) -> Result<Reauthenticated>`, `Reauthenticated::stores`.
- `nex_db::restore_unauthenticated(backup_dir, into_dir, point)`.
- `HoldSteps::in_flight()`: of a backup's hold, the wait for a commit in flight to be synced.
- The errors and event listed under Upgrading, among them `Error::RekeyUnfinished { replica }` (NEX-1026).

### Changed

- Each database has an id (`auth/id`, 16 random bytes), bound into every record that authenticates it. Backups copy it (`dev/PLAN.md` D-295, D-321).
- A new database writes its state record at its first open, before its first commit (`dev/PLAN.md` D-303).
- The records that authenticate the files are keyed from the current key only, and from its number, so a re-key back to a secret used before does not make older files count again. A re-key writes the records and data key files for the new key before it starts using it, with every store written to disk and writes held for that time, and marks in them when it has finished. From then on the key ring keeps the previous keys only to read what was already stored. A replica records the moment its primary moved to the new key as soon as it learns it (`dev/PLAN.md` D-304, D-314, D-316, D-320, D-322).
- The first open after a restore to the latest point checks the log the restore wrote against the backup's record (`dev/PLAN.md` D-324).
- `reauthenticate` writes the state record last, refuses a key ring from before a finished re-key, and does not take a previous key (`dev/PLAN.md` D-323, D-325).
- An audit export refuses a chain whose end differs from the one the database holds (`dev/PLAN.md` D-326).
- Filter files of lsm-db's optional `bloom` feature beside a store are removed at open, whatever the case of their names (`dev/PLAN.md` D-329).
- A content store's sealed mark is written only by a pass that went through the whole store; a missing mark never counts as done, and none is written or believed while a re-key's previous keys are held (`dev/PLAN.md` D-331).
- A replica's key ring says when its re-key has not learned where its primary moved to the new key (key ring format 3, written only then; 0.9.56 and earlier report it as damaged) (`dev/PLAN.md` D-333).
- A backup's copy of an account store counts the digest again from what it writes, and refuses on a mismatch (`dev/PLAN.md` D-308).
- `docs/RECOVERY.md`: the new errors, `reauthenticate`, old backups, plaintext, a re-key that has not finished, and what is not detected. `docs/API.md`: what is authenticated and what is not ("What the checks do not detect"), split auth without `content`, re-key, and the failover step for a replica in the middle of its re-key.

## [0.9.56] - 2026-12-24

A security release. Split auth no longer stalls when long requests meet or when many sign-ins arrive at once, and a stranger can no longer keep anyone's passkey sign-in from finishing. Identifier rows, recovery codes, and the files the database replaces are checked more closely, a damaged slot in the data key file can be put back from a backup, and a record that fails a check in a running database gets an error of its own. Upgrade.

### Upgrading

- **A record that fails a check while the database runs now answers `Error::Unreadable` (NEX-1019), not `Corrupt`.** `Corrupt` (NEX-1007) now means only that the database, or a backup being restored, stays closed: it comes from `open`, `open_replica`, `restore`, and `preview_log_cut`. Code that matches `Corrupt` on the answers of a running database must match `Unreadable` as well. `Unreadable`'s text says what to do: answer that call as failed, keep the database running, and do not restore a backup because of it (`docs/RECOVERY.md`).
- A database can go back to 0.9.55. Replicas and their primary can be upgraded in either order. A passkey sign-in started under 0.9.56 and finished after going back to 0.9.55 fails, and the person starts again; one started under 0.9.55 finishes under 0.9.56.
- Split auth: the auth messages are now protocol 5. An auth program deployed apart (`AuthMode::separate_process_program`) is upgraded with the application: a 0.9.55 auth program and a 0.9.56 application refuse each other, either way round, when the auth process starts (`Error::Storage`, naming both sides' messages and versions), and the database is left as it was. Stop the application, replace both builds, then start it. With `AuthMode::separate_process()` the two always match.
- On Unix the database now makes every directory it creates owner-only (0700): the database directory, parents it creates (for `/srv/site/db`, `/srv/site` too), and new backup directories. It narrows `auth` to 0700 at open when the process's user owns it. A backup job or monitor that runs as another user in the group loses access to those directories: give it its own access, or run it as the database's user. A directory or key file that group or others can read is reported at each open as `StorageEvent::OpenToOthers`, not changed, and nothing here fails an open.
- With split auth, a burst of sign-ins larger than the processors can hash now answers `Busy` sooner (see Changed): retry after a short wait, as for any `Busy`.
- **A restore to a point before the latest can now be refused for an account that was erased:** `Error::RestoreRefused` (NEX-1020), naming the account. It happens when the account changed after that point and was erased while a later backup into the directory ran, and that backup stopped after copying the key file and before adding its log (its slot is cleared there, its erasure not yet in the log). 0.9.55 opened such a restore. Restore to the position the error names, or to `RestorePoint::Latest`, which is never refused; nothing is lost. A job that restores to the last point it checked, rather than the latest, should fall back to the latest on this error. The next backup into the directory that finishes ends it (`dev/PLAN.md` D-290).
- `restore` now takes the backup directory's lock before it reads anything there. It waits up to 30 seconds for a backup into that directory, then answers `Error::Locked`. A backup into a directory that a restore is reading answers `Error::Locked` (NEX-1006) and changes nothing: treat it as busy and run it at the next turn. Two restores from one backup now run one after another. A backup on read-only storage could not be restored in place before either; restore it from a copy.
- A restore now refuses a backup whose copy of a store ends in a damaged or cut-short record: `Error::Corrupt` (NEX-1007) naming the store. Nothing is written into the target directory, and the backup is left as it was; 0.9.55 restored without that row. Restore from another backup, or repair the disk and copy the backup again. A restore may still tidy the end of the backup's log: it writes again, unchanged, the bytes past the log's synced mark, and cuts an unfinished last record, the part of a later backup that stopped. If the log's last record is damaged, a restore to `RestorePoint::Latest` cuts it too and reaches one commit less than the backup holds: compare the position `restore` returns with the one the backup returned, or restore to a known position, which is refused when the backup no longer holds it (`dev/PLAN.md` D-292).
- Answers that change: see Changed. `StorageEvent` gains `OpenToOthers`, `DataKeySlotDamaged`, `UnreadableRecord`, and `LeftoverKept`, and `SecurityEvent` gains `RecoveryCodeFailed` and `IdentifierMismatch`, and `Error` gains `RestoreRefused` (see Fixed); all three are `#[non_exhaustive]`, so a match already has a catch-all arm.

### Fixed

- **Split auth could stop all writes when two long requests met.** With both pipes full, the request reading the answers could hand that turn to a request still writing; the auth process then waited to send its answers, the write never ended, and after two minutes the auth process was ended and writes stopped. The turn now goes only to a request that has sent its whole request, and a request carries no value longer than the auth process accepts for it (`dev/PLAN.md` D-249, D-250, D-268).
- **With split auth, a flood of sign-ins could hold every worker of the auth process,** so commits and session checks nearly stopped while it lasted. Waiting sign-ins now never take the last workers (`dev/PLAN.md` D-256).
- **A stranger could keep anyone's passkey sign-in from finishing** by asking for challenges until every sign-in's was pushed out of the shared table. A sign-in challenge is now not stored: it carries its own time and a keyed tag, and its use is recorded in the sign-in's commit as before (`dev/PLAN.md` D-251).
- **Someone who could write the account store's files could point their own identifier or external login at another account** and sign in there by that login, or by a single-use token sent to their own address. An identifier row is now believed only when the account it names lists it in its sealed record; one that does not answers `Unreadable` and raises `SecurityEvent::IdentifierMismatch` (`dev/PLAN.md` D-255).
- **An account from before 0.5 whose data key slot was damaged signed in on its password alone,** as its second factor and recovery codes read as none. They now answer `Unreadable`, and a code check and a recovery code fail (`dev/PLAN.md` D-271).
- **Recovery codes could be guessed without limit by someone who had the password.** Wrong recovery codes now count toward the same lock-out as wrong TOTP codes, and each raises `SecurityEvent::RecoveryCodeFailed` (`dev/PLAN.md` D-257).
- **A file the database replaces was written through a fixed temporary name, following links.** Something placed at `catalog.tmp` (or the name of another such file) beforehand was written through or truncated. Each replaced file is now written under a new random name opened with `create_new`. What a crash leaves is removed at open from the database's `core`, `auth`, and realm directories, by exact name, once the directory is known to hold a database; never from the database's own directory, and a file that cannot be removed is reported (`StorageEvent::LeftoverKept`), never a reason to stay closed (`dev/PLAN.md` D-253).
- **A session could outlive its idle limit after the clock was set back,** by as much as the clock had run ahead, and `idle(Duration::MAX)` made a session that could not be listed, counted, or ended by its id (`dev/PLAN.md` D-252, D-267).
- **An unseal that failed part way left the realms it had opened holding their keys** while the database reported itself sealed. They are sealed again (`dev/PLAN.md` D-258).
- **A crash between the two saves of a checkpoint could bring back a lock-out that a new password had ended** (`dev/PLAN.md` D-260).
- **An unseal and a checkpoint saving the session table at the same moment could save it with the older mark,** so a session ended in between was valid again after the next open. The mark is now read and written under one lock and never lowered (`dev/PLAN.md` D-274).
- **One API key row that failed its check stopped every key listing in its realm and every erasure,** and a database with such an erasure in its log no longer opened. The row is now left out and reported (`StorageEvent::UnreadableRecord`); a database 0.9.55 left that way opens with 0.9.56 (`dev/PLAN.md` D-265).
- A password reset ended a lock-out by wrong codes and started the day's count again. The day's count now stays: thirty wrong codes a day, and one more for each reset after them. A form that takes a recovery code should ask for the password first (`docs/API.md`, `dev/PLAN.md` D-260).
- Within one commit, a session, API key, single-use token, passkey, or device made after the account's erasure was dropped without an error. It now answers "no such account" (`dev/PLAN.md` D-259).
- A long compaction in split auth could end the auth process: it waited two minutes, as a short request does. It now waits as long as a checkpoint.
- An account whose data key slot was damaged could not be erased, and the re-key waited for good. See Added; a re-key now also clears a damaged slot that belongs to no account (`dev/PLAN.md` D-261, D-262, D-266).
- **After a restore that 0.9.55 opened without an account's data key, that account could take an identifier away from another account.** Its record could still list an identifier it had taken off after the restore point, which another account then signed up with; when the first account removed that identifier, or was erased, the other account lost it and could no longer sign in by it. Removing an identifier, and an erasure, now take an index entry away only while it names that account (`dev/PLAN.md` D-291).
- **A restore could leave out a row of a store without a word** when storage damage had cut short the last record of the backup's copy of that store, an account record among them: the restore cut the record, in the backup too, and opened. It now refuses with `Corrupt` naming the store, before anything is written, and reads the backup's copies of the stores without writing to them (see Upgrading) (`dev/PLAN.md` D-292).
- **A restore running while a later backup wrote into the same directory could leave that backup unusable.** The restore cut the record the backup was writing; the backup went on past the cut and reported success, and from then on the backup could be neither restored nor added to (`LogDamaged`). A restore now waits for the backup (see Upgrading) (`dev/PLAN.md` D-288).
- A later backup copied a damaged data key file over the directory's whole copy, so the backups that could have repaired the slot were replaced one by one. A later backup now keeps the directory's copy of such a slot and reports it (`StorageEvent::DataKeySlotDamaged`) (`dev/PLAN.md` D-263).
- A backup's data key file that a crash left only under its `.next` name (FAT, exFAT) made the restore fail (`dev/PLAN.md` D-269).
- A later backup cut short by a crash could restore accounts made during it as unreadable: it copied the data key file after the log. It now copies the key files first (see Changed) (`dev/PLAN.md` D-263).
- Two slots in the data key file that name one account kept the database closed. Where they hold the same key the account works; where they hold different keys the account answers `Unreadable` until it is erased by its id, and an erasure clears both (`dev/PLAN.md` D-270).
- With split auth, a failed compaction was never told to the application's observer (`StorageEvent::CompactionFailed`). It is now, with the other storage events the auth process finds (see Changed) (`dev/PLAN.md` D-272).
- A later backup cut short could restore a realm made since the directory's last backup with its accounts unreadable: the realm's data key file was named in the manifest only at the end. It is now named before the log that holds the realm is appended (`dev/PLAN.md` D-279).
- After the data key file lost its end, the first sign-up took the number of a lost slot, and the next backup replaced the directory's good copy of that slot. The backup now keeps such a slot at the end of its copy, and a repair writes it at the end of the live file when its number is taken (`dev/PLAN.md` D-280).
- A restore whose backup held a damaged data key slot, for an account that changed after the restore point, stayed closed with `Corrupt` and did not say which account or what to do; with the slot missing from the backup's copy, the change was dropped without a word and the account came back as it was at the restore point. Both now refuse the open with `Error::RestoreRefused { account, position }` (NEX-1020), which names the account and the last commit that holds such a change: restore again from another backup, or to that position or later. Nothing is applied, and opening again gives the same answer. An account erased after the restore point, with its erasure in the backup's log, no longer keeps the restore closed, whatever its slot. See `docs/RECOVERY.md` (`dev/PLAN.md` D-276, D-283, D-289).
- An observer that sealed, unsealed, or re-keyed the database on `SecurityEvent::Sealed`, `Unsealed`, or `Rekeyed`, or on the commit of a re-key, waited for its own thread: they were raised with a lock held. They are now raised once it is let go; `is_sealed()` is the answer when a seal and an unseal run on two threads (`dev/PLAN.md` D-281, D-285).
- A storage event found by a checkpoint could be told one checkpoint late: the flag that has it told is now set when the checkpoint ends (`dev/PLAN.md` D-286).
- A re-key while a restored database applied its removals at the unseal could retire the keys they are sealed under. A re-key now answers `Invalid` until they are applied, and an unseal, also one that finds the database unsealed, answers once they are (`dev/PLAN.md` D-287).

### Added

- `Error::Unreadable` (NEX-1019): a record, data key slot, or backup directory failed a check while the database runs (`dev/PLAN.md` D-264).
- `Error::RestoreRefused { account, position }` (NEX-1020): a restored database cannot apply a change made after its restore point, as the account's data key slot in the backup is damaged or missing (`dev/PLAN.md` D-283).
- `Auth::repair_data_key_slot(account, backup) -> Result<u32>`: puts back one damaged slot of the data key file from a backup, after checking that the account is stored and its key lost, that the backup's slot names the account and opens, and that the live slot is damaged and nobody else's (`dev/PLAN.md` D-261).
- `StorageEvent::OpenToOthers { path, mode }` (Unix): a database directory or key file that group or others can read, reported once at open (`dev/PLAN.md` D-254).
- `StorageEvent::DataKeySlotDamaged { file, slot, kept }`, `StorageEvent::UnreadableRecord { store, what }`, `StorageEvent::LeftoverKept { path, error }`.
- `SecurityEvent::RecoveryCodeFailed { account }` and `SecurityEvent::IdentifierMismatch`.

### Changed

- On Unix every directory the database makes is owner-only (0700), and `auth` is narrowed to 0700 at open when the process's user owns it (`dev/PLAN.md` D-254).
- Password hashing waits up to 250 ms for a free slot, with at most two waiting per slot (in the auth process, two in all), before it answers `Busy` (`dev/PLAN.md` D-256).
- `erase_account` erases an account whose data key is lost, by its id (`dev/PLAN.md` D-262).
- A later backup taken while the database is sealed refuses with `Invalid` ("unseal first, or back up into a new directory and keep this one") when a data key slot in use changed since the directory's last backup. It checks before it writes anything, so the directory stays as it was; keep it until the slot is repaired, since it may hold the only good copy (`dev/PLAN.md` D-263).
- A later backup copies the data key files before each part of the log they cover: each step reads the last visible commit, copies the key files (written only when they changed), then appends the log up to that commit, so a directory a crash, a full disk or a seal stops holds the keys of every commit in it. Keep backups on a file system with a journal (not exFAT or FAT): after a power cut there, an older key file can come back beside the longer log. `seal` and `unseal` no longer wait for a backup; a backup under way then fails with `Invalid` and restores to its last finished step. With 10,000 accounts the hold of a later backup went from a median of 3.4 to 5.3 ms down to 0.43 to 0.75 ms (Windows, release, the two builds run in turn) (`dev/PLAN.md` D-263).
- Split auth messages are protocol 5: a later backup's key check, its reply carrying the damaged slots it found, the reply to a restore's removals naming the accounts whose change could not be read, and a short message that fetches the auth process's storage events (`UnreadableRecord`, `CompactionFailed`), at most once a second, after a checkpoint or at `health` (`docs/API.md`, `dev/PLAN.md` D-272).
- A backup tells its events after it has let go of its locks, also when it failed, and storage events found by a checkpoint (`UnreadableRecord`, `CompactionFailed`) are told once it has let go of its lock, also when it failed, so an observer may seal, back up, or re-key on them (`dev/PLAN.md` D-275, D-281).
- The processor count is read once per process, for every realm's hashing limit and the auth process's workers (`dev/PLAN.md` D-273).
- Passkey answers have length limits: the credential id 1,023 bytes, the client data 4 KiB, the authenticator data 16 KiB, the signature 1 KiB (`dev/PLAN.md` D-268).
- `idle(Duration::MAX)` is one millisecond less than the most a session can be idle, and a session's last use later than now counts as now.
- `docs/API.md`: file permissions on Unix and Windows (with the `icacls` line), keeping core dumps off, and a backup job that starts a new base when the log has moved past its directory.
- `docs/RECOVERY.md`: `Unreadable` on a running database, putting back a damaged data key slot, keeping the last backup from before the damage, erasing an account whose key is lost, and what to do when a restore is refused because its backup holds an account's slot damaged.

## [0.9.55] - 2026-12-24

A security release. Sign-in gains limits on second-factor guessing and closes races in which a session outlived a password change. API keys stop when their account is suspended or banned. More removals stay removed after a restore. One account's listings no longer block everyone's. Upgrade.

### Upgrading

- Nothing changes on disk: a database can go back to 0.9.54. Replicas and their primary can be upgraded in either order.
- Restores apply the new removals (roles, passkeys, devices, recovery codes) only to changes made by 0.9.55 or later. A restore to a point from before the upgrade gives back what an earlier version removed after that point: check those by hand after such a restore, and take a new backup after upgrading.
- Split auth: the auth messages are now protocol 4. An application and an auth program of 0.9.55 or later work together; with `AuthMode::separate_process()` the two always match. An auth program deployed apart (`AuthMode::separate_process_program`) must match exactly: stop the application, replace both with 0.9.55 builds, then start it.
- An account that is banned, suspended, or locked out with `set_standing` now answers every password as a wrong one, the right one too. An application that told such a person why they could not sign in must tell them some other way: by mail, or through `standing` read for a session they still have.
- An application that checks the password and issues its own session should move from `verify_password` and `issue_session` to `verify_password_marked` and `AuthTx::issue_session_marked`: only the marked pair closes the race below for it.
- A page already private keeps the visibility its old addresses' redirects had before the upgrade: call `set_visibility` again for each private page that has moved.
- `account(id)` answers `Corrupt` for an account whose data key slot is damaged, where it answered `None` before. An application's own loop over accounts that stops at the first error should skip such an account (`Err(Error::Corrupt { .. })`) and report it, so one damaged account does not stop the rest. Sign-in for other accounts, listings, backups, and replicas carry on as before.
- Answers that change: see Changed. `ApiKeyCheck` gains `Blocked`; it is `#[non_exhaustive]`, so a match on it already has a catch-all arm, which now treats a blocked account's key as it treats any key that is not `Valid`.

### Fixed

- **Limits on guessing second-factor codes could be avoided by someone who had the password.** Wrong codes now have a count of their own per account that only an accepted code or a new password clears: as many in a row as the realm's lock-out allows (`RealmPolicy::lockout_failures`, ten by default), or thirty in a day, lock the account out. Such a lock-out ends no session and stops no API key (`dev/PLAN.md` D-234).
- **A session could outlive a password change or a sign-out everywhere that landed while `sign_in` checked the password.** `sign_in` now issues the session or challenge only while the password hash and the sign-out epoch it read still stand, and answers `Failed` otherwise. `verify_password_marked` and `AuthTx::issue_session_marked` give the same to an application that issues its own sessions (`dev/PLAN.md` D-235).
- **A database could stop opening once its session table filled.** A commit could be acknowledged and then find no room when applied, at commit or at open. Every entry is now checked against `max_sessions` before it commits, and an applied entry never fails for lack of room. One account keeps at most a sixty-fourth of `max_sessions` in revoked entries, so one account cannot fill the table. A rotation refused for room leaves the token it was given working (`dev/PLAN.md` D-236).
- **A restore to an earlier point gave back roles, passkeys, devices, and recovery codes taken away after it.** They are now applied again at the first open, as revocations and erasures were; a role given later is never given back (`dev/PLAN.md` D-237).
- **An API key kept working while its account was suspended or banned,** and a key, passkey, or device written for an account in a commit that an erasure landed before could be stored after the erasure. A key check now answers `Blocked` for a suspended or banned account, and making or revoking a key, adding or using a passkey, and binding or removing a device conflict with an erasure. A lock-out does not stop a key: other people's wrong passwords can cause one (`dev/PLAN.md` D-238).
- **A copied token's reuse could be hidden by rotating it.** A session now keeps every token it replaced in the last hour, up to 64; a sixty-fifth rotation within the hour waits, and leaves the current token working. An account's own ended sessions no longer push out the tokens its sessions keep (`dev/PLAN.md` D-239).
- **A lock-out told that two identifiers name one account, and a ban answered every password.** See Changed (`dev/PLAN.md` D-240).
- Password-reset tokens could evict an account's pending email verification. The 16 live single-use tokens of an account are now counted per purpose (`dev/PLAN.md` D-241).
- **One account could use up the realm's listing budget, and every account's listings then answered `Busy` for the rest of the minute.** The budget now holds per account, and as many accounts as it has items may be listed in a minute (`dev/PLAN.md` D-242).
- A page made private kept answering `Public` at an address it had moved from: the redirect there kept the visibility the page had when it moved. `set_visibility` now changes the entity's redirects too (`dev/PLAN.md` D-243).
- A damaged slot in the data key file made its account read as if it did not exist, with no error. A sealed account record whose data key is missing now fails with `Corrupt` (`dev/PLAN.md` D-244).
- A re-key with one damaged slot in a data key file switched the keys and then failed to seal that slot again, so every later checkpoint failed and writes stopped (also in 0.9.54 and earlier). A re-key now reads every slot first and changes nothing when one is damaged (`dev/PLAN.md` D-246).
- A build without the `passkey` feature that opened a restored database dropped the removal of a passkey for good. Such an open now fails, and says to open the database first with a build that has the feature (`dev/PLAN.md` D-247).
- A restore followed a link planted in a backup, and a manifest path that Windows reads as a device (`NUL`) or as another name (`keys.`) lost a file without an error. A restore now refuses links in the backup, and such paths fail its checks (`dev/PLAN.md` D-245).

### Added

- `Auth::verify_password_marked(identifier, password) -> Result<(PasswordCheck, Option<PasswordMark>)>` and `AuthTx::issue_session_marked(&mark, spec) -> Result<Option<Token>>`: issue a session only while the password check still stands; `None` means it no longer does.
- `ApiKeyCheck::Blocked`.

### Changed

- A lock-out by wrong passwords answers `LockedOut` only for the identifier whose failures reached it; the account's other identifiers answer `Failed`, still without a password check. A lock-out by wrong codes answers `LockedOut` for every identifier.
- A ban, a suspension, or a lock-out set with `set_standing` answers `Failed` to every password, the right one too, without checking it, and counts as a failure. `standing` still reads it.
- A new password, set by a reset or by an administrator, ends the account's lock-outs, those of each of its identifiers too.
- `sign_in` can answer `Failed` to the right password when a password change, a sign-out everywhere, a ban, or an erasure lands while it runs.
- `rotate` fails with `Busy` when the session table is full, and with `Busy { what: "session rotation" }` on a sixty-fifth rotation of one session within an hour; the token it was given still works, so a caller can go on with it.
- Past an account's cap on revoked entries (at least 128), its oldest revoked token that no session keeps from its rotations reads as `Unknown` instead of `Revoked`.
- `account(id)` and the calls that read an account record answer `Corrupt` when the account's data key slot is damaged.
- `rekey` fails with `Corrupt` when a data key slot is damaged, before it changes anything.
- `RealmPolicy::listing_budget` is items a minute per account listed, and also how many accounts may be listed a minute.
- The re-key guide now says what else to do after a leak.
- `docs/RECOVERY.md`: what to do about a damaged slot in the data key file, and why an older copy of that file must never be put over the live one.
- `docs/API.md`: split auth is not yet ready for production use; an idempotency key should name the account it acts for; `serve_auth_process` does not belong in a program that runs with raised privileges.

### Tests

- Wrong codes across new challenges lock out, an accepted code clears the count, and thirty in a day lock out until the day ends; a code lock-out holds across a clean restart, ends no session, stops no API key, and ends with a new password.
- A password change or sign-out everywhere committed between the check and the issue fails the issue, embedded and through the auth process.
- A full session table refuses an issue, a rotation, a token, and a decoy before they commit, and the refused rotation's token still works; the database reopens after the table filled; an account signing in and out without end keeps its revoked entries within its cap.
- Restores to a point before a role was taken, a passkey or device removed, or a recovery code used keep them removed, and give back no role granted later.
- A key of a suspended account answers `Blocked` and works again when the suspension ends; a ban stops it; a lock-out does not; a key made while its account is erased does not land.
- A new password ends the lock-out of the identifier that reached it, and of the account's other identifier, at once and across a clean restart.
- Sixty-four quick rotations keep the first token as reuse; the sixty-fifth waits and the current token still works; with an account's share of ended entries full of replaced tokens, the token a rotation has just replaced is still found as reuse.
- Another identifier of a locked-out account answers `Failed`; a banned, suspended, or locked account answers `Failed` to every password.
- Reset tokens leave a pending email verification in place.
- One account's listings leave another's within the budget; a walk over every account still stops at the budget.
- A redirect follows its page's visibility; a damaged key slot fails the read, and a re-key refuses it and changes nothing; manifest paths that name a device or end in a dot or space, and links in a backup, are refused.

## [0.9.54] - 2026-12-23

A session issued inside a commit can give its id there, so the application can store a record of the session in the same commit. A backup also says how long writes waited for each of its steps.

### Upgrading

- Nothing changes on disk. Replicas and their primary can be upgraded in either order.
- Split auth: the auth messages are now protocol 3 (one new message). An application and an auth program of 0.9.54 or later work together. With `AuthMode::separate_process()` the two always match. An auth program deployed apart (`AuthMode::separate_process_program`) must match exactly: with 0.9.51 to 0.9.53 on either side the open fails in the hello with `Error::Storage` naming both sides' messages and versions, so no old and new pairing works even briefly. Stop the application, replace both with 0.9.54 builds, then start it.

### Added

- `AuthTx::issue_session_with_id(account, spec) -> Result<(Token, SessionId)>`: as `issue_session`, and also the session's id, the one `Auth::sessions` lists, `validate` returns, and `revoke_session` takes (`dev/PLAN.md` D-228). `issue_session` is unchanged. The id is derived from the token's digest under a key of its own, as before, so it cannot be turned into the token.
- `BackupInfo::held_steps() -> HoldSteps`: how long commits waited for each step of a backup (the base, the commits in flight finishing, the checks, the last log records, the sync, the key files, a copy made with writes held). They add up to `held()` but for the moment writes take to go on again. They are for finding out where the hold goes; the split may change between versions, and `HoldSteps` is `#[non_exhaustive]` (`dev/PLAN.md` D-229).

### Tests

- A session issued with its id is recorded in the same commit; the id matches what `validate` and `sessions` give and revokes the session; two in one commit get two ids; a refused issue lands nothing. The same through the auth process, and after the database reopens embedded.
- A backup's steps add up to no more than its hold; a later backup has no base or copy step; a first backup that copied with writes held has all of its hold in the copy. The test that a first backup holds writes the same at ten times the size prints the hold by step on every run.
- A peer of 0.9.53 (auth messages 2) is refused in the hello both ways, with an error naming both sides' messages and versions; the database is left unlocked and opens split at once.

## [0.9.53] - 2026-12-23

Two restore defects are fixed: a restore to a point before an account was erased gave the account its access back, and a backup of a sealed database did not open after a restore. Upgrade, and take a new backup if you depend on either. An account can also take its roles and standing in the commit that creates it, so a sign-up commits as one unit.

### Upgrading

- Upgrade from any earlier version. Restores made with this version apply erasures correctly, also from backups earlier versions wrote. A database already restored and opened with an earlier version keeps what that restore gave back: erase again any account that was erased after its restore point. A backup an earlier version took of a sealed database stays unusable once a checkpoint ran after the seal: take a new one with this version.
- Nothing changes on disk. A backup of a sealed database holds one more file, `auth/sealed`, as an ordinary item, which earlier versions restore the same way. An account created with roles or a standing is stored as an account created with them always was, so 0.9.52 opens a database this version wrote. Replicas and their primary can be upgraded in either order.

### Fixed

- **A restore to a point before an account was erased gave the account its access back** (every version since 0.5.0). The restored key file no longer held the account's data key, and the replay of the erasure skipped an account whose record it could not open. The account's sessions and API keys were valid again and its identifiers stayed taken. Since 0.9.52 this also happened in a restore to the base of a single first backup when the erasure was committed while it copied. The replay now erases such an account too: its sessions, API keys, single-use tokens, recovery codes, passkeys, and devices give no access, and its identifiers are free (`dev/PLAN.md` D-224). Identifiers removed after the restore point are now removed again as well.
- **A backup of a sealed database did not open after a restore** once a checkpoint ran after the seal (every version since 0.9.13). `backup` and `restore` returned `Ok`, but the open refused with `Corrupt`. A backup taken sealed now holds the sealed mark, so the restored database opens sealed and is unsealed as the original (`dev/PLAN.md` D-225). A first backup during which the database is sealed or unsealed fails and asks to be taken again, and a later backup into a directory whose first backup was taken sealed fails once auth changes were committed since.
- A first or later backup checks that its log ends at the commit it claims before writing its manifest, so a missing tail is an error (`dev/PLAN.md` D-226).
- A first backup that fails removes what it wrote, so a full disk is freed and the directory takes a backup again. Before, the next backup into it was refused as not empty.
- A later backup keeps the log from its last copied commit while it runs, so a checkpoint meanwhile no longer makes it fail.

### Changed

- `AuthTx::assign_roles` and `AuthTx::set_standing` accept an account created earlier in the same transaction, which they refused before (`dev/PLAN.md` D-223). The account is created with the roles and standing, so a sign-up (account, roles, standing, and any content written with it) commits as one unit: all of it or none of it. A standing that takes access away also drops the sessions issued for the account earlier in the transaction. Nothing changes on disk.
- lsm-db 1.15. Its background compaction can be paced; nex-db leaves it unpaced, since pacing it at 16 to 64 MiB/s did not change how long commits waited after bulk writes on GitHub's Linux runner (`dev/PLAN.md` D-222).
- A first backup writes its store dumps at 128 MiB/s at most while writes go on, with one sync at the end of each, as before (`dev/PLAN.md` D-221). Unpaced, a large dump fills the operating system's cache and commits' log syncs wait behind it. On GitHub's Linux runner at 100,000 pages of 4 KiB, commits during the backup had p99 1.1 to 1.3 ms against 3.2 to 60 ms unpaced, and two to six times as many went through; the dumps took about 7 s against 3 s. A dump made with writes held is not paced, and pacing stops once the values the backup keeps pass half of its 64 MiB cap (D-226).
- The backup docs say that a first backup started while another first backup copies a store copies that store with writes waiting, and that the log grows while a first backup copies: back up to another disk, or check for room first.

## [0.9.52] - 2026-12-21

The first backup into a directory copies while writes go on: writes wait only at its base and while it adds its last commits, as later backups already did.

### Upgrading

- A first backup this version writes has manifest format 2: its log starts below its base. 0.9.51 and earlier refuse to restore it or add to it, so restore it with this version or a later one. Backups earlier versions wrote restore and take later backups as before.
- Nothing else changes on disk. Replicas and their primary can be upgraded in either order.

### Added

- `BackupInfo::held()`: how long writes waited for the backup.

### Changed

- A first backup copies while writes go on (`dev/PLAN.md` D-219). With checkpoints held off, it copies the files the last checkpoint wrote and keeps the log from its oldest record; it takes the last commit as its base, with writes waiting for a moment; it copies each store as it was at the base and then the log, while writes go on; and at the end writes wait while it adds the commits made meanwhile and copies the key files. While a store is copied, each write to it first keeps what its keys held at the base, so the copy reads them as they were: one store read per key the first time it is written during the copy, and memory for the values kept, at most 64 MiB for the whole backup. Past that the backup copies every store again with writes waiting, as a first backup did before. So does split auth's part, whose stores are in its own process. A checkpoint during the copy runs, and keeps the log records the copy still needs. Measured on Windows with a writer committing throughout, four runs each: at 10,000 pages of 4 KiB writes waited 7 to 55 ms, against 475 to 631 ms with the stores copied while writes wait; at 100,000 pages, 13 to 19 ms against 4.89 to 6.61 s. The backup takes longer, 6.4 to 8.2 s against 4.9 to 6.7 s at 100,000 pages, since it shares the disk with the commits and copies the log too.
- A first backup's log starts with the records the database still kept, up to `checkpoint_every` of log before the base, so it takes up to that much more space. A restore reaches the base or any commit after it, as before.
- `compact` and `encrypt_content` wait for a first backup that is copying the log, which keeps the log's records until it is done, so no record before them stays in the log.
- A later backup copies the commits made while it copied, twice, each time reading only the records since the last, before writes wait: writes wait for the commits made during the last pass, not for all those made during the copy.

### Fixed

- A later backup into a directory whose last commit a checkpoint had dropped from the log read the whole log again with writes waiting, then failed with `Error::Invalid`. It now fails before writes wait, so the usual answer, a first backup into a new directory, no longer stalls writes twice.

### Tests

- A first backup taken while a writer commits after each page it reads restores to exactly its base, to exactly each commit made during the copy, and to the last commit acknowledged before it returned; a store created during the copy is rebuilt from the log. Others: a checkpoint during the copy, a backup past its memory cap, a format 1 backup taking a later backup, and the hold at one and ten times the size. Each fails with the change taken out: the restored database does not open without the kept values, the backup fails without the log kept, and writes wait for the whole copy, 278 ms and 1.42 s in a debug build, with the stores copied while writes wait.
- A later backup the log moved past fails without freezing writes, and leaves its directory as it was.
- The crash-point sweep of backups adds a first backup into a second directory (53 crash points), and the power-cut run on ext4 and XFS adds a workload with three backups, checking at each cut that the database and each directory's last returned backup restore every acknowledged commit.

## [0.9.51] - 2026-12-19

The split auth process takes its part of the memory budget and serves audit export. The search index takes less than half the memory it did.

### Upgrading

- Nothing changes on disk. Replicas and their primary can be upgraded in either order.
- Split auth speaks auth messages 2 (the memory budget's part in the hello, and audit export): an application and an auth program from 0.9.47 to 0.9.50 do not work with this version, and the open says so. With `AuthMode::separate_process()` the auth process is the running program, so nothing changes; with `separate_process_program`, restart both from this version together.

### Added

- Audit export with split auth: `audit_export` and `audit_public_key` work with the auth engine in its own process. The auth process verifies the chain and signs the export, and the application checks the signature before it returns the export. An export over 16 MiB (about 200,000 events) is refused with `Error::Invalid`; export a long chain in ranges and join them with `continues` (`dev/PLAN.md` D-214).

### Changed

- The split auth process takes a quarter of `memory_budget`: its realms share one block cache of half that part, and their write buffers divide a quarter of it. It kept lsm-db's defaults before (an 8 MiB block cache and a 4 MiB write buffer per realm), outside the budget, so sixteen realms took 192 MiB whatever the budget. The application process divides the other three quarters, so its block cache is 24 MiB instead of 32 MiB at the default 64 MiB; the auth process's sizes for one realm at the default are the same as before. `Memory::budget_bytes` reports the whole budget (`dev/PLAN.md` D-212).
- The search index numbers its words and documents: a posting is two 4-byte numbers instead of an entity id and a weight, and a document keeps its words as numbers instead of strings. With posts of 66 words, the index takes 1,583 bytes per post at 100,000 posts and 1,249 at 1,000,000, against 3,420 and 3,225 before, and a two-word query took 1.30 ms instead of 3.11 ms at 100,000. Open time, which rebuilds the index, is unchanged (`dev/PLAN.md` D-215).

### Tests

- The kill test's child commits on four writer threads (`NEX_KILL_WRITERS`, default 4), so a kill can land while several commits are numbered but not yet applied and a checkpoint starts. Against the planted bug where a checkpoint takes in such a commit, it caught the bug in 15 of 15 CI runs of 1,000 iterations, each within its first 130, and that CI leg now fails the workflow when it misses (`dev/PLAN.md` D-211).
- Benchmarks `table/mixed_8_threads` and `table/std_hashmap_rwlock_mixed_8_threads`: the session table and the standard map behind a lock, with readers and writers at once (`dev/PLAN.md` D-216).

## [0.9.50] - 2026-12-18

Checkpoints run on a thread of their own, so no commit waits for one. A store whose background compaction keeps failing is reported, with a running count.

### Upgrading

- Nothing changes on disk, and replicas and their primary can be upgraded in either order.
- The names deprecated since 0.8 and 0.9.9 are removed (see Removed below).

### Added

- `Observer::on_storage_event(&StorageEvent)` and `StorageEvent::CompactionFailed { store, failures, error }`: a store's background compaction failed, and `failures` is that store's count since the open, so one that keeps failing shows as a rising count. `Database::compaction_failures()` gives the count over every store, for a health check that polls. lsm-db kept the error until someone asked, and nex-db never asked, so a compaction that kept failing (a full disk, a damaged run) went unseen while the number of runs grew. `Database::health()` and every checkpoint now look, once per store, and report each failure once. `health()` stays `Ready`: reads and writes go on, nothing is lost, and the next flush that reaches the trigger tries again. The metrics `Recorder` counts them as `nex_db_compaction_failures_total`. Stores in a split auth process are not covered (`dev/PLAN.md` D-208).

### Changed

- A checkpoint runs on a thread of the database's own (`nex-db-checkpoint`), so the commit that crosses `checkpoint_every` returns without waiting for it. A checkpoint writes the whole sealed session table and flushes every store: the new benchmark `core/checkpoint` puts it at 110 ms with 100,000 sessions and 0.8 s with a million, which that one commit's caller used to wait. With 100,000 sessions and a checkpoint every 256 KiB of log, the slowest 0.1% of 5,000 session issues took 19 to 36 ms instead of 56 to 203 ms, and the slowest one 22 to 73 ms instead of 64 ms to 1.6 s (Windows, three rounds each, the two builds run in turn, another build running alongside). A commit still checkpoints itself when the log is four marks past the last checkpoint, so the log stays bounded when writes outrun checkpoints (`dev/PLAN.md` D-211).

### Fixed

- A first backup (and the backup `enable_value_files` takes) read each store whole into memory before writing its dump, since a store scan holds everything it returns: a store of several GiB needed as much memory while writes waited. The dump now reads a page at a time, about 8 MiB of keys and values (64 pairs first, then between 16 and 1,024 sized from the pairs read so far), so memory follows the page, not the store. The dump format is unchanged (`dev/PLAN.md` D-209).

### Tests

- Benchmark `auth/allowed`: a permission check through an inherited role (`dev/PLAN.md` D-210).
- Long tests in CI (`.github/workflows/long.yml`), weekly and on each change to the core: the kill test for 10,000 iterations on Linux and 2,000 on macOS; power cuts on ext4 and XFS over `dm-log-writes` with the checkpoint thread racing commits (`tests/power_cut.rs`); and two planted checkpoint bugs the tests must catch. `tests/crash.rs` races commits against checkpoints held open and stops the process just after the log cut. The kill test prints its progress every 500 iterations, and `NEX_KILL_BUDGET_SECS` stops it after that many seconds with how far it got (`dev/PLAN.md` D-211).

### Removed

- The names deprecated since 0.8: `Rid` (use `EntityId`), `Login` (use `PasswordCheck`), `Entry::rid` (use `Entry::id`), and `Hit::rid` (use `Hit::entity`); `Content::children`, deprecated since 0.9.9 (use `Content::try_children`); and the `Memory` getters that have returned 0 since 0.9.6 and 0.9.9: `listed`, `listing_rows`, `unique_values`, `children`, and `scheduled` (`dev/PLAN.md` D-207).

### Documentation

- `dev/REVIEW.md`: the 0.10.x review's list of every accepted gap, deferred item, and known issue, with what happens to each before 1.0 (D-207).
- `docs/API.md`: `max_snapshot_age`, `commit_queue`, and `hashing_slots` stay fixed at their defaults through 1.0, and the limits section says which limit the builder sets.
- `dev/PLAN.md`: a restore applies again every revocation after its point, so it never needs the revocation's tombstone (D-181 corrected); the dependency table as of 0.9.49.

## [0.9.49] - 2026-12-17

A replica reads every account its primary creates. Replica shipments are written in format 2.

### Upgrading

- Upgrade replicas before their primary: a 0.9.49 replica reads format 1 and 2 shipments, a replica from before 0.9.49 refuses format 2 ("not a shipment of this version") and changes nothing.
- A replica that followed a primary from before 0.9.49 cannot read the accounts created after its seed backup: the commits that created them were already shipped without their keys, and a later shipment carries such an account's key only with a commit that writes its private records again. Seed such a replica again from a new backup (`Database::backup`, `restore`, `open_replica`). Nothing else changes on disk; going back to 0.9.48 is possible, apart from the shipment format.

### Fixed

- A replica could not read an account created on its primary after the backup it was restored from, and the account stayed unreadable after the replica was promoted: each account's private records are sealed under a key of its own, kept in `auth/account-keys`, which the commit log never carries. A shipment now carries the key of each account whose private records (the account record, recovery codes, a TOTP secret) its commits write, sealed under the shipment key with the rest, and the replica keeps it before those commits apply. It keeps only the keys of commits it does not hold yet, so a key never comes back for an account it has seen erased (`dev/PLAN.md` D-206).

### Changed

- Shipments are written in format 2: frame 1 holds the keys (`docs/FILE_FORMATS.md`, Replica shipments). Once a database has shipped, each commit notes the accounts it needs keys for as it applies, and the recent records kept for shipping keep the notes, so a shipment of them opens nothing again, also after a re-key has finished and dropped the keys they are sealed under. Commits a shipment reads from the log are opened to find the accounts. `Database::ship` fails with `Sealed` while the database is sealed if one of the commits is an auth commit. Shipping and receiving 100 auth commits took 3.92 ms against 3.85 ms before, and 100 content commits 5.18 ms against 5.17 ms (medians of five rounds, the two builds run in turn, Windows): within the run's sync noise. The added work is a note per account at apply, 24 bytes each in the ship buffer, and 62 bytes per account key in a shipment.
- A shipment holds keys of the accounts it writes: keep shipments no longer than the log. One kept after an account is erased still opens what it holds of that account, for whoever holds the root key.
- Replica shipments are part of the format freeze (`docs/STABILITY-1.0.md`).

### Tests

- Databases 0.9.48 wrote with every one-way step taken open in this version, one closed and one stopped without closing: commit keys and every feature but value files enabled, a re-key to a key the caller holds, a bound device and a device-bound session, a second factor of each kind, a released and a scheduled release, an asset and a variant, a keyed commit, a translation, a revision policy, draft references, and a value in a value file all read back, and writes after the upgrade survive a reopen. The backup `enable_value_files` took restores, and the signed audit export verifies (`tests/upgrade.rs`). `examples/write_fixture.rs` writes all four with one command, given in `docs/STABILITY-1.0.md` with their size (222 KiB); the release before 1.0 writes them again. Releases from before each step, built from their tags, refuse the databases without changing a file (`docs/STABILITY-1.0.md`, The step fixtures).
- The step fixtures' TOTP check passes straight after `write_fixture` runs: the generator confirms the factor with the previous 30-second step's code, so the test's code is always for a later step. The fixtures were written again with it.
- A shipment 0.9.49 wrote reaches a replica restored from the backup it continues, and the replica reads everything in it, also once promoted: an account and its session and recovery codes, an erased account gone, and a page (`tests/upgrade.rs`, `tests/fixtures/shipment-0.9.49*`, 7 KiB). `examples/write_fixture.rs --shipment` writes them.
- A replica reads accounts created after its seed backup, finds an account erased on the primary gone, and the promoted database signs them in (`tests/replica.rs`). A replica re-keyed after its primary reads an account created before the primary's re-key finished and one created after it (`tests/rekey.rs`). A benchmark of shipments of auth commits, `replica/ship_receive_100_auth`.

## [0.9.48] - 2026-12-16

wal-db 1.9.0 is required, with its new open policy off. No format change.

### Upgrading

- Nothing to do but update. The commit log is opened and written exactly as 0.9.47 does it, byte for byte, and 0.9.47 opens a database 0.9.48 has used.

### Changed

- wal-db 1.9.0 is required (was 1.8.2). nex-db keeps opening its log under the strict policy; wal-db's `CutUnsynced` policy, which would let an open cut a group of commits a power cut tore, is off, and a CI step fails if it is named in the source. It stays off (`dev/PLAN.md` D-203): with one writer, as nex-db writes its log, real power cuts on ext4 and XFS leave such a group only in a rare combination of events, and nothing acknowledged is lost then, while the setting makes every commit take 1.3 to 1.5 times as long on Linux and 2.0 to 2.2 times on Windows.

## [0.9.47] - 2026-12-16

The application and its auth process refuse each other when they speak different auth messages. No format change.

### Upgrading

- With `AuthMode::separate_process()` nothing changes: the auth process is the running program itself. With `AuthMode::separate_process_program(path)`, restart the application and the auth program together on this release: a program from before 0.9.47 names no message protocol and is refused at the open with `Error::Storage`. After that, builds that speak the same protocol work together whatever their versions. Databases are read and written as 0.9.46 reads and writes them, and 0.9.46 opens a database 0.9.47 has used.

### Changed

- The split auth hello and its reply carry a protocol number, the number of the message set, with the nex-db version beside it. Each process refuses the other only when the numbers differ, before the auth process opens anything, with an error that names both sides' numbers and versions. The number is 1; `docs/API.md` (Auth messages) lists each raise.

### Documentation

- `docs/STABILITY-1.0.md`: the split auth messages are not covered by 1.x; the open checks their protocol number. The open item is closed.

## [0.9.46] - 2026-12-16

A re-key no longer makes commits fail while it switches keys. No format change.

### Upgrading

- Nothing to do but update. Databases are read and written as 0.9.45 reads and writes them, and 0.9.45 opens a database 0.9.46 has used.

### Fixed

- A commit with an auth part could fail with `Error::Conflict` (NEX-1002) after every retry while `Database::rekey` switched to the new keys. A realm's keys are held in 32 stripes, and the switch raised the key generation before it filled them one at a time: work staged in between took its stripe's keys, still the previous generation's, and was refused at commit as begun under the previous keys, on every retry. The switch now raises the generation while it holds one more copy of the keys, and a thread whose stripe is older than the generation reads that copy, so a commit conflicts with a re-key at most once. Reads had the same window and are covered the same way.

### Documentation

- The value-files write cost measured on Linux (ext4): 1.10 MB per 267 KB save and publish with value files on and 3.31 MB off, against 1.08 to 1.09 MB and 3.87 to 4.09 MB on Windows. A trace of the write calls splits the 1.10 MB into 536 KB to the commit log (the record, and its overwrite when a checkpoint truncates it), 527 KB to value files (each value once, and once more when a file holding replaced revisions is rewritten), and 5 KB to store runs.
- `docs/STABILITY-1.0.md`, a draft of what 1.x is to promise (the API, error codes, formats, supported Rust) and what it leaves out, with every format's number as of 0.9.45 and the result of a format freeze rehearsal. 1.0 has no date.
- `docs/FILE_FORMATS.md` and `docs/LOG_FORMAT.md` checked against the code: the TOTP row is format 2 (since 0.8), and the formats, rows, ops, feature bits, and files added since 0.8 that were missing are described, with replica shipments and signed audit exports. Each format a version moves a database to now says what an older version does with it.
- `docs/API.md`: the value, role, position, page, and patch accessors that were missing, the space's `default_locale()`, revision policies no longer listed as planned, the setup example on the current tag, and a program given to `separate_process_program` must be built from the same version.

### Changed

- `preview_log_cut` copies the log's `synced` file (how far wal-db knows the log is on the disk) after every other file of the log, so a copy of a log still being written never holds a mark taken after its segments. No other path copies log files: backups, restores, and replicas move log records, and store dumps are logs of their own. `docs/LOG_FORMAT.md` says so, and that copying the files of an open database's log is not a supported backup: a live copy goes through `Database::backup`.

### Tests

- A unit test holds a re-key's switch open while another thread commits eight sessions; each commits. Without the fix every one failed with `Conflict`, the error a CI run of `test_a_rekey_under_steady_writes_finishes_at_its_checkpoint` had shown.
- `write_cost_large_values` reports `wchar` on Linux, the same measure as the Windows figure, and `write_bytes` beside it, and writes mark files around the measured rounds so a trace of the write calls can split the bytes by file.

## [0.9.45] - 2026-12-16

The builds with one engine, or none, compile again, and CI now builds, lints, tests, and documents every supported feature set on its own. No format change.

### Upgrading

- Nothing to do but update. Databases are read and written as 0.9.44 reads and writes them, and 0.9.44 opens a database 0.9.45 has used.

### Fixed

- The auth-only build (`--no-default-features --features auth`) did not compile: a re-key named the content index label, which lived with the content keys. The label now sits with the key ring, so a re-key writes the same ring with or without the content engine.
- The content-only build (`--no-default-features --features content`) did not compile since 0.9.44: the value-files flag used imports only the auth engine brought in.
- `value_files_backup` is now only in builds with an engine, as `enable_value_files` is.
- Documentation links from one engine's items to the other's, which broke `cargo doc` in builds with one engine or none, are plain code text now.

### Documentation

- The value-files write cost (1.09 MB per 267 KB save and publish with value files on, 4.09 MB off) is stated as measured on Windows only, against the estimate of 0.6 to 0.8 MB made before it; a Linux measurement is still to come.

### CI

- A `features` job on Linux, stable and 1.85: build, clippy, test, and doc for each supported feature set, from an explicit list: auth only, content only, no engine, default, and all (on 1.85, all but `device`). No new tool.

## [0.9.44] - 2026-12-16

Value files, a one-way feature off by default: content stores can keep large values in files of their own. **Not for production yet**: power-cut runs against value files on ext4 and XFS have not been done. Nothing changes unless an application calls `enable_value_files`.

### Upgrading

- Nothing to do but update. Without value files, databases are read and written as 0.9.43 reads and writes them, and 0.9.43 opens a database 0.9.44 has used.
- Do not enable value files on a database whose data you need until power-cut runs on ext4 and XFS cover them and pass. A later release will say when they have.

### Added

- `Database::enable_value_files(backup_dir)` and `Feature::ValueFiles`: content stores keep each value of 8 KiB or more, as stored, in a value file of its own (lsm-db value separation). A compaction moves a small pointer and leaves the value where it is. `enable(Feature::ValueFiles)` is refused and points to it.
- The switch takes a full backup into `backup_dir` (empty or absent, so a new backup chain starts there), syncs it, and reads it back: every file, and every record of the store dumps and the log archive against its checksum, with no gap in the commits. Only then does it write a `SWITCH` file into `backup_dir` and commit the feature bit with the backup's absolute path and last commit. A failure at any step enables nothing and returns the error that says what failed.
- `Database::value_files_backup()`: that path and commit, once value files are on.
- A crash before the switch commits leaves the database as it was, and a second call with the same `backup_dir` brings the marked backup up to date, reads it back, and uses it.
- Content stores take value files up at the next open; a space defined after the call has them from the start. Auth and commit-key stores never use them.
- One way: 0.9.29 to 0.9.43 report such a database as made by a newer nex-db (`NewerFormat`, NEX-1015), and each content store that opened with value files keeps lsm-db's version 2 manifest. Going back means restoring the backup the switch took.
- A deleted or replaced value stays in its value file until the file is rewritten (once half its bytes are dead) or until `compact`, which rewrites every value file holding one. Content values are sealed, so what stays is ciphertext.

### Performance

Measured with `tests/write_cost.rs` (`write_cost_large_values`) on Windows: 240 saves and publishes of 267 KB bodies, one commit each, over 24 pages, with draft references, `Keep(2)`, and an 8 MiB memory budget. Every byte the process wrote, the log included: 4.09 MB per save with value files off, 1.09 MB on.

### Tests

- A power-cut test on outage's simulated disk (`--cfg outage`, `cargo test --lib power_cut`): a content store with value files through writes, flushes, a compaction, and a close, cut at every point. Among them, the cuts between a value file's write and the manifest that names it. Each state opens, holds what the last acknowledged flush covered, reads every sealed value, and does so again after a compaction.
- A crash-point sweep (`tests/crash.rs`): the process stopped at every crash point of large pages, `enable_value_files` with its backup, a reopen into value files, a compaction, and more pages. Every acknowledged page is there after each stop, the switch is on once its call returned, its backup restores, and the database takes more pages and a compaction. A stop between the backup and the switch's commit leaves the database unswitched with no recorded backup, and a second call into the same directory works.
- `tests/value_files.rs`: the refusals, the recorded backup across a reopen, reads of published, draft, and revision bodies across reopens and compactions, a deleted page, a new space, a marked backup used by a second call, and restores of the backup taken by the switch and of one taken after it.
- Unit tests: the read-back passes on a backup as written and fails on a store dump with one byte changed and against a wrong description; the catalog checkpoint keeps the recorded backup and is never written with the bit and without it.

## [0.9.43] - 2026-12-16

Requires lsm-db 1.14.0. Revision pruning and the reads that need only keys no longer read values. No format change.

### Upgrading

- Nothing to do but update. Databases are read and written as 0.9.42 reads and writes them, and 0.9.42 opens a database 0.9.43 has used.

### Changed

- Requires lsm-db 1.14.0, for its key-only reads (`contains`, `scan_keys`, `scan_keys_limit`). It carries lsm-db 1.13.2's fixes and the same file format. Value separation stays off.
- A revision policy checks the revisions that fall outside it by key, without reading their bodies: each commit that records a revision under `Revisions::Keep(n)` reads none, and the first commit after a policy is narrowed lists the stored revisions by key instead of reading every body up to the cutoff.
- Reads that need only keys no longer read or open values: the index rows dropped when an index is rebuilt at open, `assets_with_hash`, the draft path claims, `related` by reference, children, referrers, releases, schedules, and the route rows moved to keyed digests.

### Performance

Measured with `benches/revisions.rs` on Windows, 64 KiB revision bodies, the 0.9.42 and 0.9.43 builds run alternately, three times each (medians):

- The first recorded revision after a policy is narrowed to two over 100 revisions: 13.5, 14.6, and 13.8 ms before; 12.4, 12.2, and 12.4 ms after, about 11% less.
- A recorded revision under `Keep(2)`: 3.1, 3.3, and 3.7 ms before; 3.2, 3.3, and 3.1 ms after. No change shows outside the noise: the commit's sync to disk takes most of that time.

### Tests

- A unit test that the key reads agree with `get` and the scans over live, deleted, and overwritten keys, in a sealed space, before and after a flush, and over a prefix ending in `0xFF` bytes.
- `benches/revisions.rs`: a recorded revision with a 64 KiB body, keeping every revision and keeping two, and the first recorded revision after a policy is narrowed to two over 100 such revisions.

## [0.9.42] - 2026-12-16

Every check a store fails when it is opened is now `StoreDamaged` (NEX-1018), with its copy-first message. No format change.

### Upgrading

- Nothing to do but update. Databases are read and written as 0.9.41 reads and writes them, and 0.9.41 opens a database 0.9.42 has used.
- Code that matches `Error::Storage` to detect a damaged store should match `Error::StoreDamaged`: a damaged run or a missing manifest no longer comes as `Storage`.

### Changed

- `Error::StoreDamaged` (NEX-1018) now covers every check a store fails at open: a run or its manifest missing or damaged, whether or not another run file may hold the same data. 0.9.41 gave it only in that last case; every other case (every run zeroed with nothing beside them, a missing manifest) came as `Storage` (NEX-1008). The open still removes nothing, and the message still says to copy the whole directory first. The mapping goes by lsm-db's error kind, not its wording. A damaged run found by a read after the open is still `Storage`.
- The `StoreDamaged` message reads "failed a check when it was opened (a run or its manifest is missing or damaged)" in place of naming another run file.

### Tests

- `tests/recovery.rs`: a store with every run zeroed and no other run file, and a store whose manifest is missing, are refused with `StoreDamaged` naming the store, twice, with every file in the store left as it was; the missing manifest is rebuilt on a copy and every entity reads back.
- Databases 0.8.1 wrote, one closed and one stopped without closing, open in this version: accounts in two realms, a session, API keys, published and draft revisions, a deleted page answering gone, and a page in a space of its own all read back, and writes after the upgrade survive a reopen (`tests/upgrade.rs`).

### Documentation

- `docs/RECOVERY.md`: NEX-1018 covers every check a store fails at open; when every run is damaged and nothing is beside them, restore a backup.
- `docs/RECOVERY.md`: what 0.8.1 reports when it opens a database a newer version has opened (NEX-1007 for the content store mark), and that it is not damage.

## [0.9.41] - 2026-12-15

Requires lsm-db 1.13.2 and wal-db 1.8.2, which fix data loss after a power cut. A store an earlier version left damaged is refused with an error of its own. No format change.

### Upgrading

- Nothing to do but update. Databases are read and written as 0.9.40 reads and writes them, and 0.9.40 opens a database 0.9.41 has used.
- A store an earlier version already left unable to open after a power cut is not repaired by updating: follow `docs/RECOVERY.md`. If a power cut hit a database that ran 0.9.40 or earlier, copy its directory before a version before 0.9.41 opens it again: such an open could delete the only good copy of a store's data.

### Added

- `Error::StoreDamaged { store, reason }` (NEX-1018): a store's runs are missing or damaged, and its directory holds another run file that may have the same data. lsm-db 1.13.2 reads every run the manifest names before it removes anything; when one fails, the open is refused, nothing is removed, and `reason` names the damaged runs. The message says to copy the directory first and follow `docs/RECOVERY.md`. Until now this was `Storage` (NEX-1008), or the open went on and deleted the run that held the data.

### Changed

- Requires lsm-db 1.13.2. With nex-db's settings (`secure_delete` on, lsm-db's `durability` feature off) it fixes:
  - an open that could wipe runs an older manifest still named, so that after a power cut the store did not open and data flushed long before was lost (every platform; on Linux and macOS 0.9.40 already synced each store directory before the open, and that sync stays as a second guard);
  - an open that could delete the output of a compaction as a leftover while the runs the manifest named were damaged, leaving no copy of their data (now `StoreDamaged`, above);
  - on Windows, a flush that a power cut could undo after it returned, so that a checkpoint could drop commit log records the store no longer held (the first known issue of 0.9.40);
  - on Linux and macOS, a power cut that could take a new store's directory;
  - a `rebuild_manifest` after a power cut during a compaction that could bring back a deleted value.
  Its file format is unchanged. Value separation, new in lsm-db 1.13, is not turned on: every store is written as lsm-db 1.12 wrote it.
- Requires wal-db 1.8.2. It fixes a strict open refusing a log whose first records a power cut had cut short (the second known issue of 0.9.40: a new database whose first commit a power cut interrupted now opens), and syncs a segmented log's files oldest first, so a power cut during a sync leaves a torn record with a whole one after it less often.

### Known issues

- A store an earlier version left with its old manifest naming wiped runs still refuses to open (`StoreDamaged`, or `Storage` with "bad magic; not an lsm-db sorted run"); `docs/RECOVERY.md` gives the steps to bring the data back from the compaction's output.
- A power cut while a group of commits is being written can still leave a torn record with a whole one after it, less often than before: the operating system can write files back in any order. The open refuses with `LogDamaged`; no acknowledged commit is lost, and `docs/RECOVERY.md` gives the steps. Telling this case apart at open needs a change to the log record format and comes with the next one.
- Power-cut runs against lsm-db on ext4 and XFS, with nex-db's settings, are still going on. lsm-db 1.13.2 fixes everything they have found so far.

### Tests

- `tests/recovery.rs`: a content store left with an old manifest naming wiped runs, beside the compaction's output, is refused with `StoreDamaged` naming the store and every wiped run, and no file is removed; the recovery steps then bring every entity back, and the damaged database is still refused afterwards.
- `StoreDamaged` crosses from the split auth process whole.
- Log bytes measured again (`tests/write_cost.rs`, Windows, where it counts log bytes only), as a baseline for value files: saving then publishing a 267 KiB field writes 802 KiB to the log with draft references off and 535 KiB with them on, as in 0.9.39; a 1,200-byte save writes 1,468 bytes and takes about 1.5 ms. The store's flushes and compactions, which value files will cut, come on top and are measured with value files in the next version.

## [0.9.40] - 2026-12-12

A content type, or a space by default, can keep only its newest revisions.

### Upgrading

- Nothing changes until `Database::enable(Feature::RevisionPolicy)` is called, and nothing is removed until a policy is set. Without a policy, types and space settings are written byte for byte as 0.9.39 wrote them.
- Enabling it is a one-way step for older versions: 0.9.29 to 0.9.39 report the database as made by a newer nex-db (`NewerFormat`, NEX-1015), 0.9.28 and older as corrupt. It is not corrupt; it needs 0.9.40 or later. Take a backup first.
- Removed revisions cannot be brought back from the database. Set `Revisions::Keep` on a type only when its older revisions are no longer wanted.

### Added

- `Revisions`: `All` (the default) or `Keep(n)`. `Type::revisions(policy)` sets a type's; `ContentTx::set_default_revisions` and `Content::set_default_revisions` set the space's default for types that set none, and `SpaceSpec::default_revisions` reads it. A redefinition of a type that sets no policy keeps the one it had, and `set_space` keeps the space's default.
- `Feature::RevisionPolicy`, needed to set a policy.
- `Error::LogDamaged { at }` (NEX-1016): the commit log stops at a damaged record with whole records after it. A power cut while a group of commits is being written can leave this, with nothing acknowledged past the damage; damage to the files can leave the same with saved commits past it. Until 0.9.39 both were reported as `Corrupt` (NEX-1007).
- `preview_log_cut(database, scratch)` and `LogCut`: copy the commit log, cut the copy at its first damaged record, and report what the cut drops (`damaged_at`, `kept_records`, `last_kept`, `cut_bytes`). The database's own files are only read.
- `docs/RECOVERY.md`: the steps for a database that does not open, and for `LogDamaged` how to decide between cutting the log and restoring a backup.
- `Error::SyncFailed` (NEX-1017): a write or sync to disk failed while the database was open. Writes stop at once, and the file `core/SYNC_FAILED` keeps every later open out until it is removed, after the directory is copied. A flush that failed once can pass the next time without its data (Linux reports a failed write-back once), so a database that saw one is not trusted again before a copy.
- Under `Keep(n)` the commit that records a revision, or that stops publishing one (an unpublish, or a publish of another revision), removes the entity's revisions past the newest `n`, except any a locale publishes. A revision the same commit records and would remove at once is never written. A read started before the removal still reads the removed revisions; replicas and restores remove the same ones.
- Benchmarks `content/save_revision` and `content/save_revision_keep`: a draft save and a recorded revision in one commit took 2.34 ms, and under `Keep(2)`, removing one revision per commit, 2.44 ms (Windows, release build; the commit's flush to disk is most of both). Listing the revision keys on every commit instead had measured 2.57 ms.

### Changed

- Requires wal-db 1.8. nex-db opens its commit log segmented and strict, and 1.8.0 fixes a strict open refusing a segmented log after a power cut during an append that spans two segments, and on Windows a moved log head that was not durable when the call returned. Under `--cfg outage` the crash tests now put the log's files on the simulated disk too.

### Fixed

- A store could lose data flushed long before, after a stop and then a power cut, on Linux file systems (ext4 and XFS) too. If the process stopped, or a directory sync failed, after lsm-db installed a new manifest by a rename and before it synced the directory, the next open read the new manifest and wiped the runs only the old one named; a power cut before the rename reached the disk then brought back the old manifest naming the wiped runs, and the store refused to open. nex-db now syncs each store directory just before lsm-db opens it, on every path that opens a store (database open, realms and spaces opened later, the split auth process, restore), so the rename is durable before anything is wiped. A failed sync refuses the open with `SyncFailed`. Linux and macOS: the standard library cannot sync a directory on Windows. Cost: one directory sync per store open, nothing on the write path. It stays after lsm-db 1.13.1, which fixes the order of steps itself.
- A failed checkpoint (a store's flush to disk) now stops writes, as a failed commit log write already did, and marks the database (`SyncFailed`). Before, it returned its error and a later checkpoint could take the store's word for data the failed flush had lost, then cut the commit log that still held it.

### Known issues

- Windows only: a power cut can lose data that a checkpoint already covered. A store's flush can return before its new manifest is durable, and the checkpoint then drops the commit log records the flush covered. Linux is not affected. The fix is planned for lsm-db.
- A power cut during a new database's first commit can leave a log a strict open refuses. No acknowledged commit is lost, but that database does not open; it holds nothing yet and can be created again. The fix is planned for wal-db 1.8.1.
- A store an earlier version left with its old manifest naming wiped runs (the case fixed above) still refuses to open ("bad magic; not an lsm-db sorted run"), and on Windows the case can still happen until lsm-db 1.13.1, which the next release requires. The data is usually still in the store, in the output of the compaction that replaced those runs: `docs/RECOVERY.md` gives the steps to bring it back.
- A power cut while a group of commits is being written can leave a torn record with a whole one after it, on every platform. The open refuses with `LogDamaged`; no acknowledged commit is lost, and `docs/RECOVERY.md` gives the steps to open it again. Telling this case apart from damage at open, so that it opens on its own, needs a change to the log record format and comes with the next one.

### Tests

- With no policy set, types and space settings encode to the bytes 0.9.39 wrote (golden tests); 0.9.39 itself refuses a database with the feature on as made by a newer nex-db.
- Power cuts on the simulated disk (`--cfg outage`) during groups of commits written before one flush, as the commit pipeline writes them: every state opens with every acknowledged commit, or refuses with `LogDamaged` and a cut at the damage keeps every acknowledged commit. Of 117 states, 29 refused.
- Power cuts on the simulated disk around a store's manifest change, with lsm-db's steps (a rename with no directory sync after it, then an open that wipes the runs the manifest does not name): with the directory synced before the open, no state loses a flushed run; without it, one does (checked, so the test cannot pass by missing the case).
- `tests/recovery.rs`: a content store left with an old manifest naming wiped runs (built with the files such a power cut leaves) refuses to open, and the recovery steps bring back every entity from the compaction's output, with a deleted one still deleted.
- A failed store flush at a checkpoint stops writes and marks the database; the next opens refuse with `SyncFailed` until the mark is removed, and then every acknowledged commit is there. Damage found at apply stops writes without the mark.
- CI fails if lsm-db's `durability` feature is ever on in nex-db's build, under the default, all, or TOTP-only feature sets. nex-db does not use it, and lsm-db before 1.13.1 can lose acknowledged writes with it and `secure_delete` both on.
- `tests/recovery.rs`: damage in the middle of the log is `LogDamaged`; the preview reports the cut without changing the log and refuses an existing scratch directory; with the cut log in place, an open that would lose saved commits reports `Corrupt`.
- `tests/revision_policy.rs`: the feature gate and `Keep(0)` refused; `Keep(2)` across saves, a publish that moves the protection, a revert to a removed revision refused, and a reopen; an unpublish and a publish of a recorded revision removing what they stop publishing; a narrowed policy and a 300-revision history; several revisions in one commit; a type's policy over the space's default, `set_space` and a redefinition keeping policies; a snapshot reading a removed revision as the published body and as a marked draft; a replica and a restore; a delete after removals.

## [0.9.39] - 2026-12-12

A publish can write a draft's fields once instead of twice.

### Upgrading

- Nothing changes until `Database::enable(Feature::DraftReferences)` is called. Without it, heads are written byte for byte as 0.9.38 wrote them.
- Enabling it is a one-way step for older versions: 0.9.29 to 0.9.38 report the database as made by a newer nex-db (`NewerFormat`, NEX-1015), 0.9.28 and older as corrupt. It is not corrupt; it needs 0.9.39 or later. Take a backup first.

### Added

- `Feature::DraftReferences`: a draft that has not changed since it was published is stored as a mark naming its published revision, in place of a second copy of its fields. A publish then writes the fields once, in the revision, and a head carries only the drafts that differ from what their locale publishes. A change to a draft's fields stores them again; a change of its path alone does not.
- Benchmarks `content/draft_read` and `content/draft_read_references`: a draft read of a 4 KiB page took 5.9 µs, and 8.9 µs with draft references on, which reads the marked revision too. Published reads do not read drafts and are unchanged.

### Tests

- Log bytes measured (`tests/write_cost.rs`, run by name): saving then publishing a 267 KiB field writes 802 KiB to the log without the feature and 535 KiB with it; saving and publishing it in one commit writes 535 KiB and 267 KiB. A save of a 1,200-byte body writes about 1,470 bytes either way. On ext4 about 5,550 bytes of disk writes are charged to the process for that save (`/proc/self/io`): each commit's flush writes at least one 4 KiB page. The file system's journal comes on top and is not counted there.
- With the feature off, a head encodes to the same bytes as 0.9.38's encoding of it (a golden test taken from that version); 0.9.38 itself refuses a database with the feature on as made by a newer nex-db.
- Marked drafts read back through a path move, an edit, a translation, an unpublish, a revert, a reopen, a delete seen from an earlier snapshot, a replica, and a restore. A mark is refused when its revision is missing, its draft is not published, or its byte is unknown.
- Built with `--cfg nex_draft_marks`, every head is written with marks: the whole test suite passes that way too, and CI runs it.
- `test_scheduled_publishing_fires_on_time` no longer races the clock: it checked that a schedule due 800 ms ahead had not fired right after a reopen, which a slow runner's reopen could outlast. The schedule is now 3 s ahead, the check runs only while well before it, and every wait allows 20 s.

## [0.9.38] - 2026-12-11

The memory report gives the session table's heap.

### Added

- `Memory::session_bytes`: the heap the session tables hold, estimated: the sessions and revocation entries `sessions` counts, the index over them, the timers that reclaim them, the per-account index, device bindings, and the links between rotated tokens. Freed cells are kept for reuse, so it follows the most entries held at once, as the process's heap does; the allocator's own overhead is not counted. A process that judges its heap can now subtract the session table, which grows with sign-ins and with revocations kept for a day. One reading of `Database::memory` with 20,000 entries took about 2 µs in a release build on Windows.

### Tests

- With 20,000 sessions, half of them revoked, `session_bytes` counts 374 bytes an entry where the counting allocator shows 438 held by the database (the rest is the log's and the stores'); the test requires it between half the heap held and all of it.
- The session table's own figure grows with entries, moves only by its list of free cells when they are reclaimed, and barely moves while new entries reuse those cells.

## [0.9.37] - 2026-12-11

A signed-out session no longer holds its place in the session table for its whole lifetime.

### Upgrading

- No format change and no one-way step: 0.9.36 opens a database 0.9.37 wrote. Revocations an older version left (each until its session's expiry) are kept at most a day after the first open with 0.9.37.
- A revoked token reads as `Revoked { reason }` for a day after the revocation and as `Unknown` after, for every reason. Before, only a rotated token turned `Unknown` after a day; the rest read as `Revoked` until the session's expiry.

### Fixed

- A sign-out (`revoke`), a sign-out everywhere, an erased account, or a session displaced under `max_per_account` kept its entry in the session table until the session's absolute expiry (30 days by default), long after a live session would have been reclaimed at its idle limit (7 days by default), and each one counted against `max_sessions`. A site that signs users in and out grew by about 1 KiB of memory per sign-out for a month. Every revocation's entry now ends a day after it at the latest, never past the session's expiry, as a rotated token's has since 0.9.35.

### Tests

- Once a revoked 30-day session's entry has gone, its token reads `Unknown` and never validates again: after a compaction, after a reopen from a checkpoint written later, from one holding the session live, or from no checkpoint at all, after a restore of a backup taken after the revocation, and on a replica catching up. A restore to a point before the revocation brings the session back, as it should.

## [0.9.36] - 2026-12-10

Later backups no longer hold writes while they read the backup's log.

### Changed

- A later backup into a directory copies the commits already made while writes go on; writes wait only for the commits made meanwhile, the key files, and one sync. Before, writes waited while the backup's whole log was read again (it grows with every backup), the live log was read from its start, and the backup directory's name was flushed. Measured on Windows with a 20 MiB backup log in a debug build: the longest commit wait during the backup went from about 345 ms to about 100 ms.
- One backup at a time goes into a directory, from any process: a second one fails with `Error::Locked` until the first is done; that error's message now names both owners. Before, two backups into one directory were kept apart only within one database.

- Requires wal-db 1.7: the first sync after an open flushes the log's directory names even with nothing appended (1.6.2), so a later backup with nothing to copy before writes wait still flushes them before; and `Wal::last` reads a log's last record alone, so a later backup no longer walks its whole log a second time to find its end (opening it still reads it all), nor does a replica walk the database's log to find the last commit.

### Documentation

- How a backup directory grows: its log holds every commit since its base and is never shortened, each later backup reads it whole (now while writes go on), and only backing up into a new directory bounds it.

### Tests

- A later backup over a 20 MiB backup log reports the longest commit wait during it, and a commit never waits for the whole backup.
- A crash-point sweep over a full backup and two later ones: after a crash at any point, the backup directory restores every commit the last backup that returned holds, and the next backup into it works.
- A directory holding only a `LOCK` file takes a first backup; one whose lock is held is refused with `Error::Locked`.

## [0.9.35] - 2026-12-10

Sessions rotated after every request no longer fill the session table.

### Upgrading

- No format change and no one-way step: 0.9.34 opens a database 0.9.35 wrote. Tombstones of rotated tokens that an older version left (one per rotation, each until its session's expiry) are kept at most a day after the first open with 0.9.35.
- A token `rotate` replaced, presented after its successor was used, now revokes the session. A client that keeps sending the old token more than a minute after a rotation is signed out: send the new token from the rotation on.

### Fixed

- `rotate` left a tombstone for every replaced token until the session's expiry. A session rotated after each device proof (every four minutes for 30 days) held about 10,800 entries, and a full table refuses new sessions with `Busy`. A session now keeps the two tokens it replaced last, for a day at most; an older one reads as `Unknown`.

- A new database's directories (the database directory, `core`, `auth`, each realm's and space's) were created without syncing the directory holding them, and neither were the store directories lsm-db creates in them. On Linux and macOS a power cut soon after a database was created could take a whole directory with acknowledged commits in it. Each directory an open creates is now synced into its parent, the database directory's own name at every open, and each store's name after the store opens, in an open and in a restore. Windows was not affected: NTFS journals names.
- `Keys::vault` on macOS: a program not yet allowed to read the Keychain item, or a locked keychain, made the open wait for an answer to the Keychain's prompt, forever for a service with no one at the screen. It is now `Error::KeyUnavailable` at once: nex-db needs key-vault 1.3.1, whose read turns prompts off for its one call (for the whole process, for that moment).
- wal-db 1.6.1 (from 1.6.0): the log directory's name was synced only by the open that created it, and directories created above it never; a power cut could take the log directory with acknowledged records in it. nex-db now needs wal-db 1.6.1. No API or format change.

### Added

- Reuse of a rotated token: a kept token presented to `validate` or `prove_device` after its successor was used revokes the session (`Revoked { reason: Revoked }`) in a commit of its own and raises `SecurityEvent::RotatedTokenReused { account }`, counted as `rotated_token_reused` by the metrics recorder. The token replaced last gets a minute after its rotation for a request in flight. With split auth through a new channel operation.

### Tests

- 200 rotations of one session leave three entries, also after a reopen (at most two more there, from before the close); the token replaced last is refused without ending the session, an older one reads as `Unknown`, and the one before the last ends the session and raises the event. The same through split auth.
- Unit tests: a constant entry count over 60 rotations, the grace and the links, and the one-day limit at revoke and at restore.
- `tests/keys_vault.rs` on macOS: a Keychain item the `security` tool stored, which this program needs approval to read, keeps the database closed with `KeyUnavailable` at once.
- Power-cut tests on the simulated disk of the `outage` crash-test kit (`RUSTFLAGS="--cfg outage" cargo test --lib power_cut`): a new database's directories and an acknowledged file in them survive every state a power cut could leave, and a directory an earlier version created without syncing is made durable at the next open. Both failed before the fix. The crash-point sweep moves to `outage` 0.9.
- The scheduled-release tests wait for a run's report instead of reading it as soon as the release changes state: a run is reported after its commit lands, so the state can be seen first.

## [0.9.34] - 2026-12-10

The root key from the operating system's credential store.

### Upgrading

- Nothing changes unless the new `vault` feature is turned on; no format change and no one-way step. A database moves to a key in the store with `db.rekey(Keys::vault(name))`.

### Added

- `Keys::vault(name)` (feature `vault`): the root key read from the operating system's own credential store under `name`, as 64 hexadecimal characters. Credential Manager on Windows (a generic credential), the Keychain on macOS (a generic password whose service is `name`), and systemd credentials on Linux and other Unix systems (`$CREDENTIALS_DIRECTORY/name`, from `LoadCredential=` or `LoadCredentialEncrypted=`). Only the name is in the configuration. A missing secret, a name the store cannot hold, or a secret of the wrong form keeps the database closed with `Error::KeyUnavailable`. With split auth the auth process reads the store itself, so the application never holds the key.
- Built on key-vault 1.3's `OsFetch` with key-vault's default features off: the feature adds key-vault and no other crate to the build (checked with `cargo tree` on Windows, Linux, and macOS).

### Fixed

- wal-db 1.6 (from 1.5): after a failed sync, opening the log again in the same boot could acknowledge records that were not on the disk. nex-db now needs wal-db 1.6. No API or format change.

### Tests

- `tests/keys_vault.rs` on the platform's own store (Windows through `cmdkey`, Linux by running again with `$CREDENTIALS_DIRECTORY` set): a database created with a stored key opens with it again, and not with another stored key, a missing name, a name the store cannot hold, a secret one byte short, or the default key file. With split auth the auth process reads the store, the application process loads no key, and a missing name keeps the database closed. On Linux an unset `$CREDENTIALS_DIRECTORY` is `KeyUnavailable`. On macOS, where the Keychain asks before a test reads an item the `security` tool stored, a name it does not hold and refused names are `KeyUnavailable`; key-vault's own tests read the Keychain.

## [0.9.33] - 2026-12-09

Related content: an entity's declared relations, then the entities that share its terms.

### Upgrading

- A field named `related` now detaches a deleted entity it refers to (`Rule::Detach`) unless the entity's type declares a rule for it; before, the delete was refused (`Rule::Restrict`). Detaching publishes a new revision of a published body without the reference.
- Nothing to enable, no format change, and no one-way step: 0.9.32 opens a database 0.9.33 wrote.

### Added

- `Content::related(id, limit)`: up to `limit` (1 to 100) published entities related to `id`, for a "related posts" block. First the entities its published body declares in its `related` field (an entity or a list of them), in that order; then the published entities of its type and site that share the most terms with it, ties to the most recently first published. Each once, never `id` itself; empty when `id` is not published. Read from the listing rows each term already has: no new rows.

### Tests

- `tests/related.rs`: shared terms ranked by count and then by time, limited to the type and site, published entities only; declared relations first and in order, published ones only, from the published body; a deleted relation detached, and a declared rule kept; a sticky entity counted once per term, and the result after a reopen; a limit out of range refused.
- Unit test: the ranking.

## [0.9.32] - 2026-12-09

Assets: images, video, audio, and documents as entities of type `asset`, found by the hash of their media.

### Upgrading

- An entity of type `asset` stored by an earlier version without the asset fields reads as before (`Entry::asset()` is `None` for it), and its next write must give them: every write of an `asset` entity is now checked.
- Nothing to enable and no one-way step: 0.9.31 opens a database 0.9.32 wrote, and its changes to assets are picked up when 0.9.32 opens it again.

### Added

- `Asset` builder: `Asset::new(media_type, size, hash)`, `.dimensions`, `.duration`, `.focal_point`, `.alt`, `.caption`, `.credit`, `.variant_of`, made into an `Entity` with `Entity::from`. The media bytes are the application's; the asset holds their 32-byte hash.
- Every write of an entity of type `asset` checks its fields (`Error::Invalid { field: "asset" }`): a media type, a size, and a hash are needed; dimensions and the focal point come in pairs and in range.
- `Entry::asset() -> Option<AssetInfo>` reads the fields back, alt text, caption, and credit in the entry's locale.
- `Content::assets_with_hash(&[u8; 32])`: the assets whose working drafts hold the hash, in any locale and status, oldest first, at most 64, to find a file already stored. From a hash index written with each asset; under the space's index key it holds a keyed digest of the hash, not the hash. A store an earlier version wrote to has the index built at its next open.
- `Content::variants(id)`: an asset's variants with their names. A variant's `variant_of` reference is deleted with its original (`Rule::Cascade`), whatever the type declares.

### Tests

- `tests/assets.rs`: every field read back and after a reopen; bad assets refused at create, draft save, and translation; alt text per locale; the hash index across a new file, a translation, the trash, a delete, and a reopen; variants listed, refused for a page, a missing entity, and itself, and deleted with the original; two assets each the other's variant deleted together.
- Unit tests: the field checks, the rows following the hash, a keyed row holding no part of the hash, and rows a store lacks built at open.
- `tests/commit_keys.rs`: the window test no longer fails on a slow run whose write landed past the window before the reopen.

## [0.9.31] - 2026-12-09

Sealed audit records: the auth audit chain's events and accounts encrypted at rest.

### Upgrading

- After `Database::enable(Feature::SealedAudit)`, 0.9.29 and 0.9.30 report the database as made by a newer nex-db ("NEX-1015: ... made by a newer nex-db (format 4)"), and 0.9.28 and older report it as corrupt ("NEX-1007: the catalog checkpoint failed a check"). It is not corrupt, and should not be restored from a backup: it needs 0.9.31 or later. A database where it was not enabled is unchanged.

### Added

- `Feature::SealedAudit`: every realm's audit chain seals the action and target of each record of a later commit, with AES-256-GCM-SIV under a key derived from the realm's audit key, padded so every event seals to one size. The nonce is the record's id, so the same record seals to the same bytes: replay after a crash and a replica write the chain exactly as it was first written. The switch is at the commit that enabled it, kept in the catalog checkpoint. Records written before stay as they were. Times, commits, and the number of records stay readable. Audit exports open the sealed records. With split auth the auth process seals.

### Changed

- crypt-io 1.11.1, with `aead-aes-gcm-siv` under the `auth` feature.

### Tests

- `tests/sealed_audit.rs`: records before the switch stay, records after show neither event nor account; a reopen; an export opens them; a changed sealed record fails the export; a replica's chain is the primary's, byte for byte, across the switch.
- `tests/crash.rs`: a kill after the switch, the chain cut short, and the replay writes the same bytes.
- `tests/split.rs`: sealing in the auth process, in a realm defined after the switch, and across a reopen in either mode.
- Unit tests: a sealed record opens only under its own id, time, actor, and key; one size for every event; the catalog keeps the commit that enabled it.

## [0.9.30] - 2026-12-09

Content releases: many entities published or unpublished in one commit, now or at a set time.

### Upgrading

- After `Database::enable(Feature::Releases)`, 0.9.29 reports the database as made by a newer nex-db ("NEX-1015: the catalog checkpoint was made by a newer nex-db (format 4)"), and 0.9.28 and older report it as corrupt ("NEX-1007: the catalog checkpoint failed a check"). It is not corrupt, and should not be restored from a backup: it needs 0.9.30 or later. A database where no feature was enabled is unchanged and still opens in older versions; one with only commit keys enabled still opens in 0.9.29.

### Added

- `Database::enable(Feature)`, `features()`, and `is_enabled(Feature)`, with `Feature::CommitKeys` and `Feature::Releases`. Each feature is a one-way step for older versions, taken only when the application asks. A feature other than commit keys writes the catalog in format 4, a feature mask after the format number; a version refuses a mask bit it does not know as made by a newer nex-db.
- Releases, on `ContentTx` and `Content`: `create_release`, `add_to_release`, `remove_from_release`, `schedule_release`, `cancel_release_schedule`, `publish_release`, `delete_release`; `Content::release(id)` and `releases()`; `ReleaseId`, `Release`, `ReleaseItem`, `ReleaseState`, `Released`, `MAX_RELEASE_ITEMS`. A release publishes and unpublishes its items, and becomes `Published`, in one commit; one item that cannot run fails it and nothing is published; deleted or trashed entities are skipped and listed. It publishes each draft as it is when it runs. At most 1,000 items, whose sizes must fit one commit, checked when items are added and again when the release is scheduled.
- Scheduled releases run on the schedule thread within moments of their time, or at the next open when the time passed while the database was closed, exactly once. `Observer::on_release(&ReleaseEvent)` reports each run, with how late it ran; a run that fails leaves the release `Failed { at, reason }`, kept to be fixed and run again, and the report names the item that failed (`ReleaseEvent::item`): the one whose publish failed, or the largest when a draft grew past what one commit holds.

### Tests

- `tests/releases.rs`: refused until enabled, and the catalog in format 4 after; one commit; drafts as they are when the release runs; all or nothing; skipped entities; scheduled, cancelled, missed while closed (reported late), and failed releases, with the failing item named, a draft grown after scheduling included; the item and size limits, at add and at schedule; transactions; reopen and restore.
- The crash sweep runs a scheduled release through every crash point (88): after each, the release ran exactly once.
- A unit test: a release never runs before its time or twice, with two runs racing.

## [0.9.29] - 2026-12-08

Commits can carry an idempotency key, so a retried request commits at most once.

### Upgrading

- After `Database::enable_commit_keys()`, 0.9.28 and older report the database as corrupt ("NEX-1007: the catalog checkpoint failed a check"). It is not corrupt, and should not be restored from a backup: it needs 0.9.29 or later. Older versions cannot be changed to say so. A database where `enable_commit_keys()` has not run is unchanged and still opens in older versions.

### Added

- `Database::commit_with(CommitOptions, |tx| ..) -> Result<Committed<T>>`. With `CommitOptions::idempotency_key(&[u8])` (1 to 128 bytes), a commit whose key was used within the idempotency window runs nothing and returns `Committed::Duplicate { position }`; otherwise the closure commits with the key in the same log record and returns `Committed::New(value)`. Two commits racing with one key commit once. A closure that fails or stages nothing records no key. `attempts(n)` and `serializable(bool)` set how the closure runs.
- `Database::enable_commit_keys()` and `commit_keys_enabled()`. Keys are refused until it has run. It is a one-way step for older versions: it writes the catalog in format 3, which versions before 0.9.29 refuse to open, so no older version commits without recording keys. A database where it has not run opens in any version.
- `Builder::idempotency_window(Duration)`, default 24 hours.
- `Error::NewerFormat { what, format }` (NEX-1015): a catalog in a format newer than this version knows is reported as made by a newer nex-db, not as corrupt, so later one-way steps read right in this version.
- Keys are kept as BLAKE3 digests in a store of their own (`keys/store/`, engine 6), included in backups, restores, and replica shipments. A checkpoint drops keys older than the window.

### Tests

- Keys refused before enabling, with the catalog left in format 2; one commit per key, across a reopen, a compaction, a restore, and a replica; expiry after the window, with both ends of the window checked at a given time; racing commits with one key; no file holds a key as given; split auth.

## [0.9.28] - 2026-12-08

Accounts can be found by an external identity, for OpenID Connect and OAuth sign-in.

### Added

- `link_external(account, provider, subject)`, `unlink_external(account, provider, subject)`, and `find_external(provider, subject)` on `Auth`, the first two also on `AuthTx`. The application checks the provider's token, then finds the account by the subject it vouched for and issues a session. `provider` is the application's own name for the provider (1 to 64 printable ASCII bytes), `subject` 1 to 255 bytes; both are compared exactly. An identity is stored only as a keyed digest, like an identifier, in a domain no identifier reaches, and counts among the account's five identifiers. It is linked to one account at a time; an account keeps at least one identifier or identity; erasing the account frees its identities. With split auth the calls go to the auth process.
- `SecurityEvent::ExternalLinked { account }` and `SecurityEvent::ExternalUnlinked { account }`, raised once the commit of a link or an unlink lands (not for a refused link, an unlink of nothing, or a transaction that fails). The metrics recorder counts them as `external_linked` and `external_unlinked`.

### Tests

- External identities: no file holds the provider or the subject; an email address finds nothing; a suspended or banned account found by its identity gets no session; the security events, embedded and with split auth.
- Split auth: the message kinds are read from the source and checked to be distinct.

## [0.9.27] - 2026-12-08

An entity's routes can be listed, and moving a page moves the pages under it.

### Added

- `Content::routes(id) -> Vec<(site, path, RouteEntry)>`: every route that names the entity, sorted by site and path: its pages in each locale, the redirects to it (the 301s its moves left and those added with `add_redirect`), and the paths its trash or delete left gone. Never a canary, a draft path, or a path another entity has taken since. After an older version wrote, the open rebuilds the rows from the paths entities hold and the paths their revisions were published at; redirects added with `add_redirect` by a version before 0.9.27, and the 301 left at a path that version served only between two moves with no publish between, are not listed (they still redirect). Route rows hold a digest of the path, so those paths cannot be read back.

### Changed

- `set_path` and `set_path_in` move the entity's descendants in the page tree with it, in the same locale: each draft or published path under the old path moves to the same place under the new one (`/docs/intro` to `/guide/intro`), and each published path that moves leaves a 301. Paths elsewhere stay. When another page is served at a descendant's new path, the whole change is refused and nothing moves.

### Storage

- Content stores gain path rows (`H`, or `h` without an index key), sealed like routes, written with each route write, and the mark `\0meta/paths`. A store an older version wrote to, detected by the mark at open, gets rows for its heads' paths and its revisions' paths; rows a re-key by an older version left under a retired key are dropped first. 0.9.26 opens a database 0.9.27 has written and leaves the rows alone.

## [0.9.26] - 2026-12-08

Old revisions can be brought back.

### Added

- `ContentTx::revert(id, revision)` and `Content::revert`: copy a revision's fields and path into the working draft of the locale it was recorded in. No revision is recorded and readers see no change until the draft is published, which records a new revision with the revision's contents, so the history only grows. Refused for an entity in the trash, a revision the entity does not have, or a locale it no longer has.

### Tests

- A re-key under device writes: a writer binds a device, issues, proves, revokes, and removes it while devices bound under the first key are sealed again by three re-keys; each re-key ends at its checkpoint, and every kept device stays listed, provable, and readable after a reopen under the last key.

## [0.9.25] - 2026-12-08

Sessions can be bound to a key their device holds.

### Added

- Feature `device` (off by default; needs Rust 1.87, through crypt-io's pure-Rust P-256 and Ed25519; the rest of nex-db stays on 1.85): `DeviceKey::p256` (65-byte uncompressed SEC1, as WebCrypto exports it) and `DeviceKey::ed25519`; `Auth::bind_device(account, &DeviceKey) -> DeviceId` (also in a transaction, at most 32 per account, stored sealed), `devices(account)`, and `remove_device(account, id)`, which ends the sessions bound to that device in the same commit.
- `SessionSpec::device(id)` and `.prove_every(duration)` (1 minute to 24 hours, default 10 minutes); `Session::device()`. A bound session validates only while a proof of its device's key holds in this process: `device_challenge(token)` gives 32 bytes, the device signs them, and `prove_device(token, challenge, signature)` accepts each challenge once per session, within five minutes, never after a newer one, and only in the process that made it.
- `Validation::ProofNeeded`, for a bound session with no fresh proof: like every outcome but `Valid`, the caller is a guest.
- `SecurityEvent::DeviceProofFailed`, raised through the observers (in the application's process under split auth) when a proof is refused. This version's defence idea: a token used without its device.

### Changed

- The session checkpoint is format 3 while a live session is bound (each live session then carries its binding); otherwise it stays format 2. Bound sessions are issued with a log operation of their own; unbound ones are written as before.
- CI builds every feature but `device` on Rust 1.85.
- The first `bind_device` is a one-way step: 0.9.24 refuses a database that has bound a device. A database that binds none stays readable by 0.9.24.

## [0.9.24] - 2026-12-08

Previews resolve drafts at their own paths.

### Added

- `Content::resolve_draft(site, path) -> Result<Option<RouteEntry>>`: the route a preview serves, as if every entity being written, waiting for review, or published were published from its working drafts. A page stays its entity's while one of the entity's drafts keeps the path; a draft takes the place of a redirect, a gone marker, or a canary, as its publish would; a page whose entity's drafts all moved away answers a 301 redirect to the entity; when the drafts of several entities set the path, the entity created first answers. Archived and trashed entities are left out. `resolve` is unchanged and never answers a draft.
- Draft route rows in each content store (`D`, keyed digests of the site and path, then the entity), written in the same batch as the head, so they hold no memory. A store without them (0.9.23 and earlier, or one such a build wrote to) builds them from the heads at its next open (`\0meta/drafts`). Not a one-way change: 0.9.23 opens and writes a database 0.9.24 has opened, leaving the rows as they are, and 0.9.24 builds them again at its next open.

### Changed

- A head write whose draft paths change deletes and puts their rows in its batch: one keyed BLAKE3 digest per draft path of the old and the new head.

## [0.9.23] - 2026-12-08

A database says when a compaction is due after a conversion.

### Added

- `Database::compact_due() -> CompactDue`: whether `compact` is due because content was sealed from plaintext (`sealed()`) or route, unique value, and listing rows moved to keyed digests (`keyed()`), whose old values or names stay in the stores' older files until a compaction. Each content store records the reasons (`\0meta/due`) in the same write as the first change that converts something, and the open writes them before it returns, so the answer holds right after `open` and after a crash, and a backup carries them as they were. `compact` clears them after its merge, and the sealed reason only once no plaintext is left, so call `encrypt_content` first. A store no version from 0.9.23 on has opened has no record: at its first open one that holds content reports `keyed` when it is under keyed digests and `sealed` when it is stored under keys, compacted or not. A new database reports neither.

## [0.9.22] - 2026-12-08

Files written whole survive a crash on FAT and exFAT.

### Fixed

- On FAT and exFAT a rename over a file removes the old file before it renames the new one, so a crash between the two could leave neither under the file's name: the catalog checkpoint, the key ring, the key check, the root key file, the session checkpoints, the sealed mark, or a backup's manifest. A missing key ring keeps the database closed. The new file is now first renamed to the file's name with `.next` added, which happens only once it is whole and synced, then renamed over the old one; a read that finds no file and a `.next` copy takes the copy. An unseal also removes a sealed mark left under `.next`, and moving off the directory key wipes a key file left there. Unix and NTFS rename in one step and never leave that state.

## [0.9.21] - 2026-12-08

A re-key finishes on file systems that refuse to rename over an open file.

### Fixed

- On exFAT and FAT a re-key never finished: the data key file was renamed over while its handle was still open, which those file systems refuse, so `key_status` kept `finishing()` true and `encrypt_content` and the next re-key returned an error. The database still opened with the new key and lost nothing. The handle is now closed before the rename and opened again after it; a call that needs the file meanwhile waits for the swap, as before.
- Where a rename over a file is not one step (FAT and exFAT), a crash in the middle of it could leave only the new data key file, `account-keys.next`, and the next open would have started an empty data key file in its place, leaving every account's private records unreadable. The new file is whole by then (it is synced before the rename), so the open takes it. A failed rename no longer removes the new file when the old one is already gone.

## [0.9.20] - 2026-12-07

Keyed store keys: the content stores' keys hold keyed digests in place of route paths, unique values, and listing groups.

### Changed

- Route, unique value, and listing rows in the content stores are keyed by a keyed BLAKE3 digest of the names they were keyed by before: a route's site and path, a unique field's type, field, and value, and a listing group's site, type, and filter. Lookups are unchanged (each was an exact match), and listings keep their order (by time and entity id, which stay in the key). A copy of the files no longer shows paths, unique values, or type names. The digests are under each space's index key, which comes from a content index key the same in every key generation: a re-key leaves the digests as they are (see `docs/API.md`, Keyed store keys).
- A store written before 0.9.20 moves to keyed digests at its first open with 0.9.20: routes are moved a page at a time, and listing and unique value rows are written again from the heads. A crash at any point leaves a store the next open finishes. Run `compact` afterwards so older store files keep no copy of the names.
- `auth/keyring` format 2 carries the content index key. Format 1 is still read; the next re-key writes format 2.
- With split auth the content keys the auth process hands over include the index key (a change to the split-auth wire; both processes come from the same build, as before).
- Versions before 0.9.20 do not open a database once 0.9.20 has opened it. The first open writes each content store's applied mark (`\0meta/applied`) as 9 bytes instead of 8, and 0.9.19 and earlier refuse it with `Error::Corrupt` (NEX-1007, "the content store mark failed a check") rather than open the store with its routes missing. Going back to an earlier version means restoring a backup taken before the upgrade.
## [0.9.19] - 2026-12-07

Secure deletion: every file nex-db drops is overwritten before it is removed, and `Database::compact` leaves no deleted or overwritten value in the stores or the log.

### Added

- `Database::compact()`: an empty log record and a checkpoint, then a full merge of every store. Afterwards no store file and no log record holds a value deleted or overwritten before the call. With split auth the auth process compacts its own stores (a new split-auth request). Run it after `encrypt_content` to remove the plaintext a conversion leaves in older store files and the log.

### Changed

- Secure deletion, always on (lsm-db 1.12.1, wal-db 1.5): store files a compaction replaces, store files an interrupted compaction left (at the next open), and the parts of the commit log a checkpoint drops are overwritten with zeros and flushed before they are removed. A log whose start was overwritten refuses to open if its head marker is lost, instead of being read from the start. Cost: each dropped byte is written once more; commits and reads do not change (see `docs/API.md`, Secure deletion).
- `compact` and `encrypt_content` commit an empty record (no sections) before their checkpoint, so the log keeps only that record and every byte before it is overwritten, in the segment the log is still writing too. Without it, a conversion with no commit after it left its newest record, written before the seal, at the log's start.
- Requires lsm-db 1.12.1 and wal-db 1.5.

## [0.9.18] - 2026-12-07

Content at rest: the content parts of the log, the content stores' values, and backups hold content sealed, and a database written before converts in place while it serves calls.

### Added

- Content encryption at rest. Every content part of the log (sealed sections, flag bit 0) and the values of entity heads, revisions, routes, a space's settings, and its types are encrypted with XChaCha20-Poly1305 under a log seal key and a file key of each space's own, derived from the root key through a content root key. A value is bound to its store key and a log record to its place in the log. Listing, tree, schedule, unique, and reference rows hold ids or flags in their values and stay as they are; every store key stays readable (see `docs/API.md`, Content at rest).
- In-place conversion of content stored in plaintext: from the first open with 0.9.18 every new record and value is sealed, and a pass seals the stored values, 16 batches of 256 at each checkpoint. Readers and writers go on throughout. Once a space holds no plaintext, its store records it (`\0meta/sealed`), and plaintext where a sealed value or record belongs is refused as damage.
- `Database::encrypt_content()` runs the pass to the end now and checkpoints.
- `KeyStatus::content_sealing()` and `KeyStatus::content_resealed()`.
- Content log operation 11: the first section under a re-key's new keys.

### Changed

- `Database::rekey` seals content again under the new keys, and keeps each space's previous keys in the key ring until its values are sealed again and the log holds nothing under them.
- Sealed mode keeps the content keys (a content root key derives no auth key): content goes on, and spaces can be defined, while sealed.
- Versions before 0.9.18 do not open a database once it has written a sealed content record.
- With split auth the auth process derives the content keys and hands them to the application process at the open and at each re-key (a change to the split-auth wire; both processes come from the same build, as before): content is sealed in both modes and a directory still opens in either. No auth key can be derived from the content keys.

## [0.9.17] - 2026-12-07

A root key the application holds in memory, so neither the database directory nor its backups need to hold key material.

### Added

- `Keys::secret(&mut [u8; 32])`: the root key as bytes the application gives, for a key derived from a secret of its own or fetched from a key service. nex-db copies the key into memory it overwrites when dropped, overwrites the caller's buffer with zeros, and never writes the key to disk. A key of 32 zero bytes is refused at open with `Error::KeyUnavailable`. `Debug` prints `Keys::secret(..)`, and comparing two such sources takes the same time whatever the bytes.
- `db.rekey(Keys::secret(&mut key))` moves an existing database off the key file in its directory: the file is overwritten and deleted (0.9.15), and backups taken from then on hold no key material.

### Changed

- Split auth refuses `Keys::secret` at open and at a re-key, as it refuses `Keys::env`: the auth process would have to take the key from the application.

## [0.9.16] - 2026-12-07

A limit on the sessions one account keeps, enforced in the commit that issues a new one.

### Added

- `SessionSpec::max_per_account(n)` and `SessionSpec::per_account()`. Issuing a session with a limit revokes the account's oldest live sessions beyond `n`, this one included, in the same commit. Sessions issued earlier in the same commit count, and one of them beyond the limit is not issued. Two issues with a limit for one account conflict, so the second runs again and counts the first's session, and the limit holds under concurrent sign-ins. `0` means no limit of its own; the hard limit of 1,000 sessions per account stays. Single-use tokens do not count.
- `RevokeReason::Displaced`: `validate` answers `Revoked { reason: Displaced }` for a session a newer one took the place of. The audit chain records it as `session.displaced`.
- Revoke reason 5 (displaced) in log operation 3 and in the session checkpoint.

### Fixed

- The 0.9.15 changelog listed the 0.9.14 heading twice.

## [0.9.15] - 2026-12-07

Online re-keying: a new root key and new encryption keys while the database serves calls.

### Added

- `Database::rekey(keys)` and `Replica::rekey(keys)`. The key ring `auth/keyring` is written first, sealed under the new key; from then on only the new key opens the database. Every realm then seals new log sections, account-store values, and its session checkpoint under keys of the new generation, one commit adds a `keys.rekeyed` event to every realm's audit chain, a pass seals the account store's values and the data key file again, and once nothing the database may read again is under the previous keys (usually at the checkpoint the call ends with) the ring is written without them. A key file inside the directory that is no longer the source is overwritten with zeros, synced, and deleted; on SSDs, copy-on-write file systems, or disks with snapshots, copies of it may remain. After a key may have leaked, a re-key protects what is written from then on: destroy backups taken under the old key, or restore each into a new directory and re-key it. The pass reads the store a page of 256 values at a time and holds the apply lock for one page at most; the data key file is written again beside the old one, with its lock taken only to seal the slots written meanwhile and to swap the files. Each step is safe to crash after. With split auth the auth process reads the new key and does the work.
- What a re-key keeps: the keyed digests of tokens, API keys, recovery codes, passkey credential ids, and identifiers (nex-db keeps only the digests, so it cannot compute them again under a new key), the audit chain's keys and the audit export signing key, and the shipment key. The ring holds them.
- `Database::key_status` and `Replica::key_status`, returning `KeyStatus`: the number of re-keys, whether the last one is still finishing, and the values it has sealed again so far, for following a re-key from another thread. A re-key interrupted by a crash or a restart finishes at the next checkpoint, skipping what is already under the new keys.
- `SecurityEvent::Rekeyed`, counted by `metrics::Recorder` as the kind `rekeyed`.
- Log operation 19 (a re-key), and the key id of a sealed auth section, account-store value, or session checkpoint now names its key generation (`generation << 8 | 1`; generation 0 keeps id 1).

### Changed

- An auth commit staged before a re-key and sequenced after it runs its closure again (`Error::Conflict` inside the retry loop), so the log never holds a section under the previous keys after one under the new keys.
- A replica checks the key id of every auth section of a shipment before it writes the record. At the first record under keys it does not hold it commits the records before it and returns `Error::KeyUnavailable`, instead of halting on the record it cannot open.
- A backup copies `auth/keyring`, and a backup and a re-key wait for each other. An incremental backup into a directory taken before a re-key is refused: back up into a new one.
- `auth/account-keys` format 2 names the generation of the file key its slots are sealed under. Versions before 0.9.15 do not open a re-keyed database.

## [0.9.14] - 2026-12-07

A per-minute budget for a realm's admin listings, so code that walks every account to copy out its sessions and keys is slowed and seen.

### Added

- `RealmPolicy::listing_budget(items)` and `RealmPolicy::unlimited_listings()`. A realm's admin listings (`Auth::sessions`, `Auth::api_keys`, and `Auth::passkeys`) together return at most the budget's items a minute, 10,000 by default; an empty listing counts one. The listing that crosses the budget is answered whole; after it every admin listing of the realm returns `Error::Busy { what: "the admin listing budget" }` until the next minute. Sign-in, session checks, and `account(id)` are not listings. With split auth the auth process keeps the count.
- `SecurityEvent::ListingBudgetExhausted`, raised in the application process for each refused listing, counted by `metrics::Recorder` as the kind `listing_budget_exhausted`.

### Changed

- A realm policy with a listing budget other than the default is written as format 2 in the realm's catalog definition. Versions before 0.9.14 do not open a database that holds one. A database whose realms keep the default is written as before.
- Cost: the check is one read of the realm's policy, one clock read (`sessions` shares its own), and a lock taken twice, about 12 ns per listing. Measured on Windows with the new `auth/list_sessions` bench, a listing of one session, six rounds: 270.0 ns median in a realm with no limit (265.5 to 276.9), 282.1 ns with a budget it never reaches (280.0 to 303.4). Sign-in and session checks do not change.

## [0.9.13] - 2026-12-07

Sealed mode: an operator can take every auth key out of memory until they unseal the database.

### Added

- `Database::seal`, `Database::unseal`, and `Database::is_sealed`. A seal refuses new auth commits, waits for the ones under way, checkpoints, writes the file `auth/sealed`, and drops every realm's keys, data keys, and audit chain, and the root key. Every auth call then returns `Error::Sealed`; content calls and commits go on, checkpoints still truncate the log, and a primary still ships to its replicas. The mark outlives the process: the database opens sealed, after checking its root key, until it is unsealed. An unseal fetches the root key again from its source, checks it, loads every realm, writes each realm's session checkpoint, removes the mark, and serves auth calls again; sessions issued before the seal are valid again until they expire. Both are idempotent. With split auth the auth process seals and unseals, and the application process still never loads the key.
- `Error::Sealed` (NEX-1011, the code `docs/API.md` had reserved for sealed mode as `AuthHalted`).
- `SecurityEvent::Sealed` and `SecurityEvent::Unsealed`, counted by `metrics::Recorder` as the kinds `sealed` and `unsealed`.
- `define_realm` is refused with `Error::Sealed` while sealed. A seal from inside a commit's closure, which would wait for itself, is refused with `Error::Invalid`. `hash_password` is refused while sealed.

### Fixed

- `metrics::Recorder` counted errors up to NEX-1012 only, so `ReadOnlyReplica` (NEX-1013) and `ReplicaBehind` (NEX-1014) were never counted. Every code is counted now.

### Changed

- A restored database that opens sealed applies its revocations again at the unseal, not at the open.
- Each realm's keys sit in 32 stripes, each on its own cache line, so a session check reads them under its own thread's stripe lock and many threads write no shared line. Measured on Windows with `auth/validate_hit/1` and the new `auth/validate_threads_8`, 0.9.12 and 0.9.13 run in turns, six rounds each: one thread 194.8 to 236.4 ns (median 212.7; 184.1 to 222.2, median 194.1 in 0.9.12), eight threads at once 293.6 to 315.2 ns per check (median 302.6; 240.1 to 311.4, median 284.1). A first version with one lock and a shared reference count took 608 to 744 ns on eight threads.

## [0.9.12] - 2026-12-07

The stores' block indexes are read through the block cache, so the memory budget bounds them. Requires wal-db 1.4.2.

### Fixed

- Requires wal-db 1.4.2 (1.4 before). Up to 1.4.1, when a power loss after a checkpoint left the commit log's files ending before the log's new start, the records written after it got positions below that start, and the next open skipped them or refused to open. nex-db's checkpoint only drops records below one that was already synced, so its own writes should not lead there, but the fix is taken whatever the cause. A test cuts the log's file below its start after a checkpoint and checks that the records committed after it are all read at the next open; it fails on wal-db 1.4.0.

### Changed

- Requires lsm-db 1.11, with `LsmConfig::cache_index` on for every store the budget sizes. A run's block index is still read whole and checked at open, then kept as a top level of one entry per 64 index entries; the parts are read through the shared block cache when a read needs them, checked against the checksums taken at open, and evicted under the budget like data blocks (they are given more chances to stay). `Memory::store_index_bytes` is now the top levels only, about a 64th of the index; the parts are in `store_cache_bytes`.
- The 0.9.11 notes counted bloom filters in `store_index_bytes`. nex-db builds lsm-db without them, so that figure was the block indexes alone, and they are what is now in the budget.
- Measured on Linux at 10,000,000 published pages with a path, reopened with a 64 MiB budget and every entity read: the heap held 50.7 MiB, of which 2.4 MiB is the top levels (175.7 MiB with the whole indexes in memory, 154 MiB of it indexes). 200,000 reads spread across all of them, with the indexes larger than the cache, take 37.8 us each (26.2 us with the whole indexes in memory), since a read can first read an index part from the file; reading a set of 10,000 entities again takes 11.0 us (11.5).
- Reads at the default budget, where the index parts fit in the cache, measured on Windows with `src/content/latency.rs` (200,000 posts, a reopened database), 0.9.11 and 0.9.12 run in turns, six rounds each: a warm unique check takes 2.14 to 2.51 us (2.09 to 2.24 in 0.9.11, medians 2.30 and 2.14) and a warm listing page of 10 2.27 to 2.54 us with one 6.5 (2.14 to 2.22), since a read in each run now also looks up its index part in the cache. Cold reads, warm children, and due schedules are within the machine's spread in both (cold unique check 3.4 to 4.0 us against 3.2 to 5.4, cold children 6.8 to 7.6 against 4.5 to 7.3, due schedules 1.4 to 2.0 against 1.7 to 2.3).

## [0.9.11] - 2026-12-04

One memory budget for the caches and write buffers, however many realms and spaces a database has.

### Added

- `Builder::memory_budget(bytes)`, 64 MiB by default and at least 4 MiB. Half is one block cache shared by every store; a quarter is the stores' write buffers, divided evenly, at most 4 MiB and at least 256 KiB each; an eighth is the spaces' entry caches and an eighth their route caches, divided evenly. The shares are set again whenever a realm or space is added.
- `Memory::budget_bytes`, `budget_held_bytes` (what the parts in the budget hold now), `entry_cache_bytes`, and `route_cache_bytes`.

### Changed

- Requires lsm-db 1.10, for a block cache shared across stores and a write buffer bound that can change while a store is open.
- The entry and route caches are bounded in bytes, each entry and route charged its estimated heap, instead of by count (4,096 entities and 65,536 routes per space before, whatever their size). An entry larger than a 64th of its space's entry cache (128 KiB at the default with one space), or a route larger than an eighth of its route cache, is read from the store each time.
- Each store had an 8 MiB block cache and a 4 MiB write buffer of its own, so memory grew with every realm and space. `Memory::store_buffer_bytes` is now the one block cache plus the write buffers' shares.
- Outside the budget: the snapshot overlay (64 MiB), the change feed (4 MiB), sessions, and a compaction's buffers, each bounded on its own; and two parts that grow with the data, the stores' block indexes and bloom filters (`Memory::store_index_bytes`, about 16 bytes per entity) and the search index. Measured with a 16 MiB budget, every entity read and every path resolved twice after reopening: at 1,000,000 published pages (Windows) the budgeted parts held 10.1 MiB and the indexes and filters 15.3 MiB; at 10,000,000 (Linux) 10.8 MiB and 154 MiB.
- Reads, measured on Windows with `src/content/latency.rs` (200,000 posts, a reopened database at the default budget), 0.9.10 and 0.9.11 run in turns, six rounds each: a cold unique check takes 3.2 to 5.7 us (9.4 to 16.4 in 0.9.10) and the cold children of a parent 5.6 to 9.8 us (9.1 to 15.8), since the one block cache is 32 MiB where each store had 8 MiB. Warm reads are within the machine's spread in both (unique check 2.1 to 3.5 us, children 2.1 to 4.4, a listing page 2.2 to 3.6 with one 8.3, due schedules 1.6 to 2.9).

## [0.9.10] - 2026-12-04

Short store scans start from the block cache (lsm-db 1.9): children, due schedules, and listing pages.

### Changed

- Requires lsm-db 1.9. A store scan reads the first block it needs from each run through the store's block cache and starts inside it at the first key in range; the blocks after the first are still read from the file without caching. Measured on Windows in a reopened database of 200,000 posts with a unique slug, a parent, and a schedule, 0.9.9 and 0.9.10 run in turns: the 20 children of a parent take 2.4 to 2.8 us warm (15.6 to 16.3 in 0.9.9) and 8.5 to 11.6 us cold (17.4 to 17.8); a listing page of 10 takes 2.3 to 2.4 us (10.9 to 11.0); reading the due schedules when 10 are due takes 1.6 to 2.0 us (12.3 to 12.6). A unique check is a point read and does not change (2.1 us warm, 8.3 to 9.3 cold).

## [0.9.9] - 2026-12-04

Unique values, the page tree, and schedules are read from the store, so they hold no memory.

### Changed

- Each unique value of a published entity, each entity's place under its parent, and each schedule is a key in the content store, written in the same batch as the entity. Memory no longer grows with entities that use them: a reopened database of 100,000 posts with a unique slug, a parent, and a schedule held 1,007 bytes per post in 0.9.8 and 9 now (1,071 and 10 at 1,000,000). A store from an older version has the keys written at its first open.
- Costs, measured on Windows in a reopened database of 200,000 such posts: a publish refused because another entity holds the value takes 2.5 to 3.1 us warm (1.7 to 2.8 before) and 10 to 14 us cold (2.3 to 3.4); the 20 children of a parent take 17 to 28 us (0.16 to 0.29); reading the due schedules when one is due takes 12 to 19 us (0.12 to 0.18). The children and the due schedules are short store scans, and lsm-db reads a scan's blocks from each run's file without its block cache, so a larger cache would not help; the fix is in lsm-db and comes in the next release. A listing page pays the same since 0.9.6. A publish that changes a published unique value reads the old revision once.

### Added

- `Content::try_children(id) -> Result<Vec<EntityId>>`: the children of an entity, read from the store.

### Deprecated

- `Content::children`: use `try_children`. It returns no children when the store cannot be read.
- `Memory::unique_values`, `Memory::children`, and `Memory::scheduled` return 0.

## [0.9.8] - 2026-12-04

The stores' write buffers hold their keys and values in large chunks (lsm-db 1.8).

### Changed

- Requires lsm-db 1.8. Each store's write buffer copies keys and values into chunks of 4 KiB growing to 256 KiB instead of two allocations per record, orders them with a B+ tree held in three vectors, and frees it all at each flush. In lsm-db's benchmarks puts into the buffer take about half the time and reads it answers about two thirds; on Linux a write loop through thousands of flushes held 3 MB less resident memory on glibc and 1.2 MB less on musl, and neither version grew over the run.
- `Memory::store_write_buffer_bytes` counts the chunks, 40 to 50 bytes per record, and room the buffers have allocated but not yet filled.

## [0.9.7] - 2026-12-04

`Memory` reports what the stores hold now, and the change feed holds at most 4 MiB.

### Added

- `Memory` figures from each store (lsm-db 1.7 `Lsm::memory`), summed: `store_held_bytes`, `store_write_buffer_bytes`, `store_cache_bytes`, `store_index_bytes`, `store_compaction_bytes`, `store_runs`, and `store_retired_runs`. `store_buffer_bytes` stays, as the bound it always was.
- `Memory::ship_buffer_bytes`: the buffer of recent commits kept for read replicas after the first `Database::ship` (bounded: 32 MiB of records).
- `Memory::feed_commits` and `Memory::feed_bytes`: what the change feed keeps.

### Changed

- The change feed keeps at most about 4 MiB of changes as well as at most 65,536 commits. It held about 8 MB at its commit bound in a write loop of content publishes (about 120 bytes per commit), more with long paths, whether or not anything read it. A feed reader that falls further behind gets `Error::FeedBehind` sooner and starts again from `Database::position`, as past the commit bound.
- Requires lsm-db 1.7. Through it: a point lookup that misses the block cache searches the block it read in place (lsm-db 1.6), and a compaction drops the removed runs' blocks from the cache (lsm-db 1.7).

### Checked

- A write loop of content publishes and sessions under a counting allocator: live heap levels off at 15 to 22 MB with the store on disk going from 40 to 130 MB and back through checkpoints and compactions. With this release `Memory` accounts for all but 0.1 to 0.6 MB of it, against about 8 MB unaccounted before (the change feed).

## [0.9.6] - 2026-12-04

Listings read from the content store: the listing index no longer grows memory with the number of published entities.

### Changed

- Each listing row is a key in the content store, written in the same batch as the entity change it follows. A page is one scan of its rows from the cursor, at most the page size plus one. The in-memory listing index is gone.
- Heap held by a database opened on published pages with routes (`src/content/measure.rs`): 185 to 7 bytes per page at 100,000 pages, 220 to 8 at 1,000,000. After every path is resolved once, the route cache and the store's block cache hold about 13 MB more, the same at both sizes.
- Opening a store reads its entities a page at a time instead of all at once.
- `Memory::listed` and `Memory::listing_rows` are deprecated and return 0.
- Requires lsm-db 1.5 (`Lsm::scan_limit`).

### Performance

Windows, release build, three interleaved rounds of 0.9.5 and this build (medians):

| benchmark | 0.9.5 | 0.9.6 |
|---|---|---|
| `content/list_latest` (a page of ten) | 0.62 to 0.83 µs | 1.66 to 2.78 µs |
| `core/recovery/100000` | 161 to 168 ms | 121 to 149 ms |
| `content/resolve_exact` | 38 to 44 ns | 37 to 38 ns |
| `content/get_warm` | 38 to 45 ns | 38 to 41 ns |

A commit that changes what an entity is listed under writes its rows in the same batch; one that does not writes none.

### Upgrading

- A database from 0.9.5 or earlier has its listing rows written at the first open, from the entities it holds (one pass over them, as every open already makes). A database a 0.9.5 or earlier build has written to since has them written again.

## [0.9.5] - 2026-12-03

A report of what the database holds in memory, a cap on what snapshots keep, and a smaller type index.

### Added

- `Database::memory() -> Memory`: what the database holds in memory now, by structure, summed over the realms and spaces this process hosts: routes and entries cached, entities and rows in the listing indexes, unique values, search documents and words, tree children, scheduled changes, sessions, the keys and bytes kept for snapshots, the stores open and the bound on their buffers. Counts are exact; it is for a metrics loop.

### Changed

- The versions kept for running snapshots are capped at 64 MiB together. Past it, the oldest snapshots end early: their next read fails with `Error::SnapshotTooOld`, as after the age limit, and a commit closure on one runs again. Until now only the age limit (60 s) bounded them, so a burst of large writes under a long read kept every replaced version for up to a minute.
- The type index counts each type's entities on the write that creates an entity, and no longer keeps a set of every entity: 22 bytes per page at 100,000 pages and 35 at 1,000,000 down to none. Heap held by a reopened database (`src/content/measure.rs`): 208 to 185 bytes per page at 100,000, 255 to 220 at 1,000,000.

### Fixed

- When the oldest snapshot ended after commits landed during it, the versions kept for it stayed until the next commit. They are now dropped at the next read or commit.

### Performance

Reads and commits are unchanged within the noise of three interleaved rounds against 0.9.4 (Windows, release build): `content/resolve_exact` 39 to 50 ns against 39 to 62, `content/get_warm` 39 to 49 ns against 38 to 59, `content/list_latest` 0.65 to 0.87 µs against 0.64 to 0.71, `content/read_resolve_get` 182 to 228 ns against 184 to 210. A commit sums the engines' kept bytes only while a snapshot runs behind the visible commit.

### Unchanged

- On-disk formats. The public API only gains `Database::memory` and `Memory`.

## [0.9.4] - 2026-12-03

Routes read from the store behind a bounded cache: route memory no longer grows with the number of routes.

### Changed

- Routes are no longer all held in memory. Each space keeps up to 65,536 decoded routes in a cache; other paths, and paths that do not exist, are read from the content store, where every route was already kept. The cache keeps the routes read again since it last made room, so a client walking unknown or rarely used paths does not push out the routes in use.
- Heap held by a database opened on published pages with routes (`src/content/measure.rs`): 335 to 208 bytes per page at 100,000 pages, 454 to 255 at 1,000,000. After every path is resolved once, the route cache and the store's block cache hold about 11 to 13 MB more, the same at both sizes.
- Opening a database no longer reads every route. Entities stored by 0.1 to 0.3 have no route records: their routes are written as records at the first open.
- `Content::resolve` can now return `Error::Storage` or `Error::Corrupt` from a store read.

### Fixed

- After a commit, the versions it left for running snapshots stayed until the next commit, because the committing transaction's own snapshot still counted. Every read until then took the slower path for tracked keys. They are now dropped when the commit is visible, unless another snapshot needs them.

### Performance

Read latency, Windows, release build, three interleaved rounds of the 0.9.3 build and this one (medians):

| benchmark | 0.9.3 | 0.9.4 |
|---|---|---|
| `content/resolve_exact` (route in the cache) | 45 to 61 ns | 45 to 50 ns |
| `content/resolve_rotating_100k` (100,000 paths in turn, more than the cache holds) | 0.16 to 0.35 µs | 5.0 to 6.2 µs |
| `content/resolve_missing` | 38 to 44 ns | 375 to 488 ns |
| `content/get_warm` | 63 to 88 ns | 42 to 48 ns |
| `content/list_latest` | 0.84 to 1.10 µs | 0.64 to 0.84 µs |
| `content/read_resolve_get` | 205 to 220 ns | 192 to 215 ns |

A route not in the cache costs one store read: about 5 µs when its block is not in the store's block cache (8 MiB), under 0.5 µs when it is.

### Added

- Benchmarks `content/resolve_rotating_100k` and `content/resolve_missing`.
- Tests: plain `resolve` never returns a route before its commit is visible (`tests/visibility.rs`); cached routes follow every change while snapshots keep theirs and survive a reopen (`tests/content.rs`).

### Unchanged

- On-disk formats and the public API.

## [0.9.3] - 2026-12-03

Less memory per content entity.

### Changed

- The route index keeps a path's one route in the map's own slot, and a list of versions only while a running snapshot or a commit not yet visible still needs an older one. It kept a list for every path, with room reserved for four versions.
- The listing index keeps each entity's rows without the entity's id, and the common case (one group, both orders) in the map's own slot.
- Heap held by a database opened on published pages with routes (`src/content/measure.rs`): 635 to 335 bytes per page at 100,000 pages, 722 to 454 at 1,000,000. Route index 363 to 127 and 402 to 198; listing index 244 to 180 and 277 to 213.

### Added

- `src/content/measure.rs`: heap held per entity by each content index and by a reopened database, built only with `RUSTFLAGS="--cfg nex_measure"` (it installs a counting allocator for the test binary).

### Unchanged

- On-disk formats and the public API.

## [0.9.2] - 2026-12-03

A fix for readers that could see a commit half applied.

### Fixed

- A commit that deletes an entity and creates another at the same path could be seen half applied: a read inside `Database::read`, at a snapshot from before the commit, resolved the path to the old entity and then found no entity behind it. A delete removed the entity's revisions from the store at once, while the snapshot still read the entity's old head. The deleted revisions are now kept for running snapshots as the old head is, so a snapshot sees the state before the commit whole.
- `Content::resolve` outside a snapshot could return a route of a commit that was applied and not yet visible. It now reads the route of the last visible commit, as `Content::get` reads the entity.

### Added

- `tests/visibility.rs`: one writer replaces the entity at a path in one commit while four readers resolve the path and read the entity inside `Database::read`; a route must never point at an entity the same read cannot find. Before the fix about 10,000 of 6 to 9 million reads in each run did (Windows, release build).
- Benchmarks `content/read_resolve_get` and `content/replace_at_path`.

### Unchanged

- On-disk formats.

## [0.9.1] - 2026-12-03

A fix for databases that would not open after a kill.

### Fixed

- A realm or space defined after a checkpoint had truncated the commit log, followed by a stop without a clean close (a kill, a crash, a power cut), left a database that refused to open with `NEX-1007: the commit log (records missing)`. The new collection's engine had saved nothing yet, and recovery took that to mean it had lost commits the log no longer held. Recovery now counts a collection's engine as holding nothing from before the collection was defined: when the definition is still in the log, the log holds everything the engine needs, and the database opens with every acknowledged commit. A database 0.9.0 left in this state opens with 0.9.1 as it is.
- A stop in the middle of a checkpoint, after some engines had saved their progress and before a new collection's engine had, left a database that refused to open the same way: recovery skipped log records the new engine still needed.
- When a collection's own files are lost and the log no longer holds its definition, the database still stays closed.
- Two tests in `tests/commit.rs` could pick the same directory when run in parallel and fail with `Locked`; each test directory now takes a number of its own.
- The crash tests run one at a time: on Unix a child started by one test held a copy of the lock file of a database another test was closing, so its reopen could fail with `Locked`.

### Added

- Crash tests (`tests/crash.rs`). Built with `RUSTFLAGS="--cfg outage"`, the library has crash points (failpoints of the `outage` crate) in the commit path, collection definitions, checkpoints, and log truncation. The test stops a child process at each one in turn, reopens the database, kills it again, and checks that it opens and holds every acknowledged commit. CI runs it on Linux, macOS, and Windows. A normal build has no crash points and no `outage` dependency.

### Unchanged

- On-disk formats.

## [0.9.0] - 2026-11-20

Two-step sign-in without a C compiler, and tighter account checks in the auth engine.

### Added

- Feature `totp`: TOTP second factors and nothing else, on crypt-io 1.7's pure-Rust `otp`. It needs no C compiler, so it builds for musl and other static targets. Feature `passkey`: passkeys, which still build crypt-io's C backend (AWS-LC). `mfa` is both, as before.
- `Session::id()`: the id of a validated session, the same one `sessions(account)` lists for it. An application can mark "this device" in a session list, or sign out every other session. The id is kept in the session table, so `validate` stays as fast as before.
- `db.auth().api_keys(account)`: an account's API keys, oldest first, revoked and expired ones included. `ApiKeyInfo` gives `id()`, `created_at()`, `expires_at()`, `revoked_at()` and `scopes()`; never the key's text.

### Changed

- `issue_session` checks the account's standing. A locked-out, suspended or banned account gets `Error::Invalid { field: "account", reason: "may not sign in" }` instead of a session, even when the application skips its own check, and a suspension staged earlier in the same transaction counts. An erased account still gets "no such account".
- `add_totp` is refused while TOTP is on (`Error::Invalid { field: "totp", reason: "already on" }`). Moving to a new secret needs `remove_totp` first: the user turning it off, or an administrator's reset. In 0.8 a second `add_totp` left a new secret pending beside the confirmed one, and confirming it moved TOTP over. Now `confirm_totp` on an account with TOTP on returns `false`. A secret 0.8 left pending is never used, and it is dropped the next time a code is accepted.
- crypt-io 1.7.
- The split-auth wire: a validated session carries its id, and there is a request for the API key list. Both processes come from the same build, as before.

### Unchanged

- API keys were already stored as a keyed BLAKE3 digest of the key, never the key or a sealed copy of it, so a stolen database with its keys gives no key a program could use. A new test checks what a commit writes for a key. There is nothing to migrate.
- On-disk formats: 0.8 databases open as they are.

## [0.8.1] - 2026-11-12

lsm-db 1.4 for the account and content stores.

### Changed

- lsm-db 1.4: a store whose manifest is missing or unreadable is never treated as new and nothing in it is deleted; a store directory is locked for its handle's life; a run's footer is checked (and carries a checksum in new runs), so a damaged count can no longer abort the process at compaction; a failed compaction leaves no temporary file behind; the block cache counts bytes. nex-db opens each store once, under its own directory lock, so none of this changes what it does; it removes those failure modes underneath it. Stores 0.8.0 wrote open as they are, and a store 0.8.1 writes still opens in 0.8.0.

## [0.8.0] - 2026-11-12

Alpha: read replicas, signed audit exports, a simpler API, a faster split-auth check, and a round of security and data-safety fixes in the auth engine.

### Added

- Signed audit exports, feature `audit-export`: `db.auth().audit_export(ids)` verifies the realm's audit chain and signs the records with ids in `ids` with an Ed25519 key derived from the root key; an auditor checks it with `AuditExport::from_bytes(bytes, &public_key)` and `db.auth().audit_public_key()` alone. Events carry ids, kinds, and times; `continues` joins exports of consecutive ranges.
- Read replicas: `db.ship(after, out)` writes the commits after a position as a shipment; `nex_db::open_replica(dir)` opens a directory restored from a backup of the primary as a `Replica`, and `replica.receive(from)` commits a shipment's records in order through the commit path. A replica serves the database's reads, refuses writes with `Error::ReadOnlyReplica` (NEX-1013), and its directory opens as a database to promote it. Shipments are sealed end to end (XChaCha20-Poly1305 under a key derived from the root key) and checked to continue the replica's own history. A primary behind which a checkpoint dropped a replica's commits answers `Error::ReplicaBehind` (NEX-1014). `tests/replica.rs` includes a deterministic simulation of a primary and a replica with cut and repeated shipments and restarts, compared at every checked position.
- `db.content().put(entity)` (also in a transaction): create and publish in one step, so a page is served once the commit returns.
- `db.auth().sign_up(identifier, password)`: hash the password and create the account in one call.

### Changed

- wal-db 1.4 for the commit log. **With wal-db before 1.4 a commit could be acknowledged while part of it was still only in the page cache**: a log sync flushed segments chosen by the highest byte written, so a write that landed in an older segment, or pages a stopped process left, were not flushed, and a power loss could take commits that had returned `Ok`. wal-db 1.4 flushes every segment written since the last sync, and flushes every segment at open before recovery reads it. The log directory gains a small `meta` file (the segment size), and an open that would have cut synced records under a damaged head marker or a changed segment size is refused instead.
- lsm-db 1.3 (and wal-db 1.4 through it): store prefix scans use `Lsm::scan_prefix`, which seeks to the prefix, so a listing, a revision history, or an identifier lookup reads its own keys and not every key before them. lsm-db 1.2.1 and 1.3 also keep unflushed writes on a dropped store, keep a store's buffer when a flush fails, and sync directories on Unix.
- Split auth: a request reads its own reply from the auth process instead of waiting for a reader thread to hand it over, which saves a thread wake-up on every call. A watchdog thread checks every 100 ms that the auth process is still running and that no request has waited past its limit. Measured with the local latency harness, alternating with 0.7.0: a session check takes a median of 5.6 to 6.0 us against 8.1 to 8.3 us on Linux, and 11 to 27 us against 20 to 37 us on Windows (mean 17 to 33 us against 37 to 71 us). Eight threads sharing the channel do more checks a second on both: 54,000 to 83,000 against 18,000 to 67,000.
- Renamed for plain names (the old names stay, deprecated, until 0.9):

  | 0.7 | 0.8 |
  |---|---|
  | `Rid` | `EntityId` |
  | `Login` (from `verify_password`) | `PasswordCheck` |
  | `Entry::rid()` | `Entry::id()` |
  | `Hit::rid()` | `Hit::entity()` |
  | `Change::EntityChanged { rid, .. }` | `Change::EntityChanged { entity, .. }` (no alias: rename the field in patterns) |

  To migrate, replace the names in the left column with those in the right. The compiler points at each use of a deprecated name, and at each pattern on the old field.
- The text of a malformed entity id error says `entity id` instead of `record id`.
- `docs/API.md` marks items that are not built yet as planned instead of giving them a version.

### Fixed

- **Reset requests for made-up addresses could fill the session table**, which every account shares: `single_use_token_for` held a slot for each one for its lifetime, so once the table was full nobody could sign in. Such a request still commits the same work, but its token takes no room. Each account now holds at most 1,000 live sessions and 16 live single-use tokens and challenges, and open passkey sign-in challenges at most 10,000; a new one evicts the oldest, which then reads as never issued. A `ttl` out of range is refused before the address is looked up, so it answers alike for every address.
- **A checkpoint could destroy the data key of an account being created** when its commit took close to the snapshot limit: the account then landed sealed under a key that was gone, unreadable, with its identifier taken. A key is now held until the work creating its account is done.
- **`add_totp` on an account with TOTP on turned the second factor off** until a code of the new secret was confirmed, or for good if it never was. The confirmed secret now stays in force until then (TOTP record format 2; format 1 still reads).
- **A password hash of any cost crypt-io allows (up to 1 GiB per check) was stored and checked.** Hashes are now refused above 64 MiB, 8 passes, or 4 lanes (the defaults are 19 MiB, 2, 1), and every check runs under that limit.
- `docs/API.md` said failed sign-ins are audited; they commit nothing and are counted in memory. It now says so, and that the audit chain is not encrypted.
- **Split auth left passwords, tokens, and secrets in freed memory** of both processes: every request and reply frame was built in a buffer that grew and was freed unwiped, and the read buffers kept the last 64 KiB of frames. Each process now reads frames straight off the pipe into one buffer that wipes each frame once handled, and builds frames in per-thread buffers sized up front and wiped after each send.
- **A split session check made 4 allocations in the application** (its rustdoc says it allocates none). The request frame, the slot it waits in, and the reply buffer are now kept per thread: none once a thread has made one check. `tests/alloc.rs` counts it.
- **A split checkpoint or backup had the same two-minute limit as any request**, so one on a large store or a slow disk ended the auth process and stopped writes. They now have an hour. **An answer too long for a frame was never sent**, so its request waited out the limit with the same result; it now returns `Error::Invalid` at once.
- **Split auth with `Keys::env` left the root key in the application process**: the auth process inherits its environment from the application. Split auth now refuses `Keys::env`; use a key file. `docs/API.md` also says what the split defends against (memory disclosure in the application) and what it does not (code execution as the same OS user).
- `docs/API.md` said reads inside `db.commit` are snapshot isolation; they see the latest committed state. It now says so, and points to `commit_serializable` for writes derived from reads.
- **`rotate` renewed a session past its idle limit**, which `validate` already answered `Expired` for. Both now use one rule: the absolute expiry and the idle limit against the last use.
- **A delete in the commit that also wrote a revision left that revision in the store** for good (listed, and in every backup). The delete now removes revisions written earlier in the same commit, also when an older log is replayed.
- **A lock-out did not slow guessing, and its answer named the password.** During a lock-out every guess was still checked, a wrong one answered `Failed`, and only the right one answered `LockedOut`. Now no password is checked while sign-in is locked out, and every password answers `LockedOut` after the same work.
- **`check_totp` counted no failures**, so an application using `verify_password` and `check_totp` allowed unlimited code guessing. Second-factor checks now count toward the account's lock-out, and while it holds they answer `false` for every code.
- **Ten wrong passwords signed the owner out of every device.** The lock-out after repeated failures no longer changes the account's standing: it blocks new sign-ins only, commits nothing (so the tenth failure of a real account no longer takes longer than any other), and ends no session. It counts failures for identifiers that name no account too, so a lock-out does not tell which accounts exist. It is kept in the session checkpoint (format 2) and survives a clean restart.
- **Counting stopped once 100,000 accounts had a recent failure.** The oldest windows now go first when the table fills.
- **A decoy presented to `revoke`, `rotate`, or `redeem` raised nothing**, and `revoke` removed it. Each now raises `SecurityEvent::DecoyPresented` and answers as for a token never issued; the decoy stays planted until `retire_decoy` (new) removes it.
- Store prefix scans are one call, lsm-db's `scan_prefix` (they were two copies of the same helper). A prefix of only `0xFF` bytes now scans to the end of the key space instead of an empty range. No key nex-db writes starts that way, so no stored data was missed.
- The scheduling thread allocated on every pass, even with nothing due. Its first pass could fall inside `tests/alloc.rs`'s count on a loaded machine, so the test failed now and then. A pass with nothing due now allocates nothing.
- The README and crate-level examples published a page without `publish`, so the page they resolved was a draft and not served. They now use `put` and compile as doctests.

## [0.7.0] - 2026-11-10

Hardening: fuzzing, attack and soak tests, decoy tokens, and no third-party dependency outside crypt-io's cryptography.

### Added

- Decoy tokens: `plant_decoy()` gives a token that names no session. Validating it answers `Validation::Unknown`, as for any token never issued, and raises `SecurityEvent::DecoyPresented`; `revoke` retires it. Log op 17 and session checkpoint slot kind 3.

## [0.6.0] - 2026-11-09

Optimisation: the session table, a cache of published entries, allocation-free read hits, and canary routes.

### Added

- Canary routes: `add_canary(site, path)` marks a path nothing is served at. `resolve` answers `None` for it, as for any unknown path, and raises `SecurityEvent::CanaryRequested`. Route records gain kind 4.

### Changed

- wal-db 1.2 and lsm-db 1.2 (and error-forge 1.1 through them): with them no third-party crate comes in outside crypt-io's cryptography. On-disk formats and checksums are unchanged.

- The session table keeps entries in place and finds them with one index probe: about half the memory per session, and faster checks of unknown tokens.
- Session tokens parse through a lookup table.
- Content reads of entries served before come from a cache of decoded entries (up to 4,096 entities per space), and cloning an `Entry` no longer copies its fields.
- Split auth: replies are read through a buffer and written in one write each.
- The session table allocates its cells in chunks of at most 1,024, so mid-size tables waste less memory.

### Fixed

- Two reads of one entity or account in one `db.read` could disagree when a commit applied between them.
- A read could see a commit that was applied but not yet visible, and then an older version on the next read.

## [0.5.0] - 2026-11-09

Feature complete: split auth, erasure, search, and backups.

### Added

- Sticky entities: `Entity::sticky`, `set_sticky`, `Entry::sticky`, and `Listing::sticky_first`.
- `Listing::outdated(locale)`: translations made from an older revision than their source publishes.
- `get_many`, one snapshot for many entities, and `stream`, every entry of a listing.
- `add_redirect` and `remove_route`.
- Backups and point-in-time restore: `Database::backup`, `restore`, `BackupInfo`, and `RestorePoint`. Later backups into the same directory add the commits since; revocations after the restore point are applied again.
- Per-account data keys and `erase_account`: an account's private records are sealed under its own key, kept in `auth/account-keys` and never in the log; erasing the account removes its records and destroys the key. `RevokeReason::Erased` and `Change::AccountErased`.
- Search: `Type::searchable`, `Content::search`, `Search`, `Hit`, and `Hits`: every word of a query in a published body of one locale, ranked by BM25 over weighted fields; English locales stem and skip common words.
- Split auth, feature `split-auth`: `Builder::auth`, `AuthMode` (`embedded`, `separate_process`, `separate_process_program`), and `serve_auth_process`. The auth engines run in a process of their own, started from the application's program and reached over its standard input and output; the application process holds no auth key, session, or password hash, and the auth parts of the one commit log stay sealed. The same calls work in both modes, and a database opens in either.
- `auth/LOCK`: the auth files are locked by the process that opens them.

### Changed

- Entity heads are written in format 6 (a flags byte); format 5 still reads. Types are written in format 3 (searchable fields); formats 1 and 2 still read. Log records are written in format 2 (with the commit time); format 1 still reads.
- `translate` records the source revision on every call, not only the first.

## [0.4.1] - 2026-11-08

Second factors, and a read fix.

### Added

- Passkeys (feature `mfa`): `passkey_registration`, `add_passkey`, `passkey_sign_in`, `verify_passkey`, `passkeys`, `remove_passkey`; `RelyingParty`, `PasskeyChallenge`, `PasskeyRegistration`, `PasskeyAssertion`, `PasskeyId`, and `PasskeyInfo`.
- TOTP second factors (feature `mfa`): `add_totp`, `confirm_totp`, `check_totp`, `remove_totp`, `verify_totp`, and `TotpEnrollment`; `SignIn::NeedsSecondFactor` and `Login::NeedsSecondFactor`.

### Changed

- crypt-io 1.5.

### Fixed

- A content read could fail with `Error::Corrupt` while a commit publishing the same entity applied, and could see that commit before it was visible.

## [0.4.0] - 2026-11-08

Content and adapters.

### Added

- `Auth::account` and `Account`; `add_identifier` and `remove_identifier` (up to five identifiers per account).
- Roles: `Role`, `RoleId`, `define_role`, `assign_roles`, `roles`, `role`, `role_named`, and `allowed`.
- `set_password`: replaces the password and ends the account's sessions in the same commit.
- Single-use tokens: `single_use_token`, `single_use_token_for` (password reset by address), `redeem`, and `Purpose`.
- Drafts and publishing: `save_draft` with `Patch`, `save_revision`, `publish`, `unpublish`, `set_path`, `set_status`, `set_visibility`; `Content::draft`, `revisions`, `revision`; `Status`, `Visibility`, `RevisionInfo`; `Entry::status`, `visibility`, `updated_at`, `published_at`, `first_published_at`.
- `RouteKind::Redirect` (a moved entity's old path, 301) and `RouteKind::Gone`; `RouteEntry::visibility`.
- The change feed: `Database::feed`, `Database::position`, `Feed`, `Position`, `Change`, and `Error::FeedBehind` (NEX-1012).
- Listings: `Content::list`, `next_page`, `Listing` (`latest`, `updated`, `site`, `limit`), `Page`, and `Cursor`.
- `Database::health` and `Health`; `Builder::observer`, `Observer`, `CommitInfo`, and `SecurityEvent`.
- `trash`, `restore`, and `delete` (paths of a trashed or deleted entity answer `RouteKind::Gone`).
- Types: `Content::define`, `type_named`, `Type` (`field`, `unique`, `singleton`), and `FieldType`.
- The `metrics` feature: `metrics::Recorder`, an observer that reports into metrics-lib.
- Session listing: `Auth::sessions`, `SessionInfo`, `SessionId`, and `revoke_session`.
- API keys: `create_api_key`, `validate_api_key`, `revoke_api_key`, `ApiKey`, `ApiKeyId`, and `ApiKeyCheck`.
- Recovery codes: `new_recovery_codes`, `use_recovery_code`, and `RecoveryCodes`.
- Named realms and spaces: `Database::define_realm`, `auth_realm`, `set_realm_policy`, `define_space`, `content_space`, and `collections`; `RealmPolicy`, `CollectionInfo`, and `CollectionKind`; `Transaction::auth_realm` and `content_space`.
- `Database::commit_serializable`, and `ContentTx::draft` to read inside a transaction.
- Scheduled publishing: `Action`, `schedule`, `schedule_in`, `cancel_schedule`, `cancel_schedule_in`, and `Entry::scheduled`; a thread of the database fires them.
- Terms: `Value::List`, `FieldType::List` and `FieldType::Terms`, `Type::terms` and `Type::taxonomy`, and `Listing::term`.
- Page tree and authors: `Entity::parent`, `order`, and `author`; `set_parent`, `set_order`, `set_authors`; `Content::children` and `ancestors`; `Entry::parent`, `order`, and `authors`; `Listing::by_author`.
- References: `Type::reference` and `Rule` (`Restrict`, `Detach`, `Cascade`), applied by `delete`; `Content::referenced_by`; `Error::Restricted` (NEX-1010).
- Locales: `Locale`, `SpaceSpec`, `Content::space` and `set_space`, `Entity::locale`, `translate`, `publish_in`, `unpublish_in`, `set_path_in`, `get_in`, `draft_in`; `Entry::locale` and `fallback`; `RouteEntry::locale`; `RevisionInfo::locale`.

### Changed

- A log record holds one section per collection (an engine may now have several); records written before still read.
- A commit that loses to a conflict waits for the winning commit to be visible before it retries.
- Publication times strictly increase within a database, so listings keep publication order when the system clock steps back.
- Entity heads are format 5 (the references of published bodies, authors, parent, order, and schedules); formats 2 to 4 still read.
- Account records are format 3 (further identifiers and roles); format 2 records still read.
- `create` makes a draft: `get` and `resolve` find an entity only once it is published. Content sections are format 2; stores and logs written by 0.1 to 0.3 still read, their entities published at revision 1.

### Fixed

- Editing an entity stored by 0.1 to 0.3 no longer loses its published body.

## [0.3.0] - 2026-11-07

### Added

- Group commit: one writer appends and syncs each batch of commits; at most 4,096 commits wait at once (`Error::Busy` beyond).
- `Auth::revoke_all` and `AuthTx::revoke_all` (sign an account out everywhere), and `rotate`.
- `Auth::verify_password`, `Login`, `Auth::standing`, `set_standing`, and `Standing`; ten failed sign-ins within fifteen minutes lock an account out for fifteen minutes. `SignIn::LockedOut`.
- `RevokeReason::Rotated` and `RevokeReason::SignedOutEverywhere`.
- `SessionSpec::idle`, `recheck_after`, and `payload` (up to 256 bytes), and `Session::idle_limit`, `recheck_at`, and `payload`.
- `Database::builder`, `Builder`, and `Keys`: the root key from a file outside the directory (`Keys::file`) or an environment variable (`Keys::env`). `auth/key.check` makes the wrong key fail as `KeyUnavailable`.
- An audit chain per realm (`auth/audit.chain`, audit-trail format, keyed BLAKE3): every security write, kept after the log is truncated.
- Checkpoints and log truncation: the log stays bounded and an open replays only what came after the last checkpoint. `Builder::checkpoint_every` (64 MiB by default). Sessions and epochs are kept in a sealed `auth/sessions.ckpt`.
- `Database::read`, `Read`, `AuthRead`, and `ContentRead`: reads across engines at one snapshot. `Error::SnapshotTooOld` (NEX-1009) after 60 seconds.
- `Builder::max_sessions` (1,000,000 by default).

### Changed

- Auth sections in the log are sealed and padded (format 2); account records in the account store are sealed. Logs and stores written by 0.1 and 0.2 still read.
- Sessions live in a fixed-slot table read without locks; expired sessions and old revocations are reclaimed about a second after their time instead of at checkpoints.
- `Engine::apply` (internal) takes the decoded section; `Engine::checkpoint` takes the mark to reach.
- wal-db 1.1.1.

### Fixed

- A damaged time value in stored data could panic when read; times are now clamped to the year 9999.

## [0.2.0] - 2026-11-06

The design lock: the public API through 1.0 is written down and approved.

### Added

- `docs/API.md` (the public API through 1.0; its examples run as doctests), `docs/LOG_FORMAT.md`, and `docs/FILE_FORMATS.md`.
- The engine contract as documented internal code, with a toy engine in the tests that runs on the core with no other engine.

### Changed

- Catalog format 2: a collection keeps its engine's definition. A database written by 0.1 does not open; delete its directory.
- crypt-io 1.2.2.
- wal-db 1.1, opened under its strict policy: damage before the end of the log, or a missing segment, now always keeps the database closed and leaves the log unchanged.
- `AuthTx::revoke` takes `impl AsRef<str>`, like `Auth::revoke`.

### Fixed

- The first sign-in of a process costs the same work whether the identifier exists or not.
- On Unix with Rust below 1.89, a database whose owner had crashed stayed locked on systems without `/proc` (macOS).

## [0.1.0] - 2026-11-05

The walking skeleton.

### Added

- Core: a commit log on wal-db with an engine-tagged record format; one commit sequence and a visible sequence number; the catalog (engine 0) with the default realm and space; recovery that replays the log into every engine and refuses to open on a gap, a damaged record, a missing key, or a store ahead of the log; a directory lock so one process owns a database.
- `nex_db::open`, `Database::commit` (atomic across engines, snapshot-isolation conflict check, up to four attempts), and `Transaction` with `auth()` and `content()`.
- Auth engine (`auth` feature): `hash_password` (Argon2id), `create_account`, `issue_session`, `validate`, `revoke`, `sign_in`. Tokens and identifiers are stored as keyed BLAKE3 digests.
- Content engine (`content` feature): `create`, `get`, `resolve`; entities with typed fields and a path on a site.
- `Error` with stable codes (`NEX-1001` to `NEX-1008`).
- `examples/site.rs`, integration tests, a kill test (`tests/kill.rs`), and criterion benchmarks (`benches/core.rs`).
- Repository scaffold: `Cargo.toml` (edition 2024, MSRV 1.85), `src/lib.rs` with `VERSION`, CI on Linux, macOS, and Windows (stable and 1.85), `cargo deny` configuration.
- `dev/PLAN.md`, `dev/DIRECTIVES.md`, and `dev/ROADMAP.md`.

[Unreleased]: https://github.com/jamesgober/nex-db/compare/v0.9.59...HEAD
[0.9.59]: https://github.com/jamesgober/nex-db/compare/v0.9.58...v0.9.59
[0.9.58]: https://github.com/jamesgober/nex-db/compare/v0.9.57...v0.9.58
[0.9.57]: https://github.com/jamesgober/nex-db/compare/v0.9.56...v0.9.57
[0.9.56]: https://github.com/jamesgober/nex-db/compare/v0.9.55...v0.9.56
[0.9.55]: https://github.com/jamesgober/nex-db/compare/v0.9.54...v0.9.55
[0.9.54]: https://github.com/jamesgober/nex-db/compare/v0.9.53...v0.9.54
[0.9.53]: https://github.com/jamesgober/nex-db/compare/v0.9.52...v0.9.53
[0.9.52]: https://github.com/jamesgober/nex-db/compare/v0.9.51...v0.9.52
[0.9.51]: https://github.com/jamesgober/nex-db/compare/v0.9.50...v0.9.51
[0.9.50]: https://github.com/jamesgober/nex-db/compare/v0.9.49...v0.9.50
[0.9.49]: https://github.com/jamesgober/nex-db/compare/v0.9.48...v0.9.49
[0.9.48]: https://github.com/jamesgober/nex-db/compare/v0.9.47...v0.9.48
[0.9.47]: https://github.com/jamesgober/nex-db/compare/v0.9.46...v0.9.47
[0.9.46]: https://github.com/jamesgober/nex-db/compare/v0.9.45...v0.9.46
[0.9.45]: https://github.com/jamesgober/nex-db/compare/v0.9.44...v0.9.45
[0.9.44]: https://github.com/jamesgober/nex-db/compare/v0.9.43...v0.9.44
[0.9.43]: https://github.com/jamesgober/nex-db/compare/v0.9.42...v0.9.43
[0.9.42]: https://github.com/jamesgober/nex-db/compare/v0.9.41...v0.9.42
[0.9.41]: https://github.com/jamesgober/nex-db/compare/v0.9.40...v0.9.41
[0.9.40]: https://github.com/jamesgober/nex-db/compare/v0.9.39...v0.9.40
[0.9.39]: https://github.com/jamesgober/nex-db/compare/v0.9.38...v0.9.39
[0.9.38]: https://github.com/jamesgober/nex-db/compare/v0.9.37...v0.9.38
[0.9.37]: https://github.com/jamesgober/nex-db/compare/v0.9.36...v0.9.37
[0.9.36]: https://github.com/jamesgober/nex-db/compare/v0.9.35...v0.9.36
[0.9.35]: https://github.com/jamesgober/nex-db/compare/v0.9.34...v0.9.35
[0.9.34]: https://github.com/jamesgober/nex-db/compare/v0.9.33...v0.9.34
[0.9.33]: https://github.com/jamesgober/nex-db/compare/v0.9.32...v0.9.33
[0.9.32]: https://github.com/jamesgober/nex-db/compare/v0.9.31...v0.9.32
[0.9.31]: https://github.com/jamesgober/nex-db/compare/v0.9.30...v0.9.31
[0.9.30]: https://github.com/jamesgober/nex-db/compare/v0.9.29...v0.9.30
[0.9.29]: https://github.com/jamesgober/nex-db/compare/v0.9.28...v0.9.29
[0.9.28]: https://github.com/jamesgober/nex-db/compare/v0.9.27...v0.9.28
[0.9.27]: https://github.com/jamesgober/nex-db/compare/v0.9.26...v0.9.27
[0.9.26]: https://github.com/jamesgober/nex-db/compare/v0.9.25...v0.9.26
[0.9.25]: https://github.com/jamesgober/nex-db/compare/v0.9.24...v0.9.25
[0.9.24]: https://github.com/jamesgober/nex-db/compare/v0.9.23...v0.9.24
[0.9.23]: https://github.com/jamesgober/nex-db/compare/v0.9.22...v0.9.23
[0.9.22]: https://github.com/jamesgober/nex-db/compare/v0.9.21...v0.9.22
[0.9.21]: https://github.com/jamesgober/nex-db/compare/v0.9.20...v0.9.21
[0.9.20]: https://github.com/jamesgober/nex-db/compare/v0.9.19...v0.9.20
[0.9.19]: https://github.com/jamesgober/nex-db/compare/v0.9.18...v0.9.19
[0.9.18]: https://github.com/jamesgober/nex-db/compare/v0.9.17...v0.9.18
[0.9.17]: https://github.com/jamesgober/nex-db/compare/v0.9.16...v0.9.17
[0.9.16]: https://github.com/jamesgober/nex-db/compare/v0.9.15...v0.9.16
[0.9.15]: https://github.com/jamesgober/nex-db/compare/v0.9.14...v0.9.15
[0.9.14]: https://github.com/jamesgober/nex-db/compare/v0.9.13...v0.9.14
[0.9.13]: https://github.com/jamesgober/nex-db/compare/v0.9.12...v0.9.13
[0.9.12]: https://github.com/jamesgober/nex-db/compare/v0.9.11...v0.9.12
[0.9.11]: https://github.com/jamesgober/nex-db/compare/v0.9.10...v0.9.11
[0.9.10]: https://github.com/jamesgober/nex-db/compare/v0.9.9...v0.9.10
[0.9.9]: https://github.com/jamesgober/nex-db/compare/v0.9.8...v0.9.9
[0.9.8]: https://github.com/jamesgober/nex-db/compare/v0.9.7...v0.9.8
[0.9.7]: https://github.com/jamesgober/nex-db/compare/v0.9.6...v0.9.7
[0.9.6]: https://github.com/jamesgober/nex-db/compare/v0.9.5...v0.9.6
[0.9.5]: https://github.com/jamesgober/nex-db/compare/v0.9.4...v0.9.5
[0.9.4]: https://github.com/jamesgober/nex-db/compare/v0.9.3...v0.9.4
[0.9.3]: https://github.com/jamesgober/nex-db/compare/v0.9.2...v0.9.3
[0.9.2]: https://github.com/jamesgober/nex-db/compare/v0.9.1...v0.9.2
[0.9.1]: https://github.com/jamesgober/nex-db/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/jamesgober/nex-db/compare/v0.8.1...v0.9.0
[0.8.1]: https://github.com/jamesgober/nex-db/compare/v0.8.0...v0.8.1
[0.8.0]: https://github.com/jamesgober/nex-db/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/jamesgober/nex-db/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/jamesgober/nex-db/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/jamesgober/nex-db/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/jamesgober/nex-db/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/jamesgober/nex-db/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/jamesgober/nex-db/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/jamesgober/nex-db/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/jamesgober/nex-db/releases/tag/v0.1.0
