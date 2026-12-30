# Recovering a database that does not open

nex-db fails closed. When an open finds something it cannot prove is
correct, the database stays closed and the files stay as they were. This
document covers what to do for each such error.

## The commit log stops at a damaged record (NEX-1016)

```text
NEX-1016: the commit log stops at a damaged record at byte N, with whole
records after it; the database stays closed. ...
```

`Error::LogDamaged { at }`. The open read the commit log up to a record that
fails its checksum, and found whole records after it.

### What can cause it

- **A power cut while a group of commits was being written.** Commits made
  at the same time are written to the log together and flushed to disk once.
  If the power fails before that flush ends, the disk can keep any part of
  what was written: a later record whole and an earlier one torn. No commit
  in that group was acknowledged, because a commit returns only after the
  flush. Cutting the log at the damage loses nothing the application was
  told was saved. A process that is killed, or that crashes, does not cause
  this: only a power cut, or a crash of the operating system, does.
- **Damage to the files**: a failing disk, a copy that went wrong, or a
  change made to the files by hand. The records after the damage can then
  be commits that were saved and acknowledged. **Cutting the log at the
  damage drops them.**

The log alone does not say which of the two it is, so nex-db leaves the
choice to you. Do not delete or edit anything in the database directory
before step 4.

### Steps

1. **Stop** every process that opens the database.
2. **Copy** the whole database directory somewhere else, and keep that copy
   unchanged until you are done. Everything below can be undone from it.
3. **Preview the cut** with `nex_db::preview_log_cut(database, scratch)`.
   It copies the commit log to `scratch` (a directory that does not exist
   yet), cuts the copy at the damage, and reports:
   - `damaged_at()`: where the damage is;
   - `kept_records()`: how many records the cut log keeps;
   - `last_kept()`: the last commit it keeps, as a `Position`;
   - `cut_bytes()`: how much of the log the cut removes.

   The database's own files are only read.
4. **Compare** `last_kept()` with the last commit you know was saved: the
   `db.position()` the application last recorded, a replica's position, or
   the newest backup's `BackupInfo::position()`.
   - If `last_kept()` is at or past every such position, the cut drops only
     commits that were never acknowledged. Go on to step 5.
   - If it is before any of them, the cut would drop saved commits. Do not
     cut. Restore the newest backup instead (`nex_db::restore`) and keep the
     damaged directory for inspection.
   - If you have no position to compare with, treat the cut as dropping
     saved commits.
5. **Replace the log.** With the database still stopped, move
   `<database>/core/log` aside (do not delete it), and move the cut copy
   from `scratch` into its place as `<database>/core/log`.
6. **Open** the database. If it opens, check the newest data the
   application wrote, then delete the log you moved aside. If it reports
   `Corrupt` (NEX-1007), the engines hold commits the cut log no longer
   has: the cut dropped saved commits. Put the original log back and
   restore from a backup as in step 4.

### Cost

A preview copies the whole commit log once, opens the copy twice (strict,
then cutting), and reads it once more to count what is left. It needs free
space for one more copy of the log.

## A write or sync to disk failed (NEX-1017)

```text
NEX-1017: a write or sync to disk failed while the database was open, ...
```

`Error::SyncFailed`. Writing to disk or flushing to it failed: the commit
log's or a store's flush at a checkpoint while the database was open, or the
sync of a store directory just before the store opened. The database stopped taking writes at
that moment, and left the file `core/SYNC_FAILED` so that no later open
takes it.

A flush that failed once can pass the next time without the data it was to
make durable: Linux reports a failed write-back once and then clears it. So
what the database reported as saved before the failure may not be on disk,
and opening the database again as it is could write on top of a gap.

### Steps

1. **Stop** every process that opens the database, and find the cause (a
   full or failing disk, a disk that went read-only, a removed volume).
2. **Copy** the whole database directory somewhere else first, before
   anything writes to it again, and keep that copy.
3. Remove `core/SYNC_FAILED` and `core/SYNC_FAILED.next` (either may be
   there alone) and **open** the database. It replays its
   commit log into the stores. If it then refuses with another error, follow
   that error's section here.
4. **Check** the newest data the application wrote, against a replica or
   the newest backup if you have one. If anything acknowledged is missing,
   restore from the backup (`nex_db::restore`) and keep the copy.

## A store's runs are missing or damaged (NEX-1018, or "bad magic")

```text
NEX-1018: the store at DIR failed a check when it was opened (a run or its
manifest is missing or damaged); nothing was removed and the database stays
closed. ...
```

`Error::StoreDamaged { store, reason }`. lsm-db 1.12 and 1.13.0 can leave a
store this way after a stop and then a power cut: a compaction installed a
new manifest by a rename, the process stopped (or the directory sync after
the rename failed), the next open read the new manifest and wiped the runs
the compaction had replaced, and the power cut brought the old manifest
back, naming the wiped runs. nex-db 0.9.41 requires lsm-db 1.13.2, which
does not leave this on any platform (0.9.40 already prevented it on Linux
and macOS), but no version repairs a store already left this way. Damage
on disk can leave it too.

From 0.9.42, every check a store fails when it is opened is `StoreDamaged`:
`store` names the store's directory and `reason` is lsm-db's account. When
the compaction's output is whole beside the damaged runs, `reason` names
the damaged runs. When every run is damaged and nothing is beside them, it
says a run is "bad magic; not an lsm-db sorted run". When the manifest is
missing, it says so (rebuild it on the copy: steps 1, 4 and on). The open
removes nothing. 0.9.41 gave `StoreDamaged` only in the first case, and
earlier versions gave `Storage` (NEX-1008) with the same text in its
source. The steps are the same.

These steps assume the zeroed runs are the ones such an open wiped, and the
leftover run is the compaction's output. A run damaged another way (a
failing disk) can still hold data that reads; moving it out drops that data.
So keep the original directory, and compare the recovered copy with the
newest backup before replacing anything.

The compaction's output is usually still in the store directory, and holds
everything the wiped runs held.
When every run is damaged and no other run file is in the directory, the
store holds none of its data any more: keep the copy, and restore from a
backup (`nex_db::restore`).

### Steps

1. **Stop** every process that opens the database, and **copy** the whole
   database directory. Work on the copy only.
2. Find the store directory: the one NEX-1018 names, or for NEX-1008 with
   "bad magic" the one under the database directory whose `MANIFEST` names
   the failing run.
3. In the copy of it, **move out** (to a directory of their own, not
   deleted) the runs `reason` names, or when it names none, the `run-*.sst`
   files that start or end with zero bytes: the wiped runs.
4. **Rebuild** the manifest from the runs that are left:
   `lsm_db::Lsm::rebuild_manifest(store_directory)`. If it reports another
   run as damaged, move that one out too and run it again.
5. **Open** the copy with nex-db and **read everything**: every entity and
   account the application expects, and any listing it relies on.
6. **Check for deletions coming back.** A rebuilt manifest can bring back a
   value a compaction had dropped; look for entities or accounts that were
   deleted and should stay gone, and delete them again if they are back.
7. **Compare** the recovered copy with the newest backup (or a replica):
   everything the backup holds should be in the copy, unless the
   application deleted it since.
8. Only then put the copy in place of the damaged directory, keeping the
   damaged one.

### The worse case

A run wiped only in the middle keeps its start and end. Before 0.9.41 (and
lsm-db 1.13.2), the open under the old manifest then succeeds, takes the
compaction's output for a leftover file and deletes it, and reads of the
wiped part fail. Nothing in that database holds the data any more: recover
from a copy made before that open (do the steps above on it), or restore a
backup. From 0.9.41 the open reads every run the manifest names first,
refuses with `StoreDamaged`, and deletes nothing. If a power cut hit a
database that ran 0.9.40 or earlier, copy its directory before any version
before 0.9.41 opens it again.

## A damaged slot in the data key file

The database opens, and every other account works. One account answers
`Unreadable` ("an account record whose data key is missing"; `Corrupt`
before 0.9.56) to `account(id)` and to a sign-in, or ("a second factor
record whose data key is missing", or "recovery codes ...") to a sign-in,
a code check, or a recovery code, and `rekey` answers `Unreadable` ("a
slot of the data key file") and changes nothing. The cause is damage to
`auth/account-keys` (or the realm's own data key file): a slot whose bytes
changed, a slot that reads as zeros, or a file that lost its end. Check
the disk.

Since 0.9.56 the rule is that every stored account whose records need a
data key (its record, its second factor, or its recovery codes) has one
slot, under its id, that opens for it, as the file on disk holds it. The
re-key, the backup, and the repair all check that rule against the file,
also for damage that came while the database runs; a damaged slot that no
such account lacks is cleared by the re-key, which then goes on. Before
0.9.56, a second factor whose key was missing read as no second factor.

Two slots that name one account (a slot copied over another) no longer
keep the database closed. Where every one of them that opens holds the
same key, the lowest is the account's slot and the account works. Where
two open with different keys, which one its records are under cannot be
told: the account answers `Unreadable` and the re-key refuses, until the
account is erased by its id. An erasure clears every slot that names the
account.

### What to do

- Keep the database running. Other accounts, listings, and replicas carry
  on as before.
- Do not re-key. It refuses and changes nothing.
- Do not copy an older data key file over the live one, from a backup or
  from anywhere else. The file holds the key of every account: an older copy
  loses the keys of every account made since, whose records can then never
  be read again, and brings back the keys of accounts erased since, which
  undoes those erasures. Restoring an older backup of the whole database
  does the same to the accounts made or erased after it, and loses the
  commits made since.
- Keep the backups from before the damage: they hold the slot as it was.
  Keep the last of them out of any clean-up that deletes old backups until
  the slot is put back. Since 0.9.56 a later backup into one of those
  directories keeps that directory's whole copy of the slot (the copy opens
  for an account that lacks its slot on disk), also of a slot that reads as
  zeros or that the live file lost with its end, and raises
  `StorageEvent::DataKeySlotDamaged` with `kept: true`, so taking backups
  as usual never loses it. Where an account made since took the number of
  a slot the file lost with its end, the backup keeps the lost slot at the
  end of its copy, and the event names that number. Each damaged slot is told once per backup, also
  by a backup that then fails. While the database is sealed it cannot
  check the slot, and such a backup refuses with `Invalid` ("unseal first,
  or back up into a new directory and keep this one") before it writes
  anything: the directory stays as it was. A backup that began unsealed
  and finds the database sealed stops with `Invalid` before it copies the
  file again, so its directory keeps the good copy too. Unseal and take the backup
  again; if you back up into a new directory instead, keep the refused
  one until the slot is put back, since it may hold the only good copy.
- A first backup into a new directory copies the file as it is, damaged
  slot and all (`kept: false` in the event): it cannot be used to put the
  slot back.

### Putting the slot back

Until the slot is put back, the damaged account cannot sign in or be
changed, and the re-key waits. The database may keep running meanwhile:
the repair reads the slot on disk, also for an account whose key is still
in memory from a sign-in before the damage. Since 0.9.56,
`db.auth().repair_data_key_slot(account, backup)` puts back that one slot
from a backup taken before the damage (and after the last re-key):

```rust,ignore
let slot = db.auth().repair_data_key_slot(account, "/backups/nightly")?;
```

For another realm, call it on `db.auth_realm(name)?`. With split auth,
open the database without it for the repair.

Before it writes anything it checks that the account is stored, needs a
data key, and has no whole slot on disk; that the backup's copy of the file is under the same key
generation, and its slot names the account and opens under the current file
key; that the live slot it would write is damaged, does not open for any
account, and does not name another stored account (on a replica the slot
numbers can differ from the primary's, and the account's own slot is the one
written); that a slot found only by the backup's slot number does not open
for another account that lacks its slot; and that no other live slot names
the account. A slot of zeros, or one past the end of a file that lost its
end, is written as well: the file grows to hold it. Where an account made
since took the slot's number (the file lost its end and the database ran
on), the slot is written at the end of the file instead: a slot's number
does not matter, as the file is read by account id. A failed check
answers `Invalid` ("data key slot", naming the check) and changes nothing.
Only the one slot is written; it is synced and read back. A write that
fails answers `Storage` and leaves only that slot, already damaged,
changed: run the repair again. Nothing else comes from the backup, so
accounts made or erased since are untouched.

If no backup holds the slot whole, the account's records cannot be read
again, and it can still be erased by its id (`erase_account`): its
identifiers are free again, its rows are gone, and its slot is cleared,
also one whose account id was damaged (its sealed key still opens with the
account). The re-key goes on after that. An erasure ends any repair: the
slot is gone for good. Look through every backup for a whole copy first.

A re-key also clears a damaged slot that belongs to no account (no stored
account lacks its slot, and no account being created names it), and goes
on.

### After a restore

A restore to a point applies again, at the first open, the removals made
after it (sessions ended, codes used, identifiers taken off, erasures).
For an account whose slot is damaged or missing in the backup's copy of
the data key file, its records cannot be read while that runs:

- if its recovery codes were used or replaced after the point, they are
  all taken away, since which ones were used cannot be told; the account
  makes new ones once its slot is repaired;
- if it was erased after the point, in the commits the backup holds, it is
  erased again by its id, whatever its slot, and the open goes on;
- if it changed after the point (a new password, a standing, its roles or
  identifiers) and was not erased later, the open is refused (below).

#### The open is refused (NEX-1020)

`RestoreRefused { account, position }` (NEX-1020, since 0.9.56) names
the first account whose change cannot be applied, and the last commit
that holds such a change, of that account or another. The change may
have been a ban, a new password, or a role taken away, so the database
stays closed rather than give the account back as it was at the restore
point. 0.9.55 kept such a database closed too, as `Corrupt` without
naming the account, and dropped the change without a word when the slot
was missing.

The refused replay writes nothing, and the backup is not changed (each
open recovers the restored log into the stores as any open does, and a
restore writes its logs' `synced` marks): opening again gives the same
answer. A restored database opened sealed gives it at `unseal` and is
sealed again. The choices, each a new restore into an empty directory:

1. From another backup whose copy of that account's slot is whole. A
   backup taken before the damage has it; `Auth::repair_data_key_slot`
   needs an open database, so it cannot help here.
2. From the same backup, to `RestorePoint::Position(position)` or a
   later point (`Latest` is one). The account's record is then restored as
   it stood after its change, with nothing left to apply to it; it has no
   access until its slot is repaired (above), from a backup taken before
   the damage. What happened between your first point and `position` is
   kept, not taken back.

Removals made after the point you choose (sessions ended, accounts
erased) are applied again as usual. Remove the refused directory once one
of these opens.

#### The account named was erased

A later backup copies the key file before it adds the log. When an
account was erased in between and that backup stopped there (a crash, a
full disk), the directory holds the account's slot cleared but not its
erasure. A restore to a point before the account's last change is then
refused, naming an account the database backed up no longer has. Nothing
is lost: restore to `position` or later (choice 2; `Latest` is never
refused). A later backup into the directory that finishes adds the
erasure to the log and ends this. Choice 1 would need a backup taken
before the erasure; prefer choice 2.

## A record fails a check on an open database (NEX-1019)

`Unreadable` (NEX-1019; `Corrupt` before 0.9.56) means one record, a data
key slot, or a backup directory the open database read failed a check. The
database keeps running: only the calls that need that data fail, and the
application answers those as failed while everything else goes on, and `health()` says whether writes go on (a read
replica that receives a record that fails its check stops applying). Do not
restore a backup or copy files over the database because of this: a restore
takes every account and page back to the backup's time.

- A data key slot: see "A damaged slot in the data key file" above.
- A later backup into a backup directory that fails its checks: back up into
  a new directory.
- Another record: note `what` and `at`, keep the database running, and keep
  your backups. If the same record fails every time, the file that holds it
  is damaged. Restoring from a backup taken before the damage is then a
  choice to make at a time you pick, on a copy first, knowing what it takes
  back.

## The files are not authenticated (NEX-1021, NEX-1022)

```text
NEX-1021: the database has no authenticated state: the database was made before 0.9.57, ...
NEX-1022: the account store changed since the last authenticated point, by a version before 0.9.57 or by someone without the key. ...
```

`Error::Unauthenticated { what }` and `Error::WrittenByOlderVersion { what }`
(0.9.57). Since 0.9.57 the database keeps an authenticated record of its
state: a digest of each account store's rows inside the store, and a state
record (`auth/state`) with each store's floor and the catalog's digest. An
open that finds the files differ from it, in a way a crash cannot explain,
stays closed.

### What can cause it

- **The first open by 0.9.57 of a database an earlier version wrote**
  (`Unauthenticated`). Expected once per database.
- **Going back to 0.9.56 and forward again** (`WrittenByOlderVersion`):
  0.9.56 writes without the record. A re-key run by 0.9.56 leaves the
  record under a key that no longer counts, with the same answer; while
  that re-key has not finished, `reauthenticate` refuses it with NEX-1026
  (see the next section).
- **A change made to the files without the key**: a row put back at an
  older value, removed, or planted; a store copied back from an older copy;
  the state record removed from a database whose account store has a state
  row (`WrittenByOlderVersion`, naming the state record as missing).
- **A change made with a key the database no longer uses** (after a
  re-key): the same answer. The message cannot tell an older version from
  a change made without the key, and names both.

`Corrupt` with "a store behind its last checkpoint" is not this case: no
version moves a store back. Treat it as damage to the files.

### What is not detected

An open that passes does not prove the files were not changed. These
changes made without the key still open (`docs/API.md`, "What the checks
do not detect", says more):

- **the whole directory put back from an older copy:** it opens as it stood
  then, and every change since is gone;
- **one recent change undone,** such as a ban, a revoked session or a
  changed password, with every later change kept;
- **files from another copy of the same database** (a restored backup, a
  staging copy): changes made in that copy count here, so re-key every copy
  that is used apart;
- **a restored directory's log shortened before its first open:** it opens
  as a restore to that earlier point;
- **an older data key file:** the accounts created since cannot be read;
- **content put back at an older value,** one value or a whole content
  store.

If you think someone wrote to the files, do not trust an open that passes:
restore a backup taken before, into a new directory, and re-key it if they
may also have read the files.

### Steps

1. If you know the directory is intact (the first open after an upgrade,
   or after going back on purpose), run once:

   ```rust
   let accepted = nex_db::reauthenticate("data/site", keys)?;
   ```

   It accepts the files as they are, reports each store it accepted, and
   raises `SecurityEvent::Reauthenticated`. The database then opens as
   usual. It still refuses plaintext (`Corrupt`). It checks the whole
   directory before it writes anything, and writes the state record last:
   if it is stopped part way, run it again. A refused run changes no data;
   like any open, it first finishes what a stop left in the log (a torn
   tail cut, unsynced bytes written again, its synced mark) and removes
   temporary files and a stale lock file, and it can complete
   `auth/key.check` when a stop left it unfinished.
   There is no dry run in 0.9.57; to see what it would answer, run it on a
   copy of the directory first.
2. If you do not know that, do not run it: it would accept a change made
   by someone else. Restore a backup taken before the change instead.

### Content from before 0.9.18

A content store holding plaintext keeps the database closed (`Corrupt`,
"a content store holding plaintext"), under `reauthenticate` too, as such
values cannot be told from values written without the key; so does a
content section in plaintext in the log ("a content section in
plaintext"). Open the database once with 0.9.56, run `encrypt_content` and
`compact`, close it, then open it here and run `reauthenticate`. Before you
upgrade, `db.key_status().unwrap().content_sealing()` is `false` on 0.9.56
once nothing is left to seal. A database 0.8.1 wrote takes this path.

## A re-key that has not finished (NEX-1026)

```text
NEX-1026: the key ring holds the previous keys of a re-key a version before 0.9.57 began, which has not finished. ...
NEX-1026: the directory is a replica's whose re-key has not finished. ...
```

`Error::RekeyUnfinished { replica }` (0.9.57). `open` and
`reauthenticate` give it before any store is opened. Such an open changes
no data; like any open, it first finishes what a stop left in the log (a
torn tail cut, unsynced bytes written again, its synced mark) and removes
temporary files and a stale lock file, and it can complete
`auth/key.check` when a stop left it unfinished.

### What can cause it

0.9.57 tells whose re-key it is from the key ring: on a primary, 0.9.57
drops the previous keys that open the log when it switches to the new key,
and versions before it keep them.

- **A re-key run by 0.9.56 or earlier that had not finished** when the
  database was opened with 0.9.57 (`replica: false`). This includes a
  re-key run after going back to 0.9.56 from 0.9.57 and stopped part way
  (`reauthenticate` then answers this, not `WrittenByOlderVersion`). The
  previous keys may still seal values that version had not sealed again,
  and this version does not take such a re-key over.
- **A backup 0.9.56 or earlier took while such a re-key ran, restored**
  (`replica: false`). `restore` refuses an older backup
  (`BackupBeforeAuthentication`); a directory restored from it, by
  `restore_unauthenticated` or by the version that took the backup, gets
  this answer from `reauthenticate` (from `open` too, after the earlier
  version's restore). The backup itself is never written to.
- **A directory 0.9.57 restored, then opened first by 0.9.56 or earlier,
  re-keyed there and stopped** (`replica: false`), whatever its restore
  marker says.
- **A read replica's directory during its own re-key, opened as a
  primary** (`replica: true`): the replica had not yet received a commit
  under the new keys, so it still holds the previous keys that open the
  log.

A re-key 0.9.57 began is never refused this way, also when its state
record is missing (a backup of it restored with `restore_unauthenticated`,
or `auth/state` lost): `reauthenticate` takes it, and the re-key finishes.

### Steps

For `replica: false`:

1. In a program built against the version that began the re-key (0.9.56
   or 0.9.55, with the features you use), open the database under the new
   key, the one the re-key was given, and call `encrypt_content` once. It
   seals again every value still under the previous keys, then runs the
   checkpoint that ends the re-key:

   ```rust
   let db = nex_db::Database::builder("data/site").keys(new_keys).open()?;
   db.encrypt_content()?;
   assert!(!db.key_status().unwrap().finishing());
   ```

   Opening and closing the database is not enough when it holds much
   content: each open seals again only a few thousand values. Without the
   `content` feature, call `db.compact()?` in place of `encrypt_content`;
   there opening and closing does not finish the re-key at all.
   With split auth (`AuthMode::separate_process`), `key_status` reports
   nothing: once `encrypt_content` has returned `Ok`, open the database
   once with that version without split auth, under the same keys, and
   check `finishing()` there.
2. Close it, open it with this version, and run `reauthenticate` as for
   any upgrade (above). A re-key that has not finished is refused again
   with NEX-1026, and no data is changed.

For a backup taken during such a re-key:

1. Restore it with the version that took it, into a new directory
   (`nex_db::restore(backup, into, nex_db::RestorePoint::Latest)`), then
   take step 1 above on that directory. A directory this version restored
   with `restore_unauthenticated` can take step 1 the same way.
2. Then step 2 above.

For `replica: true`:

- To keep it a replica, open it with `open_replica` and go on receiving
  from the primary: it finishes the re-key after the first commit under
  the new keys it receives.
- To make it the primary before then (a failover), run
  `nex_db::reauthenticate(path, new_keys)` on it, only when its files are
  known to be intact. It drops the previous keys that open the log, so
  commits the old primary made before its switch that this replica had
  not received are never read here. Then open it as usual.

## A backup that cannot be checked (NEX-1023, NEX-1025)

`Error::BackupBeforeAuthentication`: the backup holds no record (`AUTH`)
to check it by. Backups made before 0.9.57 have none. Start new backups in
an empty directory. To restore an old one, use a copy you trust:

```rust
nex_db::restore_unauthenticated(backup, "data/restored", nex_db::RestorePoint::Latest)?;
nex_db::reauthenticate("data/restored", keys)?;
```

Until `reauthenticate` runs, every open of the restored directory answers
the same error. A backup made by 0.9.57 or later whose record was removed
looks the same; one whose record or files fail their checks is `Corrupt`,
and the message names the file. One flipped bit in a backup's copy of a key
file refuses the whole restore: restore it with `restore_unauthenticated`
into a new directory, from a copy you trust, then `reauthenticate` that
directory, then follow "A damaged slot in the data key file" above for the
account whose slot held the bit.

A restored directory's first open checks the files against what the
restore wrote: open it right after the restore, before anything else
touches it.

`Error::BackupExtendedByOlderVersion { position }`: an earlier version
added to the backup after going back, or its files were changed. A pass of
this version that stopped part way can look the same: one that stopped
before it rewrote a file, and one that stopped after it added log records
when a checkpoint has since removed those records from the database's own
log. A later backup refuses it: start a new one in an empty directory. A
restore reaches `position` at most; for later commits use
`restore_unauthenticated` on a copy you trust.

## Other errors that keep the database closed

| Error | What to do |
|---|---|
| `Corrupt` (NEX-1007) | a file failed a check while the database or a backup was opened: the database was not opened, and nothing in it was changed (a `restore` that fails part way leaves its target directory half filled: remove it before you try again); copy the whole directory first, then restore from a backup taken before the damage. When it names "the backup's dump of" a store, the backup's copy of that store ends in a damaged or cut-short record (since 0.9.56; 0.9.55 restored without the row): nothing was written into the target, and the backup was left as it was. Restore from another backup, or repair the disk under this one and copy it again |
| `LogDamaged` (NEX-1016) | see above |
| `SyncFailed` (NEX-1017) | see above |
| `StoreDamaged` (NEX-1018) | see above |
| `NewerFormat` (NEX-1015) | the database was written by a newer nex-db: open it with that version or a later one; the data is not damaged |
| `Storage` (NEX-1008) | the operating system refused, or a write could not be made durable: check the disk, then open again |
| `KeyUnavailable` (NEX-1005) | the root keys were not given or do not match: open with the right keys |
| `Locked` (NEX-1006) | another process has the database open; or, from `restore`, a backup into the backup directory ran for more than 30 seconds. A restore takes the backup directory's lock before it reads anything there (since 0.9.56): it waits for a backup that runs, and a backup into a directory a restore is reading fails with `Locked`, changes nothing, and works the next time. Wait, then try again. A lock left by a process that was killed is let go by the system. A backup on read-only storage is restored from a copy |
| `RestoreRefused` (NEX-1020) | a restored database cannot apply a change made after its restore point, as the account's data key slot in the backup is damaged, missing, or cleared by an erasure the backup's log does not hold yet: see "After a restore" above. Restoring to the latest point always gets past it |

### After going back to an older version

Every version from 0.9.29 on refuses a database a newer version changed with `NewerFormat` (NEX-1015). Versions before that do not know the newer formats, and some report them as damage instead. 0.8.1 opening a database this version has opened stops with:

```text
NEX-1007: the content store mark failed a check at 0; the database stays closed. Restore it from a backup
```

The database is not damaged and that open changed none of its files. Do not restore a backup: open it with the newer version again. Restoring would drop every commit since the backup.

A database with value files enabled (`enable_value_files`, 0.9.44) cannot go back to 0.9.43 or older at all: its content stores keep lsm-db's version 2 manifest. The only way back is to restore the backup that `enable_value_files` took (`value_files_backup()` gives its path; `restore` it into an empty directory) and open the restored database with the older version. That drops every commit made since the switch.
