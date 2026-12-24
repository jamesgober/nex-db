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
3. Remove `core/SYNC_FAILED` and **open** the database. It replays its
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
`Corrupt` ("an account record whose data key is missing") to `account(id)`
and to a sign-in, and `rekey` answers `Corrupt` ("a slot of the data key
file", at the slot's number) and changes nothing. The cause is damage to
`auth/account-keys` (or the realm's own data key file): check the disk.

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
  Since 0.9.56 a later backup into one of those directories refuses with
  `Corrupt` ("a slot of the data key file") rather than replace its whole
  copy with the damaged one. Take new backups into a new directory until
  the slot is back; a first backup copies the file as it is.

### Putting the slot back

Until the slot is put back, the damaged account cannot sign in or be
changed, and the re-key waits. Since 0.9.56,
`db.auth().repair_data_key_slot(account, backup)` puts back that one slot
from a backup taken before the damage (and after the last re-key):

```rust,ignore
let slot = db.auth().repair_data_key_slot(account, "/backups/nightly")?;
```

For another realm, call it on `db.auth_realm(name)?`. With split auth,
open the database without it for the repair.

Before it writes anything it checks that the backup's copy of the file is
under the same key generation, that its slot names the account and opens
under the current file key, that the live slot of that number is damaged,
and that no other live slot names the account. Any failed check answers
`Invalid` ("data key slot", naming the check) and changes nothing. Only the
one slot is written; it is synced and read back. Nothing else comes from the
backup, so accounts made or erased since are untouched.

If no backup holds the slot whole, the account's records cannot be read
again, and it can still be erased by its id (`erase_account`): its
identifiers are free again, its rows are gone, and its slot is cleared,
also one whose account id was damaged (its sealed key still opens with the
account). The re-key goes on after that.

## Other errors that keep the database closed

| Error | What to do |
|---|---|
| `Corrupt` (NEX-1007) | a file failed a check: restore from a backup |
| `LogDamaged` (NEX-1016) | see above |
| `SyncFailed` (NEX-1017) | see above |
| `StoreDamaged` (NEX-1018) | see above |
| `NewerFormat` (NEX-1015) | the database was written by a newer nex-db: open it with that version or a later one; the data is not damaged |
| `Storage` (NEX-1008) | the operating system refused, or a write could not be made durable: check the disk, then open again |
| `KeyUnavailable` (NEX-1005) | the root keys were not given or do not match: open with the right keys |

### After going back to an older version

Every version from 0.9.29 on refuses a database a newer version changed with `NewerFormat` (NEX-1015). Versions before that do not know the newer formats, and some report them as damage instead. 0.8.1 opening a database this version has opened stops with:

```text
NEX-1007: the content store mark failed a check at 0; the database stays closed. Restore it from a backup
```

The database is not damaged and that open changed none of its files. Do not restore a backup: open it with the newer version again. Restoring would drop every commit since the backup.

A database with value files enabled (`enable_value_files`, 0.9.44) cannot go back to 0.9.43 or older at all: its content stores keep lsm-db's version 2 manifest. The only way back is to restore the backup that `enable_value_files` took (`value_files_backup()` gives its path; `restore` it into an empty directory) and open the restored database with the older version. That drops every commit made since the switch.
