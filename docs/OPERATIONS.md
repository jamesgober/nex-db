# Running nex-db

Notes for people who run a database: what slows commits down, and what
nex-db writes on its own.

## Give the database a drive of its own

A commit returns once its log record is on the disk. When another program
writes heavily to the same drive, commits wait. A commit's write and its
sync queue behind the other program's data while the system writes that
data back, so the wait is at the drive. How the log file is opened makes no
difference: a log written around the system cache (unbuffered, write-through)
waited as long and as often as the normal one.

Measured on GitHub's Windows runners (windows-latest, x64, and
windows-11-arm). One thread committed 512-byte records as fast as it could,
each with its own sync. Another thread wrote 1 MiB chunks to files on the
same drive and never synced them.

| Other writes on the drive | Commits per second | Slow commits in 20 s |
|---|---|---|
| none | 4,400 to 21,400 | none over 50 ms in most runs; at most 2 in the others |
| 32 to 64 MiB/s | 3,100 to 8,500 | 11 to 26 over 50 ms, the longest 0.19 to 0.53 s |
| 128 MiB/s | 7,200 to 13,800 (p99 0.08 to 0.17 ms) | 18 to 28 over 50 ms, the longest 0.52 to 0.67 s |
| as fast as the drive takes them (255 to 405 MiB/s) | 1 to 2 | nearly every commit 0.5 to 2.3 s, the longest 19 s |

The rows come from runs on different runner machines, whose drives differ, so compare the
slow commits more than the rates.

On a local NVMe drive the same holds. With no backup running, commits
waited up to 0.39 s after 200 MiB of bulk writes, and up to 0.56 s while a
directory of 2 GiB was deleted on the same drive.

The remedy is a drive for the database alone. Keep off it the system's page
file and temporary directory, build output, other programs' logs and data,
and large copies or deletions. Take backups into a directory on another
drive: a backup then reads from the database's drive and writes elsewhere.

The commit log and the stores are both inside the database directory (the
log is `core/log`), so they share its drive. nex-db has no setting yet to put
the log on a drive of its own. A link put in place of `core/log` is not
tested and is not supported.

## What nex-db writes in the background

None of this work runs on a commit's thread. A commit waits for it only
through the drive, as it waits for any other writer.

| Work | When | Paced |
|---|---|---|
| Store compaction (merging a store's files) | after writes, when a store's files pass its thresholds; `Database::compact` forces one | No. Pacing it was measured and changed none of the commits' waits. |
| Checkpoints: every store's recent writes flushed to files, the session table written, the log cut | every 64 MiB of log by default (`Builder::checkpoint_every`), on the database's checkpoint thread, and at close | No |
| Secure deletion: files a compaction replaces and log segments a checkpoint drops are overwritten before they are removed | always, after each compaction and checkpoint | No. It writes as many bytes again as it removes. |
| A first backup's store copies | during `Database::backup` into an empty directory | Yes, at 128 MiB/s while writes go on. Not paced while writes are held, and pacing stops once the values kept for the copy pass 32 MiB. |
| A later backup | during `Database::backup` into a directory with a backup | No. It copies only the log records since the last backup. |
| An online re-key | during `Database::rekey`, in batches of 256 values | No |

nex-db's own work can delay commits the same way. After bulk writes, the
compaction and checkpoints that follow are its largest writers (the 0.39 s
above was measured with no backup running). On a drive of its own the
database waits only for itself. A bulk import goes faster when run when few
commits need to be quick.
