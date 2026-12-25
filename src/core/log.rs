//! The commit log: one wal-db log in `core/log/`.
//!
//! wal-db frames each record with a length and a CRC32C, cuts a torn tail
//! when it opens, and coalesces concurrent syncs. This module adds nothing to
//! the framing; it bounds record size, opens the log under wal-db's strict
//! policy, and turns wal-db errors into nex-db errors.
//!
//! Strict open cuts only an unfinished last record, which never returned
//! `Ok`. Damage with an intact record after it ([`Error::LogDamaged`]), a
//! missing segment, or a record above the size limit fails the open and
//! leaves the log as it is. A power cut during a group write (several
//! records appended, then one sync) can leave the first of these with
//! nothing acknowledged past the damage; [`preview_log_cut`] shows what a
//! cut would drop, on a copy.

use std::path::Path;

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use wal_db::{Lsn, OpenPolicy, SegmentedStore, Wal, WalConfig, WalError, WalStore};

use crate::error::{Error, Result};
use crate::feed::Position;

/// The file wal-db keeps its synced mark in: how far the log is known to be
/// on the disk.
const SYNCED_MARK: &str = "synced";

/// The files of the log in `dir` to copy, in the order to copy them: every
/// file but the lock, and the synced mark last.
///
/// A copy of a log that is still being written must take the mark after
/// the segments, so that wal-db never reads in the copy a mark the copy's
/// segments were taken before.
fn copy_order(dir: &Path) -> Result<Vec<std::ffi::OsString>> {
    let mut names = Vec::new();
    let mut synced = None;
    for entry in std::fs::read_dir(dir).map_err(|e| Error::storage("reading the commit log", e))? {
        let entry = entry.map_err(|e| Error::storage("reading the commit log", e))?;
        let name = entry.file_name();
        // The lock file of a later wal-db is not copied: the copy is not
        // the database's log.
        if !entry.path().is_file() || name == "LOCK" {
            continue;
        }
        if name == SYNCED_MARK {
            synced = Some(name);
        } else {
            names.push(name);
        }
    }
    names.sort();
    names.extend(synced);
    Ok(names)
}

/// Segment file size: 16 MiB.
const SEGMENT_SIZE: u64 = 16 * 1024 * 1024;

/// Largest record the log accepts: 16 MiB. A larger commit is refused before
/// it is written, and recovery refuses a length prefix above it.
pub(crate) const MAX_RECORD: usize = 16 * 1024 * 1024;

/// The commit log.
#[derive(Debug)]
pub(crate) struct CommitLog {
    wal: Wal<SegmentedStore>,
}

fn config(policy: OpenPolicy) -> WalConfig {
    WalConfig::new()
        .with_max_record_size(MAX_RECORD as u32)
        .with_open_policy(policy)
        .with_secure_delete(true)
}

impl CommitLog {
    /// Open (or create) the log in `dir`. A torn tail left by a crash is cut
    /// here, by wal-db; damage before the tail refuses the open.
    pub(crate) fn open(dir: &Path) -> Result<Self> {
        let wal = Wal::open_segmented_with(dir, SEGMENT_SIZE, config(OpenPolicy::Strict))?;
        Ok(CommitLog { wal })
    }

    /// True when nothing was ever appended to the log (it ends at offset 0).
    /// A log whose start a checkpoint dropped is not empty, even when no
    /// record is left in it: the database is not new.
    pub(crate) fn is_empty(&self) -> bool {
        self.wal.is_empty()
    }

    /// Append `record` to the log. It is in the operating system's cache
    /// when this returns, not yet on stable storage: call
    /// [`sync`](Self::sync) before treating it as committed. Called from one
    /// thread at a time (`Turnstile::make_durable`); see `dev/PLAN.md` D-203
    /// before calling it from several at once.
    pub(crate) fn append(&self, record: &[u8]) -> Result<()> {
        let _lsn = self.wal.append(record)?;
        Ok(())
    }

    /// Make every record appended before this call durable. Concurrent calls
    /// share one sync.
    pub(crate) fn sync(&self) -> Result<()> {
        self.wal.sync()?;
        Ok(())
    }

    /// Drop every record below the first one whose sequence number is at
    /// least `seq`; that record and the ones after it stay. Does nothing when
    /// no record reaches `seq`, so the log is never emptied.
    pub(crate) fn truncate_below(&self, seq: u64) -> Result<()> {
        let mut keep = None;
        for entry in self.wal.iter()? {
            let record = entry.map_err(Error::from)?;
            // The sequence number follows the two-byte record format.
            let at = record
                .data()
                .get(2..10)
                .and_then(|b| <[u8; 8]>::try_from(b).ok())
                .map(u64::from_le_bytes)
                .ok_or(Error::corrupt("a log record", record.lsn().get()))?;
            if at >= seq {
                keep = Some(record.lsn());
                break;
            }
        }
        if let Some(lsn) = keep {
            let _ = self.wal.truncate_before(lsn)?;
        }
        Ok(())
    }

    /// The sequence number of the first record, `None` for an empty log.
    /// Reads that one record.
    pub(crate) fn first_seq(&self) -> Result<Option<u64>> {
        let Some(entry) = self.wal.iter()?.next() else {
            return Ok(None);
        };
        let record = entry.map_err(Error::from)?;
        record
            .data()
            .get(2..10)
            .and_then(|b| <[u8; 8]>::try_from(b).ok())
            .map(u64::from_le_bytes)
            .map(Some)
            .ok_or(Error::corrupt("a log record", record.lsn().get()))
    }

    /// Call `f` with each record in log order, with its log offset.
    pub(crate) fn replay(&self, mut f: impl FnMut(u64, &[u8]) -> Result<()>) -> Result<()> {
        for entry in self.wal.iter()? {
            let record = entry.map_err(Error::from)?;
            f(record.lsn().get(), record.data())?;
        }
        Ok(())
    }

    /// The last record of the log, with its log offset; `None` for a log
    /// that holds none. Reads that one record only: the open has already
    /// checked every record from the start (strict policy), and a full
    /// [`replay`](Self::replay) is the check of the whole log.
    pub(crate) fn last(&self) -> Result<Option<(u64, Vec<u8>)>> {
        Ok(self
            .wal
            .last()?
            .map(|record| (record.lsn().get(), record.into_data())))
    }

    /// As [`replay`](Self::replay), from the record at log offset `from`
    /// on; from the log's start when the records below `from` were
    /// dropped, so the caller checks the first record it gets.
    pub(crate) fn replay_from(
        &self,
        from: u64,
        mut f: impl FnMut(u64, &[u8]) -> Result<()>,
    ) -> Result<()> {
        for entry in self.wal.iter_from(Lsn::new(from))? {
            let record = entry.map_err(Error::from)?;
            f(record.lsn().get(), record.data())?;
        }
        Ok(())
    }
}

/// A finished store dump in a backup, read without being changed.
///
/// A dump is synced before the backup's manifest names it (every release
/// since backups exist), so a whole one never has an unfinished last
/// record. Where the open of a [`CommitLog`] would cut one, the dump has
/// lost a row it held, and the open fails instead: the dump stays as it
/// was, and nothing is restored without the row. Its bytes are never
/// written: nothing past a synced mark is written again, and nothing is
/// cut.
pub(crate) struct DumpLog {
    wal: Wal<Unchanged>,
    what: &'static str,
}

impl DumpLog {
    /// Open the dump in `dir`, `what` naming it in an error.
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] naming `what` when the directory is missing, when
    /// a record fails its checksum (last record or not), or when the dump
    /// cannot be read to its end; [`Error::Storage`] when a file cannot be
    /// opened.
    pub(crate) fn open(dir: &Path, what: &'static str) -> Result<Self> {
        if !dir.is_dir() {
            return Err(Error::corrupt(what, 0));
        }
        let cut_at = Arc::new(AtomicU64::new(u64::MAX));
        let store = Unchanged {
            inner: SegmentedStore::open(dir, SEGMENT_SIZE)?,
            cut_at: Arc::clone(&cut_at),
        };
        match Wal::with_store_and_config(store, config(OpenPolicy::Strict)) {
            Ok(wal) => Ok(DumpLog { wal, what }),
            Err(WalError::Corruption { offset, .. }) => Err(Error::corrupt(what, offset)),
            Err(err) => Err(dump_error(err, what, cut_at.load(Ordering::Relaxed))),
        }
    }

    /// Call `f` with each record in log order, with its log offset.
    pub(crate) fn replay(&self, mut f: impl FnMut(u64, &[u8]) -> Result<()>) -> Result<()> {
        for entry in self.wal.iter()? {
            let record = entry.map_err(|err| match err {
                WalError::Corruption { offset, .. } => Error::corrupt(self.what, offset),
                other => Error::from(other),
            })?;
            f(record.lsn().get(), record.data())?;
        }
        Ok(())
    }
}

impl std::fmt::Debug for DumpLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DumpLog").field("what", &self.what).finish()
    }
}

/// The error of a dump's open that is not a checksum failure: the refused
/// cut when the open asked for one, else the storage error.
fn dump_error(err: WalError, what: &'static str, cut_at: u64) -> Error {
    if cut_at == u64::MAX {
        Error::from(err)
    } else {
        Error::corrupt(what, cut_at)
    }
}

/// A segmented store that refuses every change. Reads go through; a cut is
/// refused, and noted, so the open fails at the damaged record; every byte
/// counts as on the disk already, so the open writes nothing again.
struct Unchanged {
    inner: SegmentedStore,
    cut_at: Arc<AtomicU64>,
}

fn refused() -> WalError {
    WalError::from(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "a backup's store dump is read without being changed",
    ))
}

impl WalStore for Unchanged {
    fn write_at(&self, _offset: u64, _bytes: &[u8]) -> wal_db::Result<()> {
        Err(refused())
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> wal_db::Result<usize> {
        self.inner.read_at(offset, buf)
    }

    fn truncate(&self, len: u64) -> wal_db::Result<()> {
        self.cut_at.store(len, Ordering::Relaxed);
        Err(refused())
    }

    fn sync(&self) -> wal_db::Result<()> {
        Ok(())
    }

    fn len(&self) -> wal_db::Result<u64> {
        self.inner.len()
    }

    fn head(&self) -> wal_db::Result<u64> {
        self.inner.head()
    }

    fn synced_to(&self) -> wal_db::Result<u64> {
        self.inner.len()
    }
}

/// What cutting a database's commit log at its first damaged record would
/// drop, from [`preview_log_cut`] (0.9.40).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LogCut {
    damaged_at: Option<u64>,
    kept_records: u64,
    last_kept: Option<Position>,
    cut_bytes: u64,
}

impl LogCut {
    /// Byte offset of the first damaged record, or `None` when the log has
    /// none (nothing would be cut but an unfinished last record).
    #[must_use]
    pub const fn damaged_at(&self) -> Option<u64> {
        self.damaged_at
    }

    /// Records the log keeps after the cut.
    #[must_use]
    pub const fn kept_records(&self) -> u64 {
        self.kept_records
    }

    /// The last commit the cut log keeps, or `None` when it keeps none.
    /// Compare it with the last commit known to be saved: the
    /// [`Database::position`](crate::Database::position) the application
    /// last recorded, a replica's position, or the newest backup's
    /// ([`BackupInfo::position`](crate::BackupInfo::position)). Any saved
    /// commit after it is lost by the cut.
    #[must_use]
    pub const fn last_kept(&self) -> Option<Position> {
        self.last_kept
    }

    /// Bytes of log the cut removes, from the damaged record to the end.
    #[must_use]
    pub const fn cut_bytes(&self) -> u64 {
        self.cut_bytes
    }
}

/// Show what cutting `database`'s commit log at its first damaged record
/// would drop, without changing it (0.9.40). The log's files are copied to
/// `scratch` (a directory that must not exist yet), and only the copy is
/// opened and cut; the database's own files are read, never written.
///
/// For a database that refuses to open with
/// [`Error::LogDamaged`](crate::Error::LogDamaged): the recovery steps in
/// `docs/RECOVERY.md` use this to decide whether a cut is safe. A cut that
/// drops commits the application saw acknowledged loses them; restore a
/// backup instead.
///
/// # Errors
///
/// [`Error::Invalid`] when `scratch` already exists or `database` has no
/// commit log; [`Error::Storage`] when a file cannot be read or copied.
pub fn preview_log_cut(database: impl AsRef<Path>, scratch: impl AsRef<Path>) -> Result<LogCut> {
    preview_checked(database.as_ref(), scratch.as_ref()).map_err(Error::at_open)
}

/// [`preview_log_cut`], where data that fails a check is still
/// [`Error::Corrupt`].
fn preview_checked(database: &Path, scratch: &Path) -> Result<LogCut> {
    let source = database.join("core").join("log");
    if scratch.exists() {
        return Err(Error::invalid(
            "scratch",
            "already exists; give a new directory",
        ));
    }
    if !source.is_dir() {
        return Err(Error::invalid("database", "has no commit log"));
    }
    std::fs::create_dir_all(scratch)
        .map_err(|e| Error::storage("creating the scratch directory", e))?;
    let mut before = 0;
    for name in copy_order(&source)? {
        before += std::fs::copy(source.join(&name), scratch.join(&name))
            .map_err(|e| Error::storage("copying the commit log", e))?;
    }
    let damaged_at =
        match Wal::open_segmented_with(scratch, SEGMENT_SIZE, config(OpenPolicy::Strict)) {
            Ok(_) => None,
            Err(WalError::Corruption { offset, .. }) => Some(offset),
            Err(other) => return Err(Error::storage("opening the copy of the commit log", other)),
        };
    let wal = Wal::open_segmented_with(scratch, SEGMENT_SIZE, config(OpenPolicy::TruncateTail))
        .map_err(|e| Error::storage("cutting the copy of the commit log", e))?;
    let mut kept_records = 0;
    let mut last_kept = None;
    for entry in wal
        .iter()
        .map_err(|e| Error::storage("reading the cut copy", e))?
    {
        let record = entry.map_err(|e| Error::storage("reading the cut copy", e))?;
        kept_records += 1;
        last_kept = record
            .data()
            .get(2..10)
            .and_then(|b| <[u8; 8]>::try_from(b).ok())
            .map(u64::from_le_bytes)
            .map(Position::from_u64);
    }
    drop(wal);
    let mut after = 0;
    for entry in
        std::fs::read_dir(scratch).map_err(|e| Error::storage("reading the cut copy", e))?
    {
        let entry = entry.map_err(|e| Error::storage("reading the cut copy", e))?;
        if entry.path().is_file() && entry.file_name() != "LOCK" {
            after += entry
                .metadata()
                .map_err(|e| Error::storage("reading the cut copy", e))?
                .len();
        }
    }
    Ok(LogCut {
        damaged_at,
        kept_records,
        last_kept,
        cut_bytes: before.saturating_sub(after),
    })
}

/// Power cuts on the simulated disk (`RUSTFLAGS="--cfg outage"`), with the
/// log opened as a database opens it: a group of commits appended before
/// one sync, as the commit pipeline writes them.
#[cfg(all(test, outage))]
mod power_cut {
    use super::*;

    fn record(seq: u64) -> Vec<u8> {
        // Two format bytes, the sequence number, a body.
        let mut bytes = vec![0, 0];
        bytes.extend_from_slice(&seq.to_le_bytes());
        bytes.extend_from_slice(&[seq as u8; 600]);
        bytes
    }

    fn seqs(log: &CommitLog) -> Vec<u64> {
        let mut out = Vec::new();
        log.replay(|_, data| {
            out.push(u64::from_le_bytes(data[2..10].try_into().unwrap()));
            Ok(())
        })
        .unwrap();
        out
    }

    /// Every state a power cut can leave, through the whole run: the log opens with every
    /// acknowledged commit, or refuses as [`Error::LogDamaged`] and a cut
    /// at the damage keeps every acknowledged commit (the group past it was
    /// never acknowledged). Counts the refusals it sees.
    #[test]
    fn test_a_power_cut_during_a_group_commit() {
        let refused = std::sync::atomic::AtomicUsize::new(0);
        // Windows cannot flush a directory: wal-db leaves a new name to the
        // file flushes after it, which NTFS's journal keeps in order.
        let model = if cfg!(windows) {
            outage::Model::ordered()
        } else {
            outage::Model::strict()
        };
        let report = outage::Outage::new()
            .model(model)
            .run(
                |root, acks| {
                    let log = CommitLog::open(&root.join("log"))
                        .map_err(|e| std::io::Error::other(e.to_string()))?;
                    let err = |e: Error| std::io::Error::other(e.to_string());
                    log.append(&record(1)).map_err(err)?;
                    log.sync().map_err(err)?;
                    acks.push(1);
                    for group in [[2, 3, 4], [5, 6, 7]] {
                        for seq in group {
                            log.append(&record(seq)).map_err(err)?;
                        }
                        log.sync().map_err(err)?;
                        for seq in group {
                            acks.push(seq);
                        }
                    }
                    std::io::Result::Ok(())
                },
                |root, acked: &[u64]| {
                    let dir = root.join("log");
                    match CommitLog::open(&dir) {
                        Ok(log) => {
                            let got = seqs(&log);
                            if got.len() < acked.len() || got[..acked.len()] != *acked {
                                return Err(format!("acknowledged {acked:?}, read {got:?}"));
                            }
                            Ok(())
                        }
                        Err(Error::LogDamaged { .. }) => {
                            let _ = refused.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let wal = Wal::open_segmented_with(
                                &dir,
                                SEGMENT_SIZE,
                                config(OpenPolicy::TruncateTail),
                            )
                            .map_err(|e| e.to_string())?;
                            drop(wal);
                            let log = CommitLog::open(&dir).map_err(|e| e.to_string())?;
                            let got = seqs(&log);
                            if got.len() < acked.len() || got[..acked.len()] != *acked {
                                return Err(format!(
                                    "a cut lost acknowledged commits: {acked:?}, kept {got:?}"
                                ));
                            }
                            Ok(())
                        }
                        Err(other) => Err(format!("the log did not open: {other}")),
                    }
                },
            )
            .unwrap();
        assert!(report.states_checked > 0);
        // The case is reached: a torn record with a whole one after it.
        assert!(refused.load(std::sync::atomic::Ordering::Relaxed) > 0);
        println!(
            "{} power-cut states, {} refused as a damaged record with whole ones after it",
            report.states_checked,
            refused.load(std::sync::atomic::Ordering::Relaxed)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_append_then_reopen_replays_in_order() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-log-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let log = CommitLog::open(&dir).unwrap();
        assert!(log.is_empty());
        log.append(b"one").unwrap();
        log.append(b"two").unwrap();
        log.sync().unwrap();
        drop(log);

        let log = CommitLog::open(&dir).unwrap();
        let mut seen = Vec::new();
        log.replay(|_, bytes| {
            seen.push(bytes.to_vec());
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, vec![b"one".to_vec(), b"two".to_vec()]);
        drop(log);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A record in the commit format: two bytes, then the sequence number.
    fn record(seq: u64) -> Vec<u8> {
        let mut bytes = vec![1, 0];
        bytes.extend_from_slice(&seq.to_le_bytes());
        bytes.extend_from_slice(b"payload");
        bytes
    }

    fn seqs(log: &CommitLog) -> Vec<u64> {
        let mut seen = Vec::new();
        log.replay(|_, bytes| {
            seen.push(u64::from_le_bytes(bytes[2..10].try_into().unwrap()));
            Ok(())
        })
        .unwrap();
        seen
    }

    /// A power loss after a checkpoint dropped the start of the log, taking
    /// every record from the new head on: the segment file ends before the
    /// head.
    /// The log opens with no record there, and not as a new log, and the
    /// records committed after the crash are all read at the next open
    /// (wal-db 1.4.2; before it the next open skipped them or refused to
    /// open).
    #[test]
    fn test_records_after_a_power_loss_past_the_head_survive_the_next_open() {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-log-head-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let log = CommitLog::open(&dir).unwrap();
        for seq in 1..=4 {
            log.append(&record(seq)).unwrap();
        }
        log.sync().unwrap();
        let mut head = None;
        log.replay(|lsn, bytes| {
            if bytes[2] == 4 {
                head = Some(lsn);
            }
            Ok(())
        })
        .unwrap();
        let head = head.unwrap();
        log.truncate_below(4).unwrap();
        assert_eq!(seqs(&log), vec![4]);
        drop(log);

        // The records from the head on were lost, and the file ends before
        // the head (the bytes below it belong to dropped records).
        let segment = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.extension().is_some_and(|ext| ext == "wal"))
            .unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&segment)
            .unwrap()
            .set_len(head - 3)
            .unwrap();

        for _ in 0..2 {
            let log = CommitLog::open(&dir).unwrap();
            assert!(seqs(&log).is_empty());
            assert!(!log.is_empty(), "a log past its head is not a new log");
            drop(log);
        }
        let log = CommitLog::open(&dir).unwrap();
        for seq in 4..=6 {
            log.append(&record(seq)).unwrap();
        }
        log.sync().unwrap();
        drop(log);

        let log = CommitLog::open(&dir).unwrap();
        assert_eq!(seqs(&log), vec![4, 5, 6]);
        drop(log);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_a_copy_of_the_log_takes_the_synced_mark_last() {
        let log_dir = std::env::temp_dir().join(format!(
            "nex-db-log-copy-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let log = CommitLog::open(&log_dir).unwrap();
        for seq in 1..=3u64 {
            log.append(&record(seq)).unwrap();
        }
        log.sync().unwrap();
        drop(log);
        // An open writes the mark for what it found.
        drop(CommitLog::open(&log_dir).unwrap());
        assert!(log_dir.join(SYNCED_MARK).is_file());
        // Files that sort after the mark, and the lock, which is never copied.
        std::fs::write(log_dir.join("zzz"), b"z").unwrap();
        std::fs::write(log_dir.join("LOCK"), b"").unwrap();

        let order = copy_order(&log_dir).unwrap();
        assert_eq!(
            order.last().map(|n| n.as_os_str()),
            Some(std::ffi::OsStr::new(SYNCED_MARK))
        );
        assert!(order.iter().any(|n| n == "zzz"));
        assert!(order.iter().all(|n| n != "LOCK"));
        assert_eq!(order.iter().filter(|n| *n == SYNCED_MARK).count(), 1);
        std::fs::remove_dir_all(log_dir).unwrap();
    }
}
