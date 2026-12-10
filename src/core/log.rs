//! The commit log: one wal-db log in `core/log/`.
//!
//! wal-db frames each record with a length and a CRC32C, cuts a torn tail
//! when it opens, and coalesces concurrent syncs. This module adds nothing to
//! the framing; it bounds record size, opens the log under wal-db's strict
//! policy, and turns wal-db errors into nex-db errors.
//!
//! Strict open cuts only an unfinished last record, which never returned
//! `Ok`. Damage with an intact record after it, a missing segment, or a record
//! above the size limit fails the open and leaves the log as it is.

use std::path::Path;

use wal_db::{Lsn, OpenPolicy, SegmentedStore, Wal, WalConfig};

use crate::error::{Error, Result};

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

impl CommitLog {
    /// Open (or create) the log in `dir`. A torn tail left by a crash is cut
    /// here, by wal-db; damage before the tail refuses the open.
    pub(crate) fn open(dir: &Path) -> Result<Self> {
        let config = WalConfig::new()
            .with_max_record_size(MAX_RECORD as u32)
            .with_open_policy(OpenPolicy::Strict)
            .with_secure_delete(true);
        let wal = Wal::open_segmented_with(dir, SEGMENT_SIZE, config)?;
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
    /// [`sync`](Self::sync) before treating it as committed.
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
}
