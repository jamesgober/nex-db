//! Commit keys: the idempotency keys of [`Database::commit_with`](crate::Database::commit_with).
//!
//! An engine of its own (id 6) with one collection, which
//! [`Database::enable_commit_keys`](crate::Database::enable_commit_keys)
//! defines. A database without it holds nothing of this engine, so an
//! older version still opens it; once it is defined, a version without
//! this engine refuses to open the database.
//!
//! A keyed commit carries one section of this engine in its log record,
//! so the commit and its key land together or not at all. The section
//! body is the key's digest and the commit time. The store holds, per key,
//!
//! ```text
//! 'k' digest [32]                -> seq u64 | time ms u64
//! 'x' time ms u64 (BE) digest    -> (empty)    expiry order
//! \0meta/applied                 -> seq u64
//! ```
//!
//! The digest is BLAKE3 over a domain tag and the key, so the keys an
//! application sends (request ids) are not stored as they are. A
//! checkpoint drops the keys older than the window, in time order through
//! the `x` rows; a compaction wipes them from the files.

use std::{
    path::{Path, PathBuf},
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};

use lsm_db::{Lsm, LsmConfig};

use crate::engine::NotedBatch as Batch;

use crate::{
    core::{
        codec::{Reader, Writer},
        conflict::ConflictTable,
        record::{Section, Seq},
    },
    engine::{Conflict, Engine, EngineId, Staged},
    error::{Error, Result},
    feed::Change,
};

/// The collection's name in the catalog. A name no application can give a
/// realm or a space (they refuse '.').
pub(crate) const NAME: &str = ".commit-keys";

/// The collection's definition: its format.
pub(crate) const DEFINITION: &[u8] = &[1];

/// Format of the section body.
const FORMAT: u16 = 1;

const KEY_TAG: u8 = b'k';
const EXPIRY_TAG: u8 = b'x';
const META_APPLIED: &[u8] = b"\0meta/applied";

/// Expired keys a checkpoint drops at most, so one checkpoint stays short;
/// the next goes on.
const EXPIRE_BATCH: usize = 4096;

fn key_row(digest: &[u8; 32]) -> Vec<u8> {
    let mut row = Vec::with_capacity(33);
    row.push(KEY_TAG);
    row.extend_from_slice(digest);
    row
}

fn expiry_row(time_ms: u64, digest: &[u8; 32]) -> Vec<u8> {
    let mut row = Vec::with_capacity(41);
    row.push(EXPIRY_TAG);
    row.extend_from_slice(&time_ms.to_be_bytes());
    row.extend_from_slice(digest);
    row
}

/// A key the store holds: the commit that used it, and when.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Used {
    pub(crate) seq: Seq,
    pub(crate) time_ms: u64,
}

/// The commit keys engine.
pub(crate) struct CommitKeys {
    dir: PathBuf,
    collection: u32,
    store: Lsm,
    /// What the store's keys held when a backup's dump began, while one
    /// runs: every write to the store goes through it.
    priors: crate::engine::Priors,
    /// How long a key is kept, in ms.
    window_ms: u64,
    applied: AtomicU64,
    durable: AtomicU64,
    conflicts: ConflictTable,
    /// One writer of the store at a time (apply and checkpoint).
    writing: Mutex<()>,
}

impl CommitKeys {
    /// Open the store in `dir`.
    pub(crate) fn open(
        dir: &Path,
        collection: u32,
        window_ms: u64,
        config: LsmConfig,
    ) -> Result<CommitKeys> {
        let store = crate::core::fs::open_store(dir, config)?;
        let applied = match store.get(META_APPLIED)? {
            Some(bytes) => u64::from_le_bytes(
                bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::corrupt("the commit keys' applied mark", 0))?,
            ),
            None => 0,
        };
        Ok(CommitKeys {
            dir: dir.to_path_buf(),
            collection,
            store,
            priors: crate::engine::Priors::default(),
            window_ms,
            applied: AtomicU64::new(applied),
            durable: AtomicU64::new(applied),
            conflicts: ConflictTable::new(),
            writing: Mutex::new(()),
        })
    }

    pub(crate) fn collection(&self) -> u32 {
        self.collection
    }

    /// The commit that used the key `digest` names, when it is younger
    /// than the window at `now_ms`.
    pub(crate) fn used(&self, digest: &[u8; 32], now_ms: u64) -> Result<Option<Used>> {
        let Some(bytes) = self.store.get(key_row(digest))? else {
            return Ok(None);
        };
        let mut r = Reader::new(&bytes, "a commit key", 0);
        let used = Used {
            seq: r.u64()?,
            time_ms: r.u64()?,
        };
        r.finish()?;
        // Kept past the window until a checkpoint drops it.
        Ok((now_ms.saturating_sub(used.time_ms) < self.window_ms).then_some(used))
    }

    /// Drop the keys older than the window, at most [`EXPIRE_BATCH`].
    fn expire(&self, now_ms: u64) -> Result<()> {
        let cutoff = now_ms.saturating_sub(self.window_ms);
        let mut end = vec![EXPIRY_TAG];
        end.extend_from_slice(&cutoff.to_be_bytes());
        let mut batch = Batch::new();
        let mut dropped = 0;
        for (row, _) in self.store.scan(vec![EXPIRY_TAG]..end)? {
            let digest: [u8; 32] = row
                .get(9..41)
                .and_then(|d| d.try_into().ok())
                .ok_or_else(|| Error::corrupt("a commit key's expiry row", 0))?;
            batch.delete(key_row(&digest));
            batch.delete(row);
            dropped += 1;
            if dropped == EXPIRE_BATCH {
                break;
            }
        }
        if dropped > 0 {
            batch.write(&self.store, &self.priors)?;
        }
        Ok(())
    }
}

impl Engine for CommitKeys {
    fn id(&self) -> EngineId {
        EngineId::COMMIT_KEYS
    }

    fn name(&self) -> &'static str {
        "commit keys"
    }

    fn format(&self) -> u16 {
        FORMAT
    }

    fn define(&self, definition: &[u8]) -> Result<()> {
        if definition == DEFINITION {
            Ok(())
        } else {
            Err(Error::invalid("commit keys", "unknown definition"))
        }
    }

    fn apply(&self, seq: Seq, section: &Section<'_>, _changes: &mut Vec<Change>) -> Result<()> {
        if section.format != FORMAT {
            return Err(Error::corrupt("a commit key section (format)", seq));
        }
        let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        if seq <= self.applied.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut r = Reader::new(section.body, "a commit key section", seq);
        let digest: [u8; 32] = r.fixed()?;
        let time_ms = r.u64()?;
        r.finish()?;
        let mut value = Vec::with_capacity(16);
        let mut w = Writer::new(&mut value);
        w.u64(seq);
        w.u64(time_ms);
        let mut batch = Batch::new();
        // A key used again after it expired replaces its old rows.
        if let Some(old) = self.store.get(key_row(&digest))? {
            if let Some(time) = old.get(8..16) {
                let mut at = [0; 8];
                at.copy_from_slice(time);
                batch.delete(expiry_row(u64::from_le_bytes(at), &digest));
            }
        }
        batch.put(key_row(&digest), &value);
        batch.put(expiry_row(time_ms, &digest), []);
        batch.put(META_APPLIED, seq.to_le_bytes());
        batch.write(&self.store, &self.priors)?;
        self.applied.store(seq, Ordering::Release);
        Ok(())
    }

    fn durable_through(&self) -> Seq {
        self.durable.load(Ordering::Acquire)
    }

    fn checkpoint(&self, upto: Seq) -> Result<Seq> {
        let mark = {
            let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
            self.expire(crate::core::now_ms())?;
            let mark = upto.max(self.applied.load(Ordering::Acquire));
            let mut batch = Batch::new();
            batch.put(META_APPLIED, mark.to_le_bytes());
            batch.write(&self.store, &self.priors)?;
            self.applied.store(mark, Ordering::Release);
            mark
        };
        self.store.flush()?;
        crate::core::fs::sync_names(&self.dir)?;
        let _ = self.durable.fetch_max(mark, Ordering::AcqRel);
        Ok(mark)
    }

    fn compact(&self) -> Result<()> {
        Ok(self.store.compact()?)
    }

    fn reclaim(&self, watermark: Seq) {
        self.conflicts.prune(watermark);
    }

    fn memory(&self, out: &mut crate::observe::Memory) {
        crate::engine::add_store(out, &self.store);
    }

    fn compaction_failures(&self, out: &mut dyn FnMut(crate::observe::StorageEvent)) {
        crate::engine::compaction_failure(&self.store, &self.dir, out);
    }

    fn budget_parts(&self) -> (usize, usize) {
        (1, 0)
    }

    fn set_shares(&self, shares: crate::budget::Shares) -> Result<()> {
        Ok(self.store.set_memtable_capacity(shares.write_buffer)?)
    }

    fn backup(&self, out: &mut dyn crate::engine::BackupSink) -> Result<()> {
        crate::engine::dump_store(&self.store, &self.dir, out)
    }

    fn dumps_live(&self) -> bool {
        true
    }

    fn begin_dump(&self, token: u64, kept: &std::sync::Arc<crate::engine::Kept>) -> bool {
        self.priors.begin(token, kept)
    }

    fn backup_stores(&self, token: u64, out: &mut dyn crate::engine::BackupSink) -> Result<()> {
        if !self.priors.runs(token) {
            return Ok(());
        }
        crate::engine::dump_store_at_base(&self.store, &self.priors, token, &self.dir, out)
    }

    fn end_dump(&self, token: u64) {
        self.priors.end(token);
    }
}

/// A transaction's key: one section in its record.
pub(crate) struct KeyStaged<'e> {
    engine: &'e CommitKeys,
    digest: [u8; 32],
    row: Vec<u8>,
    time_ms: u64,
}

impl<'e> KeyStaged<'e> {
    pub(crate) fn new(engine: &'e CommitKeys, digest: [u8; 32], time_ms: u64) -> Self {
        KeyStaged {
            engine,
            digest,
            row: key_row(&digest),
            time_ms,
        }
    }
}

impl Staged for KeyStaged<'_> {
    fn engine(&self) -> EngineId {
        EngineId::COMMIT_KEYS
    }

    fn collection(&self) -> u32 {
        self.engine.collection
    }

    fn is_empty(&self) -> bool {
        false
    }

    /// Two commits with one key: the later one conflicts, runs again, and
    /// finds the key used.
    fn validate(&self, snapshot: Seq) -> std::result::Result<(), Conflict> {
        if self
            .engine
            .conflicts
            .conflicts([self.row.as_slice()], snapshot)
        {
            Err(Conflict)
        } else {
            Ok(())
        }
    }

    fn reserve(&self, seq: Seq) {
        self.engine.conflicts.record([self.row.as_slice()], seq);
    }

    fn encode(&self, _seq: Seq, out: &mut Vec<u8>) -> Result<()> {
        let mut w = Writer::new(out);
        w.bytes(&self.digest);
        w.u64(self.time_ms);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOW: u64 = 1_000;
    const T: u64 = 1_000_000;

    fn temp_dir() -> PathBuf {
        std::env::temp_dir().join(format!(
            "nex-db-commit-keys-unit-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ))
    }

    /// Apply the section a keyed commit at `seq` and `time_ms` writes.
    fn record(keys: &CommitKeys, seq: Seq, digest: [u8; 32], time_ms: u64) {
        let mut body = Vec::new();
        KeyStaged::new(keys, digest, time_ms)
            .encode(seq, &mut body)
            .unwrap();
        let section = Section {
            engine: EngineId::COMMIT_KEYS,
            flags: 0,
            format: FORMAT,
            collection: keys.collection(),
            body: &body,
        };
        keys.apply(seq, &section, &mut Vec::new()).unwrap();
    }

    fn expiry_rows(keys: &CommitKeys) -> usize {
        keys.store
            .scan(vec![EXPIRY_TAG]..vec![EXPIRY_TAG + 1])
            .unwrap()
            .count()
    }

    /// The window is `[time, time + window)`: a key is used through
    /// `time + window - 1` ms and new from `time + window`. A checkpoint
    /// drops only keys already outside it, so no key a lookup still finds
    /// is ever dropped. A clock that went back keeps the key used.
    #[test]
    fn test_window_boundary_and_expiry_agree() {
        let dir = temp_dir();
        let keys = CommitKeys::open(&dir, 9, WINDOW, LsmConfig::default()).unwrap();
        let digest = [7; 32];
        record(&keys, 5, digest, T);
        let used = Some(Used { seq: 5, time_ms: T });
        assert_eq!(keys.used(&digest, T).unwrap(), used);
        assert_eq!(keys.used(&digest, T - 5).unwrap(), used);
        assert_eq!(keys.used(&digest, T + WINDOW - 1).unwrap(), used);
        assert_eq!(keys.used(&digest, T + WINDOW).unwrap(), None);

        // Inside the window, and at its end, a checkpoint keeps the rows.
        for now in [T, T + WINDOW - 1, T + WINDOW] {
            keys.expire(now).unwrap();
            assert_eq!(keys.used(&digest, T).unwrap(), used, "{now}");
            assert_eq!(expiry_rows(&keys), 1, "{now}");
        }
        // One ms past it they go, both rows.
        keys.expire(T + WINDOW + 1).unwrap();
        assert_eq!(keys.used(&digest, T).unwrap(), None);
        assert_eq!(expiry_rows(&keys), 0);

        // A key used again after it expired replaces its old rows.
        record(&keys, 6, digest, T);
        record(&keys, 8, digest, T + 2 * WINDOW);
        assert_eq!(expiry_rows(&keys), 1);
        assert_eq!(
            keys.used(&digest, T + 2 * WINDOW).unwrap(),
            Some(Used {
                seq: 8,
                time_ms: T + 2 * WINDOW
            })
        );
        drop(keys);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
