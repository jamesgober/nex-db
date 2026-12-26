//! The engine contract.
//!
//! nex-db is one core with several engines on it. The core owns the commit
//! log, the sequence numbers, the catalog, snapshots, and recovery; an engine
//! owns one shape of data (auth: sessions and accounts; content: entities and
//! routes) and its own files. They meet only through the two traits here:
//!
//! - [`Engine`]: implemented once per engine. The core calls it to check a
//!   collection definition, to install committed work ([`Engine::apply`]),
//!   and to manage the engine's own files (durable mark, checkpoint,
//!   reclaim).
//! - [`Staged`]: one transaction's work in one engine. The engine's typed
//!   operations write into it; the core validates it against concurrent
//!   commits, reserves its keys, and encodes it into the engine's section of
//!   the log record.
//!
//! A commit runs: validate every [`Staged`], take the next sequence number,
//! encode each one as a section of one log record, append and sync the
//! record, reserve, then decode the record and call [`Engine::apply`] for each
//! section, and only then make the commit visible. Recovery decodes the same
//! records and calls the same `apply`. A replica (later) does the same again.
//! There is no second way to change an engine's state.
//!
//! # Rules every engine follows
//!
//! | Rule | Why |
//! |---|---|
//! | state changes only in `apply` | commit, recovery, and replicas share one code path |
//! | `apply` is deterministic: no clock, no randomness, no I/O outside the engine's own files | a replay reaches the same state; times and ids are chosen while staging and carried in the section |
//! | `apply` is idempotent by sequence number | a crash in the middle of apply is followed by a replay of the same record |
//! | an engine never reads another engine's data | the auth engine stays sealed; cross-engine work is composed by the caller in one commit |
//! | sections carry a format number; old formats stay readable | an engine can change its encoding without rewriting the log |
//!
//! # What the core guarantees an engine
//!
//! - `apply` is called in sequence order, from one thread at a time, with a
//!   section that passed the record checks (engine mask, lengths, flags) and
//!   whose collection the catalog binds to this engine.
//! - [`Staged::validate`], [`Staged::reserve`], and [`Staged::encode`] run
//!   inside the commit lock, in that order, with nothing in between from
//!   another commit.
//! - An engine is never handed a section of another engine.
//!
//! # Adding an engine
//!
//! Pick a free id, implement both traits, host the engine in the database
//! facade behind a feature, and add its typed operations. The commit
//! pipeline, recovery, and the catalog need no change: the toy engine in this
//! module's tests runs on the core with no other engine present.
//!
//! The contract is crate-internal: engines are modules of this crate, so the
//! contract can change between versions without breaking callers.

use std::path::Path;

use crate::{
    core::record::{Section, Seq},
    error::{Error, Result},
    feed::Change,
};

mod kept;
#[cfg(test)]
mod toy;

pub(crate) use kept::Kept;
#[cfg(any(feature = "auth", feature = "content"))]
pub(crate) use kept::{NotedBatch, Priors};

/// A fixed engine id. Never reused. Ids 0 to 127 fit the log record's engine
/// mask.
///
/// | Id | Engine |
/// |---|---|
/// | 0 | the catalog (core) |
/// | 1 | auth |
/// | 2 | content |
/// | 3, 4, 5 | reserved for the log, blob, and hot engines |
/// | 6 | commit keys (since 0.9.29) |
/// | 7 to 63 | reserved for later engines of this crate |
/// | 64 to 127 | reserved |
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct EngineId(pub(crate) u16);

impl EngineId {
    /// The core: catalog and markers.
    pub(crate) const CATALOG: EngineId = EngineId(0);
    /// The auth engine.
    pub(crate) const AUTH: EngineId = EngineId(1);
    /// The content engine.
    pub(crate) const CONTENT: EngineId = EngineId(2);
    /// The commit keys of `Database::commit_with` (since 0.9.29).
    pub(crate) const COMMIT_KEYS: EngineId = EngineId(6);

    /// The error for a section or collection of an engine this build does not
    /// host. A known engine left out by a feature is a configuration problem;
    /// an unknown id is damage.
    pub(crate) fn missing(self) -> Error {
        match self {
            EngineId::AUTH => Error::invalid(
                "database",
                "uses the auth engine, which this build does not include",
            ),
            EngineId::CONTENT => Error::invalid(
                "database",
                "uses the content engine, which this build does not include",
            ),
            EngineId::COMMIT_KEYS => Error::invalid(
                "database",
                "uses commit keys, which this build does not include",
            ),
            _ => Error::corrupt("a log section (engine)", u64::from(self.0)),
        }
    }
}

/// A commit lost to a concurrent commit: a key it writes was committed after
/// its snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Conflict;

/// Add what `store` holds in memory to `out`. A block cache shared by the
/// database's stores is counted once, by [`Database::memory`](crate::Database::memory).
#[cfg(any(feature = "auth", feature = "content"))]
pub(crate) fn add_store(out: &mut crate::observe::Memory, store: &lsm_db::Lsm) {
    let usage = store.memory();
    out.stores += 1;
    out.store_buffer_bytes += usage.memtable_capacity();
    out.store_write_buffer_bytes += usage.memtable_bytes() + usage.memtable_reserved_bytes();
    if !usage.block_cache_shared() {
        out.store_buffer_bytes += usage.block_cache_capacity();
        out.store_cache_bytes += usage.block_cache_bytes();
    }
    out.store_index_bytes +=
        usage.run_index_bytes() + usage.run_filter_bytes() + usage.retired_bytes();
    out.store_compaction_bytes += usage.compaction_bytes();
    out.store_runs += usage.runs();
    out.store_retired_runs += usage.retired_runs();
}

/// Write every key and value of the store in `dir` to `out`, a page at a
/// time, so a backup holds one page of a store in memory, not the whole
/// store (a scan materialises what it returns). The first page is 64
/// pairs; each later one is sized from the pairs read so far to hold about
/// [`DUMP_PAGE_BYTES`], between 16 and 1,024 pairs. Called while writes are
/// frozen, so every page reads the same state.
///
/// # Errors
///
/// [`Error::Storage`](crate::Error::Storage) when the store cannot be read
/// or the dump cannot be written.
#[cfg(any(feature = "auth", feature = "content"))]
pub(crate) fn dump_store(
    store: &lsm_db::Lsm,
    dir: &std::path::Path,
    out: &mut dyn BackupSink,
) -> Result<()> {
    dump_pages(store, dir, out, None)
}

/// As [`dump_store`], while writes go on: each page is read as the store
/// held it when the dump of the backup `token` began (see [`Priors`]).
///
/// # Errors
///
/// As [`dump_store`], and [`kept::over_cap`] when the store's writes since the
/// start kept more than the backup allows.
#[cfg(any(feature = "auth", feature = "content"))]
pub(crate) fn dump_store_at_base(
    store: &lsm_db::Lsm,
    priors: &Priors,
    token: u64,
    dir: &std::path::Path,
    out: &mut dyn BackupSink,
) -> Result<()> {
    dump_pages(store, dir, out, Some((priors, token)))
}

#[cfg(any(feature = "auth", feature = "content"))]
fn dump_pages(
    store: &lsm_db::Lsm,
    dir: &std::path::Path,
    out: &mut dyn BackupSink,
    base: Option<(&Priors, u64)>,
) -> Result<()> {
    let mut pages = Pages {
        store,
        base,
        dir,
        page: Vec::new().into_iter(),
        after: None,
        limit: 64,
        read: (0, 0),
        done: false,
        failed: None,
    };
    let written = out.store(dir, &mut pages);
    match pages.failed {
        Some(err) => Err(err),
        None => written,
    }
}

/// The bytes of keys and values a dump page aims at.
#[cfg(any(feature = "auth", feature = "content"))]
pub(crate) const DUMP_PAGE_BYTES: usize = 8 << 20;

/// A store's pairs in key order, read a bounded page at a time.
#[cfg(any(feature = "auth", feature = "content"))]
struct Pages<'a> {
    store: &'a lsm_db::Lsm,
    /// For a dump while writes go on: the store's kept values and the
    /// backup's token.
    base: Option<(&'a Priors, u64)>,
    dir: &'a std::path::Path,
    page: std::vec::IntoIter<(Vec<u8>, Vec<u8>)>,
    /// The last key returned: the next page starts after it.
    after: Option<Vec<u8>>,
    limit: usize,
    /// Pairs and their bytes read so far, to size the next page.
    read: (usize, usize),
    done: bool,
    /// Why the dump stopped early, for [`dump_store`] to return.
    failed: Option<crate::Error>,
}

#[cfg(any(feature = "auth", feature = "content"))]
impl Iterator for Pages<'_> {
    type Item = (Vec<u8>, Vec<u8>);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(pair) = self.page.next() {
                return Some(pair);
            }
            if self.done {
                return None;
            }
            let before = self.after.take();
            let from = match &before {
                Some(key) => std::ops::Bound::Excluded(key.clone()),
                None => std::ops::Bound::Unbounded,
            };
            let page: Vec<_> = match self
                .store
                .scan_limit((from, std::ops::Bound::Unbounded), self.limit)
            {
                Ok(scan) => scan.collect(),
                Err(err) => {
                    self.failed = Some(err.into());
                    self.done = true;
                    return None;
                }
            };
            #[cfg(test)]
            dump_hook::page_read(self.dir);
            #[cfg(not(test))]
            let _ = self.dir;
            self.done = page.len() < self.limit;
            self.after = page.last().map(|(key, _)| key.clone());
            let bytes: usize = page.iter().map(|(k, v)| k.len() + v.len()).sum();
            self.read = (self.read.0 + page.len(), self.read.1 + bytes);
            let average = (self.read.1 / self.read.0.max(1)).max(1);
            self.limit = (DUMP_PAGE_BYTES / average).clamp(16, 1024);
            let page = match self.base {
                None => page,
                Some((priors, token)) => {
                    let through = if self.done {
                        None
                    } else {
                        self.after.as_deref()
                    };
                    match priors.as_at_base(token, page, before.as_deref(), through) {
                        Ok(page) => page,
                        Err(err) => {
                            self.failed = Some(err);
                            self.done = true;
                            return None;
                        }
                    }
                }
            };
            self.page = page.into_iter();
        }
    }
}

/// Report the store in `dir` through `out` when its background compaction
/// failed since the last call. lsm-db keeps the last failure until it is
/// taken, so a failure is reported once.
#[cfg(any(feature = "auth", feature = "content"))]
pub(crate) fn compaction_failure(
    store: &lsm_db::Lsm,
    dir: &std::path::Path,
    out: &mut dyn FnMut(crate::observe::StorageEvent),
) {
    #[cfg(test)]
    if let Some(error) = tests_fault::take(dir) {
        out(crate::observe::StorageEvent::CompactionFailed {
            store: dir.to_path_buf(),
            failures: 0,
            error,
        });
        return;
    }
    if let Some(err) = store.take_compaction_error() {
        out(crate::observe::StorageEvent::CompactionFailed {
            store: dir.to_path_buf(),
            failures: 0,
            error: crate::Error::storage("compacting a store in the background", err),
        });
    }
}

/// A call made after each page a dump reads, set by a test for the stores
/// under one directory: the place to commit, checkpoint, or stop while a
/// backup copies.
#[cfg(all(test, any(feature = "auth", feature = "content")))]
pub(crate) mod dump_hook {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    type Hook = Box<dyn FnMut(&Path) + Send>;

    static HOOKS: Mutex<Vec<(PathBuf, Hook)>> = Mutex::new(Vec::new());

    /// Call `hook` after each page read from a store under `root`.
    #[cfg_attr(not(feature = "content"), allow(dead_code))]
    pub(crate) fn set(root: &Path, hook: impl FnMut(&Path) + Send + 'static) {
        HOOKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((root.to_path_buf(), Box::new(hook)));
    }

    /// Remove the hooks for stores under `root`.
    #[cfg_attr(not(feature = "content"), allow(dead_code))]
    pub(crate) fn clear(root: &Path) {
        HOOKS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(r, _)| r != root);
    }

    pub(super) fn page_read(dir: &Path) {
        // Taken out while it runs, so the hook may back up or commit.
        let taken = {
            let mut hooks = HOOKS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            hooks
                .iter()
                .position(|(root, _)| dir.starts_with(root))
                .map(|i| hooks.remove(i))
        };
        if let Some((root, mut hook)) = taken {
            hook(dir);
            HOOKS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((root, hook));
        }
    }
}

/// A compaction failure set by a test for one store directory, since
/// lsm-db's own fault switches are not public.
#[cfg(all(test, any(feature = "auth", feature = "content")))]
pub(crate) mod tests_fault {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    static FAULTS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    /// Report a failed compaction for the store in `dir` once.
    #[cfg_attr(not(all(feature = "auth", feature = "content")), allow(dead_code))]
    pub(crate) fn arm(dir: &Path) {
        FAULTS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(dir.to_path_buf());
    }

    pub(super) fn take(dir: &Path) -> Option<crate::Error> {
        let mut faults = FAULTS.lock().unwrap_or_else(|p| p.into_inner());
        let at = faults.iter().position(|d| d == dir)?;
        faults.swap_remove(at);
        Some(crate::Error::storage(
            "compacting a store in the background",
            std::io::Error::other("an injected failure"),
        ))
    }
}

/// An account whose data key a replica needs to apply a commit, noted when
/// the commit applied on the primary and kept with it for shipping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ShipNote {
    /// The engine of the section that needs the key.
    pub(crate) engine: EngineId,
    /// Its collection.
    pub(crate) collection: u32,
    /// The account.
    pub(crate) account: [u8; 16],
}

/// A key a replica needs and the log does not carry: an account's data key.
pub(crate) struct ShippedKey {
    /// The account the key seals the records of.
    pub(crate) account: [u8; 16],
    /// The key.
    pub(crate) key: crypt_io::Zeroizing<[u8; 32]>,
}

/// Implemented once per engine.
pub(crate) trait Engine: Send + Sync {
    /// The engine's fixed id.
    fn id(&self) -> EngineId;

    /// The engine's name, for errors and diagnostics.
    #[allow(dead_code)]
    fn name(&self) -> &'static str;

    /// The section format version this engine writes.
    fn format(&self) -> u16;

    /// Check the definition of a new collection of this engine before the
    /// catalog records it. The catalog stores the bytes as they are; the
    /// engine owns their meaning. Called while staging, never during replay.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the definition is not one this engine accepts.
    fn define(&self, definition: &[u8]) -> Result<()>;

    /// Install a committed section at `seq`, adding what it changed to
    /// `changes` for the change feed. The section carries its collection,
    /// format, flags, and body. Deterministic and idempotent: a section at
    /// or below what the engine already holds is skipped (and reports no
    /// changes).
    ///
    /// # Errors
    ///
    /// [`Error::Unreadable`] when the section cannot be decoded, and
    /// [`Error::Storage`] when the engine's own files refuse the change. Any
    /// error halts the database's writes.
    fn apply(&self, seq: Seq, section: &Section<'_>, changes: &mut Vec<Change>) -> Result<()>;

    /// Check, before a replica writes a shipped record, that this engine
    /// holds the keys `section` needs, so a section it could not open stops
    /// the shipment instead of the replica.
    ///
    /// # Errors
    ///
    /// [`Error::KeyUnavailable`] when the section is sealed under a key this
    /// engine does not hold (the primary was re-keyed).
    fn readable(&self, _seq: Seq, _section: &Section<'_>) -> Result<()> {
        Ok(())
    }

    /// On a read replica: true when the engine still holds a re-key's
    /// previous keys and `section` is sealed under the current ones, the
    /// first sign of where its primary switched (0.9.57).
    fn under_new_keys(&self, _seq: Seq, _section: &Section<'_>) -> bool {
        false
    }

    /// On a read replica: its primary switched at `seq` (0.9.57). From now
    /// on a section under the previous keys past it is refused, in every
    /// collection, whether or not it had a section under the new keys.
    fn learn_switch(&self, _seq: Seq) {}

    /// [`apply`](Self::apply), and add to `accounts` each account whose
    /// key a replica needs to apply `section` and the log never carries
    /// (the auth engine's per-account data keys). Called instead of
    /// `apply` once the database ships, so the keys of a commit in the
    /// ship buffer are found without opening it again, also after a
    /// finished re-key dropped the keys it is sealed under. The default
    /// notes nothing.
    ///
    /// # Errors
    ///
    /// As [`apply`](Self::apply).
    fn apply_noting(
        &self,
        seq: Seq,
        section: &Section<'_>,
        changes: &mut Vec<Change>,
        _accounts: &mut Vec<[u8; 16]>,
    ) -> Result<()> {
        self.apply(seq, section, changes)
    }

    /// The accounts [`apply_noting`](Self::apply_noting) would note for
    /// `section`, found by opening it: for a commit shipped from the log.
    /// The log holds no section under keys the engine has dropped.
    ///
    /// # Errors
    ///
    /// [`Error::Sealed`] when the engine cannot open the section now, and
    /// [`Error::Unreadable`] when it does not decode.
    fn keyed_accounts(
        &self,
        _seq: Seq,
        _section: &Section<'_>,
        _accounts: &mut Vec<[u8; 16]>,
    ) -> Result<()> {
        Ok(())
    }

    /// The key of a noted `account`, to ship; `None` when the engine no
    /// longer holds one (the account was erased since).
    ///
    /// # Errors
    ///
    /// [`Error::Sealed`] while the engine's keys are not in memory, and
    /// [`Error::Storage`] when reading the key fails.
    fn account_key(&self, _account: [u8; 16]) -> Result<Option<crypt_io::Zeroizing<[u8; 32]>>> {
        Ok(None)
    }

    /// Keep keys a shipment carried, before the records that need them
    /// apply. Keys already held are kept as they are.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] when writing a key fails.
    fn take_keys(&self, _keys: &[ShippedKey]) -> Result<()> {
        Ok(())
    }

    /// The highest sequence number this engine's own files hold. Recovery
    /// replays the log from just above the lowest mark of all engines.
    fn durable_through(&self) -> Seq;

    /// What the state record keeps of this engine's collection: its
    /// collection, the mark its files hold, and whether its store is
    /// sealed. `None` for an engine the record does not cover.
    fn state_fact(&self) -> Option<(u32, crate::core::state::Fact)> {
        None
    }

    /// Under [`reauthenticate`](crate::reauthenticate), once the whole
    /// open has passed: write the store state the engine held back.
    fn release_state(&self) -> crate::error::Result<()> {
        Ok(())
    }

    /// Whether the engine's store holds authenticated state of its own
    /// (0.9.57), which only a database with a state record writes.
    fn holds_state(&self) -> bool {
        false
    }

    /// Make the engine's own files hold everything through `upto` and
    /// return the new durable mark (`upto`, or more). Every commit at or
    /// below `upto` has been applied when this is called; commits above it
    /// may be applying at the same time, and a checkpoint that includes some
    /// of them is fine, since `apply` is idempotent. The log is truncated
    /// below the lowest mark of all engines, so a mark must hold after a
    /// crash: the engine's files are synced before it returns.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] when a write fails. The log still holds every
    /// commit, so a failed checkpoint only means the log is not truncated.
    fn checkpoint(&self, upto: Seq) -> Result<Seq>;

    /// Merge the engine's store files into one, overwriting each file it
    /// replaces with zeros before removing it, so no store file holds a
    /// value deleted or overwritten before the last checkpoint. An engine
    /// with no store of its own has nothing to do.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] when a store file cannot be written or wiped.
    fn compact(&self) -> Result<()> {
        Ok(())
    }

    /// No running transaction has a snapshot below `watermark`: state kept
    /// only for older snapshots (conflict entries, old versions) may go.
    fn reclaim(&self, watermark: Seq);

    /// Add what the engine holds in memory to `out`. Engines in another
    /// process add nothing.
    fn memory(&self, _out: &mut crate::observe::Memory) {}

    /// Report, through `out`, each store of this engine whose background
    /// compaction failed since the last call. Engines in another process
    /// report nothing.
    fn compaction_failures(&self, _out: &mut dyn FnMut(crate::observe::StorageEvent)) {}

    /// The stores this engine opens in this process, and how many of them
    /// are a space's, for dividing the memory budget.
    #[cfg(any(feature = "auth", feature = "content"))]
    fn budget_parts(&self) -> (usize, usize) {
        (0, 0)
    }

    /// Take this engine's part of the memory budget: its store's write
    /// buffer and, for a space, its caches.
    ///
    /// # Errors
    ///
    /// A store's error when lowering its write buffer flushes it.
    #[cfg(any(feature = "auth", feature = "content"))]
    fn set_shares(&self, _shares: crate::budget::Shares) -> Result<()> {
        Ok(())
    }

    /// Heap the engine keeps for running snapshots (its versions overlay),
    /// for the cap on it. Engines in another process keep their own.
    fn kept_bytes(&self) -> usize {
        0
    }

    /// Hand a backup the engine's files, called after a checkpoint while
    /// writes are stopped: each store's contents, and each other file.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] when a store cannot be read or the backup cannot
    /// be written.
    fn backup(&self, out: &mut dyn BackupSink) -> Result<()> {
        let _ = out;
        Ok(())
    }

    /// The first step of a later backup into `out`'s directory, before it
    /// reads or appends anything there: refuse now what copying the key
    /// files ([`backup`](Self::backup)) would refuse, so a refused backup
    /// leaves the directory as it was. A seal or unseal since then is
    /// refused at the copy itself (see
    /// [`BackupSink::began_sealed`]). Nothing by default.
    ///
    /// # Errors
    ///
    /// The refusal the key copy would give.
    fn backup_check(&self, out: &dyn BackupSink) -> Result<()> {
        let _ = out;
        Ok(())
    }

    /// True when a first backup can copy this engine while writes go on:
    /// its stores are in this process ([`begin_dump`](Self::begin_dump)).
    /// An engine that cannot is copied with [`backup`](Self::backup) while
    /// writes are held.
    fn dumps_live(&self) -> bool {
        false
    }

    /// Start the dump of this engine's stores for the backup `token`:
    /// from now until [`end_dump`](Self::end_dump), every write to them
    /// keeps first what its keys held, so
    /// [`backup_stores`](Self::backup_stores) reads them as they are now.
    /// Called with writes frozen. False when the engine cannot, or another
    /// backup's dump runs.
    fn begin_dump(&self, token: u64, kept: &std::sync::Arc<Kept>) -> bool {
        let _ = (token, kept);
        false
    }

    /// Hand a first backup the files this engine writes at its checkpoints
    /// (not its stores, nor its key files), with checkpoints held off while
    /// commits go on.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] when a file cannot be copied.
    fn backup_files(&self, out: &mut dyn BackupSink) -> Result<()> {
        let _ = out;
        Ok(())
    }

    /// Hand a first backup each store as it was when the dump of `token`
    /// began, while writes go on. Nothing for a store whose dump does not
    /// run.
    ///
    /// # Errors
    ///
    /// As [`backup`](Self::backup), and [`Error::Invalid`] when the writes
    /// since the start kept more than the backup allows.
    fn backup_stores(&self, token: u64, out: &mut dyn BackupSink) -> Result<()> {
        let _ = (token, out);
        Ok(())
    }

    /// End the dump of `token`, if it runs here.
    fn end_dump(&self, token: u64) {
        let _ = token;
    }
}

/// Gives a data key file's bytes for a backup, checked against the
/// backup's copy from an earlier backup when there is one.
pub(crate) type KeysRead<'a> = &'a dyn Fn(Option<&[u8]>) -> Result<KeysCopy>;

/// Which copy of the key files a backup is taking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeysPass {
    /// A later backup's first copy, while writes go on: the one that
    /// checks every stored account against its slot (see
    /// `AuthEngine::lacking_keys`) and reports what it finds.
    Scan,
    /// Another copy of a later backup while writes go on: not reported.
    Again,
    /// The copy taken with writes held (or a first backup's): reported.
    Last,
}

impl KeysPass {
    #[cfg_attr(not(feature = "split-auth"), allow(dead_code))]
    pub(crate) fn to_byte(self) -> u8 {
        match self {
            KeysPass::Scan => 0,
            KeysPass::Again => 1,
            KeysPass::Last => 2,
        }
    }

    #[cfg_attr(not(feature = "split-auth"), allow(dead_code))]
    pub(crate) fn from_byte(b: u8) -> Result<Self> {
        match b {
            0 => Ok(KeysPass::Scan),
            1 => Ok(KeysPass::Again),
            2 => Ok(KeysPass::Last),
            _ => Err(Error::corrupt("a backup message", 0)),
        }
    }
}

/// A key file's bytes for a backup, and the slots of it that did not open
/// with whether their bytes from the backup's earlier copy were kept.
pub(crate) type KeysCopy = (Vec<u8>, Vec<(u32, bool)>);

/// Where an engine's files go in a backup.
#[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
pub(crate) trait BackupSink {
    /// A file, copied as it is.
    fn file(&mut self, path: &Path) -> Result<()>;
    /// A file copied again by every later backup into the same directory:
    /// one that changes outside the log (data keys). `read` gives its
    /// bytes, given the backup's copy from an earlier backup (`Some`) to
    /// check them against.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    fn keys(&mut self, path: &Path, read: KeysRead<'_>) -> Result<()>;
    /// The contents of the store in `dir`: every key and value.
    fn store(
        &mut self,
        dir: &Path,
        pairs: &mut dyn Iterator<Item = (Vec<u8>, Vec<u8>)>,
    ) -> Result<()>;
    /// For an engine in another process, which writes its own files: the
    /// database directory, the backup's base directory, and whether only
    /// key files are copied.
    #[cfg_attr(not(feature = "split-auth"), allow(dead_code))]
    fn target(&self) -> (&Path, &Path, bool);
    /// The manifest items an engine in another process wrote.
    ///
    /// # Errors
    ///
    /// [`Error::Unreadable`] for an item of no known kind.
    #[cfg_attr(not(feature = "split-auth"), allow(dead_code))]
    fn merge(&mut self, items: Vec<(u8, String)>) -> Result<()>;
    /// The backup's copy of `path` from its last backup, read where it is
    /// (nothing is written), or `None` when it holds none.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    fn backed_up(&self, path: &Path) -> Result<Option<Vec<u8>>> {
        let _ = path;
        Ok(None)
    }
    /// A slot of the key file at `path` did not open; `kept` says whether
    /// the copy keeps its earlier bytes. The application's sink reports it
    /// once the backup has let go of its locks; the auth process's sends it
    /// back with its reply.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    fn slot_damaged(&mut self, path: &Path, slot: u32, kept: bool);
    /// Which copy of the key files this is.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    fn keys_pass(&self) -> KeysPass {
        KeysPass::Last
    }
    /// For a later backup: whether the database was sealed when it began.
    /// A key copy that finds it otherwise refuses before it writes: a copy
    /// taken sealed cannot check slots, and could replace a whole copy an
    /// earlier pass kept.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    fn began_sealed(&self) -> Option<bool> {
        None
    }
    /// For a later backup under its record (0.9.57): the pass, the base,
    /// and the backup log's start, which the auth process of split auth
    /// binds its pending digests to. `None` otherwise.
    #[cfg_attr(not(feature = "split-auth"), allow(dead_code))]
    fn pending_pass(&self) -> Option<(u64, Seq, Seq)> {
        None
    }
}

/// One transaction's work in one engine.
pub(crate) trait Staged {
    /// The engine this work belongs to.
    fn engine(&self) -> EngineId;

    /// The collection this work belongs to.
    fn collection(&self) -> u32;

    /// True when the transaction staged nothing here; such an engine gets no
    /// section.
    fn is_empty(&self) -> bool;

    /// True when the work must take effect ahead of ordinary commits (a
    /// revocation). One such part makes the whole record priority class.
    fn priority(&self) -> bool {
        false
    }

    /// The section format this work writes, when it is not its engine's
    /// usual one ([`Engine::format`]).
    fn format(&self) -> Option<u16> {
        None
    }

    /// True when [`encode`](Self::encode) writes an encrypted body: the
    /// section is then marked sealed in the log.
    fn sealed(&self) -> bool {
        false
    }

    /// Snapshot-isolation check: fail when a key this work writes was
    /// committed after `snapshot`.
    fn validate(&self, snapshot: Seq) -> std::result::Result<(), Conflict>;

    /// Serializable check, for
    /// [`Database::commit_serializable`](crate::Database::commit_serializable):
    /// fail when a key this work read was committed after `snapshot`.
    /// Called for every engine the transaction touched, even one that
    /// staged no write.
    fn validate_reads(&self, _snapshot: Seq) -> std::result::Result<(), Conflict> {
        Ok(())
    }

    /// Record that the staged keys are written at `seq`.
    fn reserve(&self, seq: Seq);

    /// Append the section body for the log.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when a staged value cannot be encoded (too long).
    /// The commit is refused before anything is written.
    fn encode(&self, seq: Seq, out: &mut Vec<u8>) -> Result<()>;
}

/// The engines a database hosts, apart from the catalog, which the core
/// holds itself. The database facade implements it over its typed engine
/// fields, so looking an engine up allocates nothing.
pub(crate) trait Registry {
    /// The engine with `id` that holds `collection`, when this build hosts
    /// it.
    fn get(&self, id: EngineId, collection: u32) -> Option<&dyn Engine>;

    /// Host `collection` as the catalog now defines it: open its engine
    /// when it is new, or hand an engine its changed definition. Called
    /// for every collection after each catalog change and at open.
    fn host(&self, _collection: &crate::core::catalog::Collection) -> Result<()> {
        Ok(())
    }

    /// Seal the audit records of every commit after `from`, the commit
    /// that enabled sealed audit records, in every realm. Called at open
    /// and after each catalog change, before any later commit applies.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`](crate::Error::Storage) when the auth process
    /// cannot be reached.
    fn seal_audit_from(&self, _from: Seq) -> Result<()> {
        Ok(())
    }

    /// Call `f` with every hosted engine, in id order.
    fn each(&self, f: &mut dyn FnMut(&dyn Engine));

    /// Why the engines can no longer take commits, when they cannot: the
    /// auth process of split auth ended. The core then stops writes, as
    /// after a failed log sync.
    fn failed(&self) -> Option<Error> {
        None
    }

    /// Called after a checkpoint (one that failed too), once its caller
    /// holds no lock: the facade raises the storage events gathered since
    /// the last call (background compactions that failed, records left out
    /// of a listing). See
    /// [`Core::take_report_due`](crate::core::pipeline::Core::take_report_due).
    fn after_checkpoint(&self) {}

    /// Called after a checkpoint that dropped the log below `floor`, the
    /// lowest engine mark: a re-key under way may retire its old keys.
    /// `replica` is true on a read replica.
    fn checkpointed(&self, _floor: crate::core::record::Seq, _replica: bool) -> Result<()> {
        Ok(())
    }

    /// Whether the last re-key has finished (its previous keys left the
    /// key ring), after at least one: the state record marks it.
    fn rekey_finished(&self) -> bool {
        false
    }

    /// A number raised by every seal and unseal: a backup compares it at
    /// its base and its end.
    fn seal_turn(&self) -> u64 {
        0
    }

    /// True when the core may copy the root key file into a backup; false
    /// when an engine in another process does that, so this process never
    /// reads the key.
    fn copies_root_key(&self) -> bool {
        true
    }
}

#[cfg(all(test, any(feature = "auth", feature = "content")))]
mod dump_tests {
    use std::path::{Path, PathBuf};

    use super::{BackupSink, DUMP_PAGE_BYTES, KeysRead, dump_store};
    use crate::Result;

    /// Keeps what a dump wrote.
    #[derive(Default)]
    struct Collect(Vec<(Vec<u8>, Vec<u8>)>);

    impl BackupSink for Collect {
        fn file(&mut self, _path: &Path) -> Result<()> {
            Ok(())
        }
        fn keys(&mut self, _path: &Path, _read: KeysRead<'_>) -> Result<()> {
            Ok(())
        }
        fn store(
            &mut self,
            _dir: &Path,
            pairs: &mut dyn Iterator<Item = (Vec<u8>, Vec<u8>)>,
        ) -> Result<()> {
            self.0.extend(pairs);
            Ok(())
        }
        fn target(&self) -> (&Path, &Path, bool) {
            (Path::new(""), Path::new(""), false)
        }
        fn merge(&mut self, _items: Vec<(u8, String)>) -> Result<()> {
            Ok(())
        }
        fn slot_damaged(&mut self, _path: &Path, _slot: u32, _kept: bool) {}
    }

    fn temp_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "nex-db-dump-{name}-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ))
    }

    #[test]
    fn test_a_paged_dump_writes_every_pair_once_in_key_order() {
        let dir = temp_dir("pairs");
        let store = lsm_db::Lsm::open(&dir).unwrap();
        // Past several pages, with deleted keys and a flushed run among them.
        for i in 0..10_000u32 {
            store.put(i.to_be_bytes(), [b'v'; 3]).unwrap();
            if i == 5_000 {
                store.flush().unwrap();
            }
        }
        for i in (0..10_000u32).step_by(7) {
            store.delete(i.to_be_bytes()).unwrap();
        }
        let mut out = Collect::default();
        dump_store(&store, &dir, &mut out).unwrap();
        let all: Vec<_> = store.scan(..).unwrap().collect();
        assert_eq!(out.0.len(), 10_000 - 10_000_usize.div_ceil(7));
        assert_eq!(out.0, all);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_a_dump_of_large_values_keeps_its_pages_small() {
        let dir = temp_dir("large");
        let store = lsm_db::Lsm::open(&dir).unwrap();
        let value = vec![7u8; 256 << 10];
        for i in 0..200u32 {
            store.put(i.to_be_bytes(), &value).unwrap();
        }
        // 50 MiB in all.
        let mut sizes = Vec::new();
        let mut pages = super::Pages {
            store: &store,
            base: None,
            dir: &dir,
            page: Vec::new().into_iter(),
            after: None,
            limit: 64,
            read: (0, 0),
            done: false,
            failed: None,
        };
        let mut count = 0;
        while pages.next().is_some() {
            count += 1;
            sizes.push(pages.limit);
        }
        assert_eq!(count, 200);
        assert!(pages.failed.is_none());
        // The first page holds 64 pairs; every later one about the bound.
        assert!(
            sizes
                .iter()
                .all(|&l| l * value.len() <= DUMP_PAGE_BYTES + value.len()),
            "{sizes:?}"
        );
        let mut out = Collect::default();
        dump_store(&store, &dir, &mut out).unwrap();
        assert_eq!(out.0.len(), 200);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
