//! The core: directory ownership, the commit pipeline, recovery, the catalog.
//!
//! [`Core`] knows engines only through the contract in [`crate::engine`]:
//! the database facade hands it a [`Registry`] of the engines it hosts, and
//! a commit's staged work as `&dyn Staged`. Nothing here names an engine, so
//! a new engine needs no change in this file.
//!
//! # Group commit
//!
//! A commit runs in three parts:
//!
//! 1. Under the sequencer lock (short, no I/O): check the queue bound,
//!    validate against concurrent commits, take the next sequence number,
//!    encode the record, reserve the written keys, and queue the record.
//! 2. The writer: a commit that finds no writer at work becomes it, takes
//!    every queued record, appends them in sequence order, and syncs once.
//!    Commits queued meanwhile go in the next batch, so under load one sync
//!    serves many commits, and a lone commit is written and synced at once
//!    with no added wait. Writing outside the sequencer lock matters on
//!    Windows, where a write to the log waits for a sync in progress.
//! 3. In sequence order: apply the record from its encoded bytes, then make
//!    it visible. A commit waits here for the one before it.
//!
//! A failed append, sync, or apply halts the database: every commit not yet
//! durable or not yet applied fails with `Error::Storage`, and no later
//! commit is accepted. A failed sync is never retried, because the bytes may already
//! be gone from the cache; recovery after a restart decides what is durable.
//!
//! A priority-class commit needs nothing extra here: a batch is written as
//! soon as no other batch is being written, so no commit waits for a window
//! to fill.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use super::{
    catalog::{self, Catalog, CatalogStaged, Collection, MAX_NAME},
    fs::{self, DirLock},
    log::{CommitLog, MAX_RECORD},
    record::{self, Class, Kind, RecordView, RecordWriter, Seq},
    ship::{Kept, ShipBuffer},
    turn::{Stop, Turnstile},
};
use crate::{
    engine::{Engine, EngineId, Registry, ShipNote, Staged},
    error::{Error, Result},
    feed::{Change, FeedLog},
};

/// Times a commit closure runs before [`Error::Conflict`].
pub(crate) const ATTEMPTS: usize = 4;

/// How long a snapshot may run: a read past it fails with
/// `Error::SnapshotTooOld`, and a commit whose closure ran longer runs again
/// on a new snapshot. Older snapshots are left out of the watermark, so they
/// hold no memory.
pub(crate) const MAX_SNAPSHOT_AGE: Duration = Duration::from_secs(60);

/// The most the engines together keep for running snapshots (the versions
/// commits replaced while a snapshot runs): past it, the oldest snapshots
/// end early, as if past [`MAX_SNAPSHOT_AGE`], so a burst of writes under a
/// long read cannot grow memory without limit.
pub(crate) const MAX_SNAPSHOT_BYTES: usize = 64 * 1024 * 1024;

/// During recovery, engines drop their snapshot versions every this many
/// records (no snapshot runs before recovery ends).
const REPLAY_RECLAIM_EVERY: u64 = 1024;

/// Log bytes written between checkpoints, by default: 64 MiB.
pub(crate) const CHECKPOINT_EVERY: u64 = 64 * 1024 * 1024;

/// Commits between taking a sequence number and becoming visible, before a
/// new commit is refused with `Error::Busy`. Bounds the memory held by
/// encoded records waiting for their turn.
const MAX_IN_FLIGHT: usize = 4096;

/// Crash tests only (`tests/crash.rs`): hold a checkpoint for 100 ms where
/// `nex.checkpoint.slow` is armed, so commits racing it land meanwhile.
#[cfg(outage)]
fn slow_point() {
    if outage::failpoint::hit("nex.checkpoint.slow").is_err() {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// The name of the database's checkpoint thread.
pub(crate) const CHECKPOINT_THREAD: &str = "nex-db-checkpoint";

/// A test's hook into the checkpoint thread.
#[cfg(test)]
#[derive(Default)]
struct CheckpointPause(Mutex<Option<Arc<dyn Fn() + Send + Sync>>>);

#[cfg(test)]
impl std::fmt::Debug for CheckpointPause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CheckpointPause")
    }
}

/// The sequencer's state, behind the sequencer lock.
#[derive(Debug, Default)]
struct CommitState {
    /// The last sequence number appended to the log.
    last: Seq,
    /// The time of the last record numbered: times never go back, even
    /// when the system clock does.
    last_ms: u64,
    /// Commits appended and not yet visible (or failed).
    in_flight: usize,
}

/// Why one commit attempt did not land.
#[derive(Debug)]
pub(crate) enum Attempt {
    /// A concurrent commit wrote a key this one writes; run the closure
    /// again.
    Conflict,
    /// Anything else; returned to the caller.
    Failed(Error),
}

impl From<Error> for Attempt {
    fn from(err: Error) -> Self {
        Attempt::Failed(err)
    }
}

/// How far past the checkpoint mark the log may run, in marks, before a
/// commit checkpoints itself although a checkpoint thread runs.
const CHECKPOINT_BEHIND: u64 = 4;

/// Wakes a checkpoint thread when a commit crosses the mark.
#[derive(Debug, Default)]
struct CheckpointSignal {
    /// (a thread waits, a checkpoint is due, stopped)
    state: Mutex<(bool, bool, bool)>,
    cond: Condvar,
}

impl CheckpointSignal {
    fn start(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        *state = (true, false, false);
    }

    /// Mark a checkpoint due and wake the thread; false when there is no
    /// thread, and the caller checkpoints itself.
    fn wake(&self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !state.0 || state.2 {
            return false;
        }
        state.1 = true;
        self.cond.notify_one();
        true
    }

    /// Wait until a checkpoint is due (true) or the signal is stopped
    /// (false).
    fn wait(&self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while !state.1 && !state.2 {
            state = self
                .cond
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        state.1 = false;
        !state.2
    }

    fn stop(&self) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.2 = true;
        self.cond.notify_all();
    }
}

/// The core of one open database.
#[derive(Debug)]
pub(crate) struct Core {
    dir: PathBuf,
    log: CommitLog,
    commit: Mutex<CommitState>,
    /// The writer's queue, the apply turn, and the visible mark. Its queue
    /// is taken after `commit` when both are held.
    order: Turnstile<Arc<[u8]>>,
    /// Running snapshots: how many at each sequence number, and when the
    /// oldest of them started.
    snapshots: Mutex<BTreeMap<Seq, (usize, Instant)>>,
    /// Snapshots below this sequence number were ended early to keep the
    /// kept versions under `max_snapshot_bytes`: their reads fail.
    ended_below: AtomicU64,
    /// [`MAX_SNAPSHOT_BYTES`]; lower in tests.
    max_snapshot_bytes: AtomicUsize,
    /// Set when the oldest snapshot ends after commits landed during it:
    /// versions kept only for it can go at the next
    /// [`reclaim_if_pending`](Self::reclaim_if_pending).
    reclaim_pending: AtomicBool,
    /// Serializes collection definitions (id choice and name check).
    #[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
    defining: Mutex<()>,
    /// The log records first backups still copy: a checkpoint never cuts
    /// the log above the lowest ([`pin_log`](Self::pin_log)).
    log_pins: Mutex<Vec<Seq>>,
    /// Signalled when a log pin drops.
    pins_freed: Condvar,
    /// Tests only: how many times writes were frozen.
    #[cfg(test)]
    pub(crate) freezes: AtomicU64,
    /// One checkpoint at a time.
    checkpointing: Mutex<()>,
    /// Log bytes written since the last checkpoint.
    since_checkpoint: AtomicU64,
    /// A checkpoint ran (or failed) since the engines' storage events were
    /// last raised: the caller raises them once it holds no lock (see
    /// [`take_report_due`](Self::take_report_due)).
    report_due: AtomicBool,
    /// Log bytes that start a checkpoint.
    checkpoint_every: AtomicU64,
    /// Wakes the database's checkpoint thread, when it has one.
    checkpoint_due: CheckpointSignal,
    /// Run at the start of each checkpoint the checkpoint thread takes.
    #[cfg(test)]
    checkpoint_pause: CheckpointPause,
    catalog: Catalog,
    /// The state record, once the open has checked it (or made it, for a
    /// new database). None in a process that holds no key to check it.
    state: std::sync::OnceLock<Arc<super::state::StateRecord>>,
    /// Recent changes for the change feed.
    feed: FeedLog,
    /// Recent records, for shipping to read replicas.
    ship: ShipBuffer,
    /// True for a read replica's core: only shipped records are written.
    replica: AtomicBool,
    _lock: DirLock,
}

impl Core {
    /// Take the directory `dir` (creating it), load the catalog, and open the
    /// log. Returns the core and whether the database is new (an empty log).
    /// Engines are opened by the caller after this and before
    /// [`recover`](Self::recover).
    pub(crate) fn open(dir: &Path) -> Result<(Core, bool)> {
        fs::create_dir(dir)?;
        let lock = DirLock::acquire(dir)?;
        let core_dir = dir.join("core");
        fs::create_dir(&core_dir)?;
        // A write or sync failed while it was open: not before a copy.
        if fs::sync_failed_marked(dir)? {
            return Err(Error::SyncFailed);
        }
        let catalog = Catalog::open(&core_dir)?;
        let log = CommitLog::open(&core_dir.join("log"))?;
        let new_database = log.is_empty();
        if new_database && !catalog.is_empty() {
            return Err(Error::corrupt("the commit log (records missing)", 0));
        }
        let core = Core {
            dir: dir.to_path_buf(),
            log,
            commit: Mutex::new(CommitState::default()),
            order: Turnstile::new(),
            snapshots: Mutex::new(BTreeMap::new()),
            ended_below: AtomicU64::new(0),
            max_snapshot_bytes: AtomicUsize::new(MAX_SNAPSHOT_BYTES),
            reclaim_pending: AtomicBool::new(false),
            defining: Mutex::new(()),
            log_pins: Mutex::new(Vec::new()),
            pins_freed: Condvar::new(),
            #[cfg(test)]
            freezes: AtomicU64::new(0),
            checkpointing: Mutex::new(()),
            since_checkpoint: AtomicU64::new(0),
            report_due: AtomicBool::new(false),
            checkpoint_every: AtomicU64::new(CHECKPOINT_EVERY),
            checkpoint_due: CheckpointSignal::default(),
            #[cfg(test)]
            checkpoint_pause: CheckpointPause::default(),
            catalog,
            state: std::sync::OnceLock::new(),
            feed: FeedLog::default(),
            ship: ShipBuffer::default(),
            replica: AtomicBool::new(false),
            _lock: lock,
        };
        Ok((core, new_database))
    }

    /// Replay the log into the engines and publish the last sequence number.
    /// For a new database, define `defaults` in its first record.
    #[cfg(test)]
    pub(crate) fn recover(
        &self,
        engines: &dyn Registry,
        new_database: bool,
        defaults: &[Collection],
    ) -> Result<()> {
        self.recover_cut(engines, new_database, defaults, true)
    }

    /// [`recover`](Self::recover), leaving the log whole when `cut` is
    /// false: at the first open after a restore, whose checks read the log
    /// the restore wrote until the state record is written.
    pub(crate) fn recover_cut(
        &self,
        engines: &dyn Registry,
        new_database: bool,
        defaults: &[Collection],
        cut: bool,
    ) -> Result<()> {
        let (last, last_ms) = self.replay(engines)?;
        // The engines hold everything replay read: drop what the last
        // checkpoint covers.
        let mut floor = Seq::MAX;
        engines.each(&mut |engine| floor = floor.min(engine.durable_through()));
        crash_point!();
        if cut {
            self.truncate_held(floor)?;
        }
        {
            let mut state = self.commit.lock().unwrap_or_else(PoisonError::into_inner);
            state.last = last;
            state.last_ms = last_ms;
        }
        self.order.start_at(last);
        self.feed.reset(last);
        if new_database && !defaults.is_empty() {
            let staged = CatalogStaged::define(defaults.to_vec());
            self.write_or_fail(engines, Kind::Catalog, 0, &[&staged])?;
        }
        Ok(())
    }

    /// The database directory.
    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    /// From now on keep `record` current: the catalog's checkpoints and
    /// each checkpoint's floors.
    pub(crate) fn set_state(&self, record: Arc<super::state::StateRecord>) {
        self.catalog.set_record(Arc::clone(&record));
        let _ = self.state.set(record);
    }

    /// The state record, once set.
    pub(crate) fn state_record(&self) -> Option<&Arc<super::state::StateRecord>> {
        self.state.get()
    }

    /// The catalog.
    pub(crate) fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    /// The change feed's window.
    pub(crate) fn feed(&self) -> &FeedLog {
        &self.feed
    }

    /// The highest sequence number visible to readers.
    pub(crate) fn visible(&self) -> Seq {
        self.order.visible()
    }

    /// Each record of the log, in order, while commits go on: the records
    /// up to [`visible`](Self::visible), read before the call, are durable
    /// and stay as read; later ones may be read before they are synced. A
    /// checkpoint may drop records meanwhile.
    pub(crate) fn records(&self, f: impl FnMut(u64, &[u8]) -> Result<()>) -> Result<()> {
        self.log.replay(f)
    }

    /// As [`records`](Self::records), from log offset `from` on; from the
    /// start when a checkpoint dropped the records below it.
    pub(crate) fn records_from(
        &self,
        from: u64,
        f: impl FnMut(u64, &[u8]) -> Result<()>,
    ) -> Result<()> {
        self.log.replay_from(from, f)
    }

    /// After a conflict: return once every commit sequenced so far is
    /// visible, so a retry's snapshot holds the commit it lost to. Without
    /// this wait a retry can start before the winner is visible and lose
    /// again on every attempt.
    pub(crate) fn wait_for_sequenced(&self) {
        let last = self
            .commit
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last;
        self.order.wait_visible(last);
    }

    /// Tests only: stop every later commit and checkpoint, as a crash
    /// would.
    #[cfg(all(test, feature = "auth", feature = "content"))]
    pub(crate) fn halt_for_test(&self) {
        self.order.halt();
    }

    /// True after a failed write: every later commit is refused.
    pub(crate) fn halted(&self) -> bool {
        self.order.halted()
    }

    /// The error a stopped commit returns. The commit whose own write,
    /// sync, or apply failed gets that error, and a failure of the disk
    /// marks the database ([`fs::mark_sync_failed`]); the commits refused
    /// after it get [`halted_error`].
    fn stopped(&self, stop: Stop<Error>) -> Error {
        match stop {
            Stop::Halted => halted_error(),
            Stop::Failed(err) => {
                self.mark_if_disk(&err);
                err
            }
        }
    }

    /// Mark the database after `err` stopped writes, when `err` is a
    /// failure of the disk ([`Error::Storage`]): no open takes it until it
    /// is copied. Damage found in what was written (`Unreadable`) is not.
    ///
    /// Not when the auth process ended (split auth): that is no failure of
    /// the disk. What it had not acknowledged is in the log, which the next
    /// open replays, so a restart takes the database again (D-353).
    fn mark_if_disk(&self, err: &Error) {
        #[cfg(feature = "split-auth")]
        if crate::auth::split::channel::is_gone(err) {
            return;
        }
        if matches!(err, Error::Storage { .. } | Error::SyncFailed) {
            fs::mark_sync_failed(&self.dir);
        }
    }

    /// Register a snapshot at the visible sequence number for a transaction.
    pub(crate) fn snapshot(&self) -> SnapshotGuard<'_> {
        let mut snapshots = self
            .snapshots
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let seq = self.order.visible();
        let started = Instant::now();
        snapshots.entry(seq).or_insert((0, started)).0 += 1;
        SnapshotGuard {
            core: self,
            seq,
            started,
        }
    }

    /// Commit the staged work of one transaction, taken at `snapshot`.
    /// Work with nothing staged is left out; with nothing at all, nothing is
    /// written.
    pub(crate) fn commit(
        &self,
        engines: &dyn Registry,
        snapshot: &SnapshotGuard<'_>,
        staged: &[&dyn Staged],
    ) -> std::result::Result<Option<Seq>, Attempt> {
        let parts: Vec<&dyn Staged> = staged.iter().copied().filter(|w| !w.is_empty()).collect();
        if parts.is_empty() {
            return Ok(None);
        }
        // Conflict entries older than the watermark are gone, and an expired
        // snapshot is not in the watermark: run the closure again.
        if snapshot.expired() {
            return Err(Attempt::Conflict);
        }
        self.write(engines, Kind::Commit, snapshot, &parts, staged)
            .map(Some)
    }

    /// Create a collection of `engine` named `name`, after the engine has
    /// checked `definition`. Returns the new collection's id.
    ///
    /// # Errors
    ///
    /// - [`Error::AlreadyExists`] when a collection has that name.
    /// - [`Error::Invalid`] when the name or definition is refused, or the
    ///   engine is not hosted.
    /// - [`Error::Storage`] as for any commit.
    #[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
    pub(crate) fn define_collection(
        &self,
        engines: &dyn Registry,
        engine: EngineId,
        name: &str,
        definition: &[u8],
    ) -> Result<u32> {
        if name.is_empty() || name.len() > MAX_NAME {
            return Err(Error::invalid("collection name", "must be 1 to 64 bytes"));
        }
        // Any collection of the engine checks a definition the same way.
        // The commit keys engine has no collection before its first, so
        // it checks the definition as it hosts the collection.
        if engine != EngineId::COMMIT_KEYS {
            let hosted = engines
                .get(engine, default_collection(engine))
                .ok_or_else(|| Error::invalid("engine", "not hosted by this database"))?;
            hosted.define(definition)?;
        }
        let _defining = self.defining.lock().unwrap_or_else(PoisonError::into_inner);
        if self.catalog.named(name).is_some() {
            return Err(Error::AlreadyExists { what: "collection" });
        }
        let id = self
            .catalog
            .next_id()
            .ok_or_else(|| Error::invalid("collection", "no id left"))?;
        let staged = CatalogStaged::define(vec![Collection {
            id,
            engine,
            name: name.to_owned().into(),
            definition: definition.to_vec().into(),
        }]);
        self.write_or_fail(engines, Kind::Catalog, self.visible(), &[&staged])?;
        Ok(id)
    }

    /// Enable the features `mask` names, in a catalog commit of its own
    /// (format 4). Taken under the catalog lock, like definitions.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] as for any commit.
    #[cfg_attr(not(feature = "content"), allow(dead_code))]
    pub(crate) fn enable_features(&self, engines: &dyn Registry, mask: u64) -> Result<()> {
        let _defining = self.defining.lock().unwrap_or_else(PoisonError::into_inner);
        if self.catalog.features() & mask == mask {
            return Ok(());
        }
        let staged = CatalogStaged::enable(mask);
        self.write_or_fail(engines, Kind::Catalog, self.visible(), &[&staged])
    }

    /// Enable value files, recording `backup`, the backup taken first, in
    /// the same catalog commit.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] as for any commit.
    #[cfg(feature = "content")]
    pub(crate) fn enable_value_files(
        &self,
        engines: &dyn Registry,
        backup: crate::core::catalog::SwitchBackup,
    ) -> Result<()> {
        let _defining = self.defining.lock().unwrap_or_else(PoisonError::into_inner);
        if self.catalog.features() & crate::core::catalog::FEATURE_VALUE_FILES != 0 {
            return Ok(());
        }
        let staged = CatalogStaged::enable_value_files(backup);
        self.write_or_fail(engines, Kind::Catalog, self.visible(), &[&staged])
    }

    /// Replace the definition of collection `id`, after its engine has
    /// checked `definition`. Definition changes take the same lock as
    /// definitions (the catalog lock), so they apply one at a time, in log
    /// order.
    ///
    /// # Errors
    ///
    /// - [`Error::Invalid`] when there is no such collection, or its engine
    ///   refuses the definition.
    /// - [`Error::Storage`] as for any commit.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    pub(crate) fn redefine_collection(
        &self,
        engines: &dyn Registry,
        id: u32,
        definition: &[u8],
    ) -> Result<()> {
        let _defining = self.defining.lock().unwrap_or_else(PoisonError::into_inner);
        let collection = self
            .catalog
            .collection(id)
            .ok_or_else(|| Error::invalid("collection", "no such collection"))?;
        engines
            .get(collection.engine, id)
            .ok_or_else(|| Error::invalid("engine", "not hosted by this database"))?
            .define(definition)?;
        let staged = CatalogStaged::redefine(id, definition.to_vec());
        self.write_or_fail(engines, Kind::Catalog, self.visible(), &[&staged])
    }

    /// Stop writes for a backup: no checkpoint runs, no commit is
    /// sequenced, and every commit sequenced before is visible, until the
    /// guard is dropped. Reads go on.
    ///
    /// # Errors
    ///
    /// [`Error::Storage`] when writes stopped after a failed write.
    #[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
    pub(crate) fn freeze(&self) -> Result<Frozen<'_>> {
        #[cfg(test)]
        let _ = self.freezes.fetch_add(1, Ordering::Relaxed);
        let checkpointing = {
            span!("freeze.checkpointing");
            self.checkpointing
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        };
        let waiting = Instant::now();
        let commit = {
            span!("freeze.commit");
            self.commit.lock().unwrap_or_else(PoisonError::into_inner)
        };
        let last = commit.last;
        // A commit in flight applies without the sequencer lock.
        {
            span!("freeze.visible");
            self.order.wait_visible(last);
        }
        let in_flight = waiting.elapsed();
        if self.halted() {
            return Err(halted_error());
        }
        Ok(Frozen {
            core: self,
            last,
            in_flight,
            _checkpointing: checkpointing,
            _commit: commit,
        })
    }

    /// Whether a checkpoint ran since this was last asked: the caller then
    /// raises the engines' storage events
    /// ([`Registry::after_checkpoint`]), with no lock held. A checkpoint
    /// never raises them itself, since it holds the checkpoint lock and may
    /// run inside a commit or a seal, which an observer's seal would wait
    /// for.
    pub(crate) fn take_report_due(&self) -> bool {
        self.report_due.swap(false, Ordering::AcqRel)
    }

    /// Start a checkpoint after `bytes` more log bytes (at least 1).
    pub(crate) fn set_checkpoint_every(&self, bytes: u64) {
        self.checkpoint_every.store(bytes.max(1), Ordering::Release);
    }

    /// Make every engine's files hold everything visible now. With
    /// `truncate`, then drop the log records every engine holds; the record
    /// at the lowest mark stays, so the log is never empty and replay can
    /// check where it starts. Closing the database checkpoints without
    /// truncating, so a clean close leaves the whole log; the next open
    /// truncates once recovery is done.
    ///
    /// # Errors
    ///
    /// The first engine's error; the log is then not truncated.
    pub(crate) fn checkpoint(&self, engines: &dyn Registry, truncate: bool) -> Result<()> {
        let one = self
            .checkpointing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.checkpoint_locked(engines, truncate, &one)
    }

    /// Commit an empty record (no sections), so the newest record in the
    /// log holds nothing. A checkpoint after it keeps only that record and
    /// drops (with secure deletion, overwrites) every byte before it, in
    /// the current segment too: no record written before the call stays in
    /// the log. A replica writes nothing; the primary's empty record reaches
    /// it like any commit.
    ///
    /// # Errors
    ///
    /// As a commit: a failed log write, or a halted core.
    pub(crate) fn seal_log(&self, engines: &dyn Registry) -> Result<()> {
        if self.is_replica() {
            return Ok(());
        }
        self.write_or_fail(engines, Kind::Commit, self.visible(), &[])
    }

    /// The checkpoint itself, with the checkpoint lock held.
    fn checkpoint_locked(
        &self,
        engines: &dyn Registry,
        truncate: bool,
        one: &MutexGuard<'_, ()>,
    ) -> Result<()> {
        let done = self.checkpoint_body(engines, truncate, one);
        // Raised by the caller once it holds no lock, on the failed path
        // as well: an observer may seal, which checkpoints. Set when the
        // checkpoint is over, so another thread cannot take the flag before
        // the engines have found what this checkpoint reports.
        self.report_due.store(true, Ordering::Release);
        done
    }

    fn checkpoint_body(
        &self,
        engines: &dyn Registry,
        truncate: bool,
        _one: &MutexGuard<'_, ()>,
    ) -> Result<()> {
        if self.halted() {
            return Err(halted_error());
        }
        span!("checkpoint");
        #[cfg(test)]
        self.pause_checkpoint();
        // Crash tests only: a checkpoint that starts late, as on a loaded
        // machine, so commits are in flight when it reads what is visible.
        #[cfg(outage)]
        slow_point();
        // A planted bug (`--cfg nex_plant`, CI only): the checkpoint takes
        // in the last commit numbered, which may not be durable yet.
        #[cfg(nex_plant = "checkpoint_not_durable")]
        let upto = self
            .commit
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last;
        #[cfg(not(nex_plant = "checkpoint_not_durable"))]
        let upto = self.visible();
        let mut floor = Seq::MAX;
        let mut failed = Vec::new();
        engines.each(&mut |engine| {
            crash_point!();
            span!("checkpoint.engine");
            match engine.checkpoint(upto) {
                Ok(mark) => floor = floor.min(mark),
                Err(err) => failed.push(err),
            }
        });
        if !failed.is_empty() {
            // A store whose flush failed may report the next one done
            // without the data: no later checkpoint may cut the log on
            // its word. Every failure marks, so a disk's failure behind
            // an auth process that has ended still does.
            self.order.halt();
            for err in &failed {
                self.mark_if_disk(err);
            }
        }
        if let Some(err) = reported(failed) {
            return Err(err);
        }
        // Every store is flushed: their marks become the record's floors,
        // before the log below them is cut.
        if let Some(record) = self.state.get() {
            let mut facts = Vec::new();
            engines.each(&mut |engine| {
                if let Some((collection, fact)) = engine.state_fact() {
                    facts.push((engine.id(), collection, fact));
                }
            });
            crash_point!();
            if let Err(err) = record.checkpointed(&facts) {
                self.order.halt();
                self.mark_if_disk(&err);
                return Err(err);
            }
        }
        self.since_checkpoint.store(0, Ordering::Release);
        // A first backup copying the log keeps it from its pin on; the
        // engines are told the floor the log is cut at, so none retires
        // what the records left hold (a re-key's old keys).
        let floor = floor.min(self.lowest_pin());
        if truncate {
            crash_point!();
            // Crash tests only: its stores flushed and the log not cut yet.
            #[cfg(outage)]
            slow_point();
            // A planted bug (`--cfg nex_plant`, CI only): the log is cut at
            // what is visible now, past the commits that landed while the
            // stores flushed.
            #[cfg(nex_plant = "trim_past_checkpoint")]
            let floor = self.visible();
            span!("checkpoint.truncate");
            if let Err(err) = self.truncate_held(floor) {
                self.order.halt();
                self.mark_if_disk(&err);
                return Err(err);
            }
            crash_point!();
            // Crash tests only: stop the process 50 ms after the cut, once
            // the commits in flight meanwhile were acknowledged, and before
            // the next checkpoint.
            #[cfg(outage)]
            #[allow(clippy::panic)]
            if outage::failpoint::hit("nex.checkpoint.cut").is_err() {
                std::thread::sleep(std::time::Duration::from_millis(50));
                panic!("crash point `nex.crash` after the log cut");
            }
            if floor != Seq::MAX {
                engines.checkpointed(floor, self.is_replica())?;
            }
        }
        // The last re-key finished: the record says so, after the key ring
        // went without the previous keys. A stop between leaves it to the
        // next open's checkpoint.
        if let Some(record) = self.state.get() {
            if !record.finished() && engines.rekey_finished() {
                stop_point!("retire.record");
                if let Err(err) = record.finish() {
                    self.order.halt();
                    self.mark_if_disk(&err);
                    return Err(err);
                }
            }
        }
        Ok(())
    }

    /// A checkpoint that cuts the log at the engines' floor, whatever a
    /// first backup has pinned: it waits until no backup is copying the
    /// log. For [`seal_log`](Self::seal_log)'s callers, which promise that
    /// no record before the call stays in the log.
    pub(crate) fn checkpoint_unpinned(&self, engines: &dyn Registry) -> Result<()> {
        loop {
            // Pins are taken only with checkpoints held off, so none can
            // appear while this lock is held.
            let one = self
                .checkpointing
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if self.lowest_pin() == Seq::MAX {
                return self.checkpoint_locked(engines, true, &one);
            }
            drop(one);
            let pins = self.log_pins.lock().unwrap_or_else(PoisonError::into_inner);
            drop(
                self.pins_freed
                    .wait_while(pins, |pins| !pins.is_empty())
                    .unwrap_or_else(PoisonError::into_inner),
            );
        }
    }

    /// Hold checkpoints off until the guard drops; commits go on. For a
    /// first backup copying the files checkpoints write.
    pub(crate) fn hold_checkpoints(&self) -> MutexGuard<'_, ()> {
        self.checkpointing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The sequence number of the log's first record, `None` for an empty
    /// log.
    pub(crate) fn log_start(&self) -> Result<Option<Seq>> {
        self.log.first_seq()
    }

    /// Keep the log records from `seq` on until the pin drops: no
    /// checkpoint cuts the log above it. Take it with checkpoints held off
    /// ([`hold_checkpoints`](Self::hold_checkpoints)), so no cut runs
    /// between reading where the log starts and pinning it.
    pub(crate) fn pin_log(&self, seq: Seq) -> LogPin<'_> {
        self.log_pins
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(seq);
        LogPin { core: self, seq }
    }

    /// The lowest log pin, `Seq::MAX` when none is held.
    fn lowest_pin(&self) -> Seq {
        self.log_pins
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .copied()
            .min()
            .unwrap_or(Seq::MAX)
    }

    /// Drop the log records below `floor`, the lowest mark of all engines.
    fn truncate_held(&self, floor: Seq) -> Result<()> {
        if floor != Seq::MAX && floor > 1 {
            self.log.truncate_below(floor)?;
        }
        Ok(())
    }

    /// Run a checkpoint when enough log was written since the last one and
    /// no other is running. Best effort: a failed checkpoint leaves the log
    /// as it is.
    fn maybe_checkpoint(&self, engines: &dyn Registry) {
        let since = self.since_checkpoint.load(Ordering::Acquire);
        let every = self.checkpoint_every.load(Ordering::Acquire);
        if since < every {
            return;
        }
        // With a checkpoint thread the commit only wakes it, unless the log
        // has run past the mark by `CHECKPOINT_BEHIND` times: then the
        // commit checkpoints too, so writes faster than checkpoints still
        // keep the log bounded.
        if self.checkpoint_due.wake() && since < every.saturating_mul(CHECKPOINT_BEHIND) {
            return;
        }
        span!("commit.checkpoint");
        // Another commit is already checkpointing: leave it to that one.
        if let Ok(one) = self.checkpointing.try_lock() {
            let _ = self.checkpoint_locked(engines, true, &one);
        }
    }

    /// For the checkpoint thread: wait until a commit crosses the mark, then
    /// checkpoint as that commit would have. Returns false once
    /// [`stop_checkpoints`](Self::stop_checkpoints) was called.
    pub(crate) fn checkpoint_when_due(&self, engines: &dyn Registry) -> bool {
        if !self.checkpoint_due.wait() {
            return false;
        }
        let due = self.since_checkpoint.load(Ordering::Acquire)
            >= self.checkpoint_every.load(Ordering::Acquire);
        if due {
            if let Ok(one) = self.checkpointing.try_lock() {
                // A failure halts the core, which `health()` reports.
                let _ = self.checkpoint_locked(engines, true, &one);
            }
        }
        true
    }

    /// Commits checkpoint through a thread from now on: see
    /// [`checkpoint_when_due`](Self::checkpoint_when_due).
    pub(crate) fn start_checkpoints(&self) {
        self.checkpoint_due.start();
    }

    /// End [`checkpoint_when_due`](Self::checkpoint_when_due)'s wait for
    /// good; commits checkpoint on their own thread again.
    pub(crate) fn stop_checkpoints(&self) {
        self.checkpoint_due.stop();
    }

    /// Run `hook` at the start of every checkpoint the checkpoint thread
    /// takes from now on, the checkpoint lock held.
    #[cfg(test)]
    #[cfg_attr(not(all(feature = "auth", feature = "content")), allow(dead_code))]
    pub(crate) fn pause_checkpoints(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self
            .checkpoint_pause
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(hook));
    }

    #[cfg(test)]
    fn pause_checkpoint(&self) {
        if std::thread::current().name() != Some(CHECKPOINT_THREAD) {
            return;
        }
        let hook = self
            .checkpoint_pause
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    fn write_or_fail(
        &self,
        engines: &dyn Registry,
        kind: Kind,
        snapshot: Seq,
        staged: &[&dyn Staged],
    ) -> Result<()> {
        match self.write(engines, kind, Snapshot::Unregistered(snapshot), staged, &[]) {
            Ok(_) => Ok(()),
            Err(Attempt::Failed(err)) => Err(err),
            Err(Attempt::Conflict) => Err(Error::Conflict),
        }
    }

    /// The commit pipeline (see the module documentation): sequence and
    /// append under the lock, sync outside it, apply and publish in turn.
    fn write<'s>(
        &self,
        engines: &dyn Registry,
        kind: Kind,
        snapshot: impl Into<Snapshot<'s>>,
        staged: &[&dyn Staged],
        readers: &[&dyn Staged],
    ) -> std::result::Result<Seq, Attempt> {
        span!("commit");
        let snapshot = snapshot.into();
        let (seq, bytes) = self.sequence(engines, kind, snapshot.seq(), staged, readers)?;
        let result = self.complete(engines, seq, &bytes);
        let mut state = self.commit.lock().unwrap_or_else(PoisonError::into_inner);
        state.in_flight -= 1;
        drop(state);
        if result.is_ok() {
            // The transaction is done reading: its own snapshot does not
            // hold back the watermark.
            {
                span!("commit.reclaim");
                self.reclaim_past(engines, snapshot.registered());
            }
            self.maybe_checkpoint(engines);
        }
        result.map(|()| seq).map_err(Attempt::Failed)
    }

    /// Part 1, under the sequencer lock: validate, number, encode, reserve,
    /// queue. Returns the sequence number and the record bytes.
    fn sequence(
        &self,
        engines: &dyn Registry,
        kind: Kind,
        snapshot: Seq,
        staged: &[&dyn Staged],
        readers: &[&dyn Staged],
    ) -> std::result::Result<(Seq, Arc<[u8]>), Attempt> {
        let mut state = {
            span!("commit.lock");
            self.commit.lock().unwrap_or_else(PoisonError::into_inner)
        };
        if let Some(err) = engines.failed() {
            self.order.halt();
            return Err(Attempt::Failed(err));
        }
        if self.order.halted() {
            return Err(Attempt::Failed(halted_error()));
        }
        if self.replica.load(Ordering::Acquire) {
            return Err(Attempt::Failed(Error::ReadOnlyReplica));
        }
        if state.in_flight >= MAX_IN_FLIGHT {
            return Err(Attempt::Failed(Error::Busy {
                what: "commit queue",
            }));
        }
        for work in staged {
            if work.validate(snapshot).is_err() {
                return Err(Attempt::Conflict);
            }
        }
        for work in readers {
            if work.validate_reads(snapshot).is_err() {
                return Err(Attempt::Conflict);
            }
        }

        let seq = state.last + 1;
        let class = if staged.iter().any(|w| w.priority()) {
            Class::Priority
        } else {
            Class::Durable
        };
        let ids: Vec<EngineId> = staged.iter().map(|w| w.engine()).collect();
        // One buffer per commit: it must outlive the lock until its apply.
        let time_ms = super::now_ms().max(state.last_ms);
        let mut record = RecordWriter::new(seq, kind, class, &ids, time_ms, Vec::new())?;
        for work in staged {
            let format = match work.format() {
                Some(format) => format,
                None => self
                    .engine(engines, work.engine(), work.collection())?
                    .format(),
            };
            let flags = if work.sealed() { record::SEALED } else { 0 };
            let body = record.begin_section(work.engine(), flags, format, work.collection())?;
            // An engine that checks for conflicts as it encodes (split
            // auth, in one round trip) reports one as `Error::Conflict`.
            work.encode(seq, body).map_err(|err| match err {
                Error::Conflict => Attempt::Conflict,
                err => Attempt::Failed(err),
            })?;
            record.end_section()?;
        }
        let bytes = record.finish()?;
        #[cfg(test)]
        let max_record = TEST_MAX_RECORD.with(std::cell::Cell::get).min(MAX_RECORD);
        #[cfg(not(test))]
        let max_record = MAX_RECORD;
        if bytes.len() > max_record {
            return Err(Attempt::Failed(Error::invalid(
                "commit",
                "larger than 16 MiB",
            )));
        }

        let _ = self
            .since_checkpoint
            .fetch_add(bytes.len() as u64, Ordering::AcqRel);
        let bytes: Arc<[u8]> = bytes.into();
        for work in staged {
            work.reserve(seq);
        }
        state.last = seq;
        state.last_ms = time_ms;
        state.in_flight += 1;
        // Queued while the sequencer lock is held, so the queue stays in
        // sequence order.
        self.order.queue(seq, Arc::clone(&bytes));
        Ok((seq, bytes))
    }

    /// Parts 2 and 3: make the record durable (writing the queued batch
    /// when no other commit is), then wait for the commit before this one,
    /// apply from the encoded bytes (the path recovery takes), and publish.
    fn complete(&self, engines: &dyn Registry, seq: Seq, bytes: &Arc<[u8]>) -> Result<()> {
        // Crash tests only: a commit numbered and not yet durable, as on a
        // slow disk.
        #[cfg(outage)]
        if outage::failpoint::hit("nex.commit.slow").is_err() {
            std::thread::sleep(std::time::Duration::from_millis(150));
        }
        {
            span!("commit.durable");
            self.order
                .make_durable(seq, |batch| {
                    {
                        span!("log.append");
                        batch
                            .iter()
                            .try_for_each(|(_, bytes)| self.log.append(bytes))?;
                    }
                    span!("log.sync");
                    self.log.sync()
                })
                .map_err(|stop| self.stopped(stop))?;
        }
        crash_point!();
        span!("commit.turn");
        self.order
            .complete(seq, || {
                span!("commit.apply");
                let mut changes = Vec::new();
                // Read once: a record the buffer keeps always has its notes.
                let mut notes = self.ship.is_on().then(Vec::new);
                record::decode(bytes, 0).and_then(|view| {
                    self.apply_record(engines, &view, &mut changes, notes.as_mut())
                })?;
                // In commit order, before the commit is visible.
                self.feed.push(seq, changes);
                if let Some(notes) = notes {
                    self.ship.push(seq, bytes, notes);
                }
                Ok(())
            })
            .map_err(|stop| self.stopped(stop))?;
        crash_point!();
        Ok(())
    }

    /// Make this core a read replica's: from now on every local write is
    /// refused with [`Error::ReadOnlyReplica`], and only
    /// [`receive`](Self::receive) adds commits.
    pub(crate) fn set_replica(&self) {
        self.replica.store(true, Ordering::Release);
    }

    /// True for a read replica.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    pub(crate) fn is_replica(&self) -> bool {
        self.replica.load(Ordering::Acquire)
    }

    /// Commit `records`, shipped from a primary, as this database's next
    /// commits: each through the path a local commit takes after it is
    /// encoded (durable in the log, applied in order from its bytes, then
    /// visible), so the replica's log and stores hold exactly the
    /// primary's commits. Records already held are skipped; one that is not
    /// the next is refused. Returns the last sequence number held.
    ///
    /// # Errors
    ///
    /// - [`Error::Unreadable`] when a record does not decode or the records
    ///   are not consecutive.
    /// - [`Error::Invalid`] when the first new record is not the next one.
    /// - [`Error::KeyUnavailable`] when an engine does not hold the keys of
    ///   a record, after the records before it committed.
    /// - As a commit, after a failed write.
    pub(crate) fn receive(
        &self,
        engines: &dyn Registry,
        mut records: Vec<Arc<[u8]>>,
    ) -> Result<Seq> {
        // The first record under a re-key's new keys says where the primary
        // switched: the records through it commit, the switch is set in
        // every collection and written to disk, and only then the rest.
        if let Some((at, switched)) = self.switch_in(engines, &records)? {
            let rest = records.split_off(at + 1);
            let last = self.receive_batch(engines, records)?;
            if last >= switched {
                engines.each(&mut |engine| engine.learn_switch(switched));
                self.checkpoint(engines, true)?;
            }
            if rest.is_empty() || last < switched {
                return Ok(last);
            }
            return self.receive_batch(engines, rest);
        }
        self.receive_batch(engines, records)
    }

    /// Of `records`, shipped to a replica whose state record knows no
    /// switch: the index and position of the first holding a section under
    /// a re-key's new keys.
    fn switch_in(
        &self,
        engines: &dyn Registry,
        records: &[Arc<[u8]>],
    ) -> Result<Option<(usize, Seq)>> {
        if self
            .state
            .get()
            .is_none_or(|record| record.switched() != super::state::NOT_SWITCHED)
        {
            return Ok(None);
        }
        for (at, bytes) in records.iter().enumerate() {
            let view = record::decode(bytes, 0)?;
            for section in &view.sections {
                if engines
                    .get(section.engine, section.collection)
                    .is_some_and(|engine| engine.under_new_keys(view.seq, section))
                {
                    return Ok(Some((at, view.seq)));
                }
            }
        }
        Ok(None)
    }

    /// [`receive`](Self::receive), for records with no switch to set
    /// between them.
    fn receive_batch(&self, engines: &dyn Registry, records: Vec<Arc<[u8]>>) -> Result<Seq> {
        let mut decoded = Vec::with_capacity(records.len());
        // A record an engine could not open (under keys of a re-key this
        // replica has not had) ends the shipment: the records before it
        // commit, it and the rest do not.
        let mut refused = None;
        let held = self
            .commit
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last;
        for bytes in records {
            let (seq, time_ms) = {
                let view = record::decode(&bytes, 0)?;
                for section in view.sections.iter().filter(|_| view.seq > held) {
                    if let Some(engine) = engines.get(section.engine, section.collection) {
                        if let Err(err) = engine.readable(view.seq, section) {
                            refused = Some(err);
                        }
                    }
                }
                if refused.is_some() {
                    break;
                }
                (view.seq, view.time_ms)
            };
            if decoded.last().is_some_and(|&(last, _, _)| last + 1 != seq) {
                return Err(Error::corrupt("a shipped record (sequence)", seq));
            }
            decoded.push((seq, time_ms, bytes));
        }
        let mut queued = Vec::with_capacity(decoded.len());
        {
            let mut state = self.commit.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(err) = engines.failed() {
                self.order.halt();
                return Err(err);
            }
            if self.order.halted() {
                return Err(halted_error());
            }
            for (seq, time_ms, bytes) in decoded {
                if seq <= state.last {
                    continue;
                }
                if seq != state.last + 1 {
                    return Err(Error::invalid(
                        "shipment",
                        "it does not continue this replica's log",
                    ));
                }
                let _ = self
                    .since_checkpoint
                    .fetch_add(bytes.len() as u64, Ordering::AcqRel);
                state.last = seq;
                state.last_ms = state.last_ms.max(time_ms);
                state.in_flight += 1;
                self.order.queue(seq, Arc::clone(&bytes));
                queued.push((seq, bytes));
            }
        }
        // The first completion writes and syncs every queued record at once.
        let count = queued.len();
        let mut result = Ok(());
        for (seq, bytes) in &queued {
            result = self.complete(engines, *seq, bytes);
            if result.is_err() {
                break;
            }
        }
        let mut state = self.commit.lock().unwrap_or_else(PoisonError::into_inner);
        state.in_flight -= count;
        let last = state.last;
        drop(state);
        result?;
        if count > 0 {
            self.reclaim(engines);
            if self.switch_learned(engines) {
                // The first section under a re-key's new keys arrived:
                // where it did is on disk at once (one checkpoint per
                // re-key), so after a restart a section under the
                // previous keys past it is refused as well.
                self.checkpoint(engines, true)?;
            } else {
                self.maybe_checkpoint(engines);
            }
        }
        refused.map_or(Ok(last), Err)
    }

    /// A replica's engines learned the switch position of a re-key the
    /// state record does not hold yet.
    fn switch_learned(&self, engines: &dyn Registry) -> bool {
        let Some(record) = self.state.get() else {
            return false;
        };
        if record.switched() != super::state::NOT_SWITCHED {
            return false;
        }
        let mut learned = false;
        engines.each(&mut |engine| {
            if let Some((_, fact)) = engine.state_fact() {
                learned |= fact.switched != super::state::NOT_SWITCHED;
            }
        });
        learned
    }

    /// The heap the ship buffer holds (0 until the first shipment).
    pub(crate) fn ship_buffer_bytes(&self) -> usize {
        self.ship.heap_bytes()
    }

    /// The records a replica at `from` is missing, with the record `from`
    /// itself first (a replica checks that it holds the same one): from the
    /// ship buffer when it holds `from`, otherwise read from the log while
    /// writes wait. The first call starts the buffer. Stops once about
    /// `max_bytes` of records are taken (always at least one after `from`,
    /// when there is one). True with them when they came from the buffer,
    /// with the accounts each needs the keys of; records read from the log
    /// carry no notes.
    ///
    /// # Errors
    ///
    /// [`Error::ReplicaBehind`] when the log no longer holds `from`.
    pub(crate) fn shipment(&self, from: Seq, max_bytes: usize) -> Result<(Vec<Kept>, bool)> {
        self.ship.start();
        let (mut records, noted) = match self.ship.from(from) {
            Some(records) => (records, true),
            None => {
                let frozen = self.freeze()?;
                let mut records = Vec::new();
                let mut oldest = None;
                frozen.records(|at, bytes| {
                    let seq = record::decode(bytes, at)?.seq;
                    let _ = oldest.get_or_insert(seq);
                    if seq >= from {
                        records.push((seq, Arc::<[u8]>::from(bytes), None));
                    }
                    Ok(())
                })?;
                if records.first().map(|r| r.0) != Some(from) {
                    return Err(Error::ReplicaBehind {
                        oldest: oldest.unwrap_or(frozen.last()),
                    });
                }
                (records, false)
            }
        };
        let mut total = 0;
        let mut keep = 0;
        for (i, (_, bytes, _)) in records.iter().enumerate() {
            total += bytes.len();
            keep = i + 1;
            if i >= 1 && total >= max_bytes {
                break;
            }
        }
        records.truncate(keep);
        Ok((records, noted))
    }

    /// The last record in the log, with its sequence number: what a replica
    /// compares a shipment's first record with.
    ///
    /// Holds the checkpoint lock: a checkpoint's truncation overwrites the
    /// records below the new start, which a read still under way there
    /// would meet as damage.
    pub(crate) fn last_record(&self) -> Result<Option<(Seq, Vec<u8>)>> {
        let _one = self
            .checkpointing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match self.log.last()? {
            Some((at, bytes)) => Ok(Some((record::decode(&bytes, at)?.seq, bytes))),
            None => Ok(None),
        }
    }

    /// Replay the log into the engines. Returns the last sequence number
    /// and the latest record time.
    ///
    /// A log truncated by a checkpoint starts later than 1: every engine
    /// must hold everything before its first record. The one exception is
    /// the engine of a collection defined since that checkpoint, which holds
    /// nothing from before its definition; the definition must then be in
    /// the log, ahead of every section of the collection, or replay refuses.
    fn replay(&self, engines: &dyn Registry) -> Result<(Seq, u64)> {
        let mut top = self.catalog.durable_through();
        engines.each(&mut |engine| top = top.max(engine.durable_through()));
        // The mark each collection's engine holds.
        let marks: Vec<(u32, Seq)> = self
            .catalog
            .collections()
            .iter()
            .filter_map(|c| {
                engines
                    .get(c.engine, c.id)
                    .map(|engine| (c.id, engine.durable_through()))
            })
            .collect();
        // Set at the first record: records at or below it are skipped. Engines
        // also skip what they hold themselves; the catalog file holds every
        // catalog change it applied, so the floor never passes it.
        let mut floor = 0;
        let mut first = 0;
        // Collections whose definition replay must still meet.
        let mut defined_later: Vec<u32> = Vec::new();
        let mut last: Option<Seq> = None;
        let mut last_ms = 0;
        self.log.replay(|lsn, bytes| {
            let view = record::decode(bytes, lsn)?;
            last_ms = last_ms.max(view.time_ms);
            let expected = match last {
                Some(last) => last + 1,
                None => {
                    let held = view.seq.saturating_sub(1);
                    let mut engines_floor = Seq::MAX;
                    for &(id, mark) in &marks {
                        if mark >= held {
                            engines_floor = engines_floor.min(mark);
                        } else {
                            defined_later.push(id);
                        }
                    }
                    floor = if defined_later.is_empty() {
                        engines_floor.min(self.catalog.durable_through())
                    } else {
                        // Skip nothing: a definition still to meet may sit
                        // below the other engines' marks.
                        held
                    };
                    first = view.seq;
                    view.seq
                }
            };
            if view.seq != expected {
                return Err(Error::corrupt("the commit log sequence", view.seq));
            }
            last = Some(view.seq);
            if view.seq % REPLAY_RECLAIM_EVERY == 0 {
                engines.each(&mut |engine| engine.reclaim(view.seq - 1));
            }
            if view.seq <= floor {
                return Ok(());
            }
            if !defined_later.is_empty() {
                for section in &view.sections {
                    if section.engine == EngineId::CATALOG {
                        for id in catalog::defined_by(view.seq, section)? {
                            defined_later.retain(|&later| later != id);
                        }
                    } else if defined_later.contains(&section.collection) {
                        return Err(Error::corrupt("the commit log (records missing)", first));
                    }
                }
            }
            // Changes replayed at open are not fed: a feed starts after
            // the last recovered commit.
            self.apply_record(engines, &view, &mut Vec::new(), None)
        })?;
        if !defined_later.is_empty() {
            return Err(Error::corrupt("the commit log (records missing)", first));
        }
        let last = last.unwrap_or(0);
        // An engine holding a commit the log does not have means the log
        // lost records: refuse to open rather than serve a mix.
        if top > last {
            return Err(Error::corrupt("the commit log (ends early)", last));
        }
        Ok((last, last_ms))
    }

    /// Hand each section of a decoded record to its engine. With `notes`,
    /// add the accounts whose keys a replica needs for it
    /// ([`Engine::apply_noting`](crate::engine::Engine::apply_noting)).
    fn apply_record(
        &self,
        engines: &dyn Registry,
        view: &RecordView<'_>,
        changes: &mut Vec<Change>,
        mut notes: Option<&mut Vec<ShipNote>>,
    ) -> Result<()> {
        let mut accounts = Vec::new();
        for section in &view.sections {
            let catalog_section = section.engine == EngineId::CATALOG;
            if catalog_section != (view.kind == Kind::Catalog) {
                return Err(Error::corrupt("a log record (kind)", view.seq));
            }
            if section.flags & !record::SEALED != 0 {
                return Err(Error::corrupt("a log section (flags)", view.seq));
            }
            if !catalog_section && !self.catalog.binds(section.collection, section.engine) {
                return Err(Error::corrupt("a log section (collection)", view.seq));
            }
            let engine = self.engine(engines, section.engine, section.collection)?;
            debug_assert_eq!(engine.id(), section.engine);
            match notes.as_deref_mut() {
                None => engine.apply(view.seq, section, changes)?,
                Some(notes) => {
                    engine.apply_noting(view.seq, section, changes, &mut accounts)?;
                    notes.extend(accounts.drain(..).map(|account| ShipNote {
                        engine: section.engine,
                        collection: section.collection,
                        account,
                    }));
                }
            }
            // A collection the catalog just defined (or redefined) gets its
            // engine before any section of it arrives.
            if catalog_section {
                for collection in self.catalog.collections() {
                    engines.host(&collection)?;
                }
                // Before any later commit applies, so whether a record is
                // sealed follows the log.
                if let Some(from) = self.catalog.sealed_audit_from() {
                    engines.seal_audit_from(from)?;
                }
            }
        }
        Ok(())
    }

    fn engine<'a>(
        &'a self,
        engines: &'a dyn Registry,
        id: EngineId,
        collection: u32,
    ) -> Result<&'a dyn Engine> {
        if id == EngineId::CATALOG {
            return Ok(&self.catalog);
        }
        engines.get(id, collection).ok_or_else(|| id.missing())
    }

    /// Let engines drop state kept for snapshots older than the oldest
    /// running one.
    fn reclaim(&self, engines: &dyn Registry) {
        self.reclaim_past(engines, None);
    }

    /// As [`reclaim`](Self::reclaim), counting the registered snapshot
    /// `done` (a transaction that has committed and reads no more) as ended.
    /// Without this, the state a commit leaves for its own snapshot stays
    /// until the next commit, and every read until then takes the slower
    /// path of a tracked key.
    ///
    /// When the engines then keep more than [`MAX_SNAPSHOT_BYTES`], the
    /// oldest running snapshots end, one sequence number at a time, until
    /// they keep less or no snapshot is left.
    fn reclaim_past(&self, engines: &dyn Registry, done: Option<Seq>) {
        loop {
            let oldest = {
                let snapshots = self
                    .snapshots
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let ended_below = self.ended_below.load(Ordering::Acquire);
                snapshots
                    .range(ended_below..)
                    .find(|(seq, (count, started))| {
                        let only_done = done == Some(**seq) && *count == 1;
                        !only_done && started.elapsed() < MAX_SNAPSHOT_AGE
                    })
                    .map(|(seq, _)| *seq)
            };
            let watermark = oldest.unwrap_or_else(|| self.order.visible());
            engines.each(&mut |engine| engine.reclaim(watermark));
            // A snapshot at the visible commit keeps nothing a commit has
            // replaced: what is kept then belongs to commits in flight.
            let Some(oldest) = oldest.filter(|s| *s < self.order.visible()) else {
                return;
            };
            let mut kept = 0;
            engines.each(&mut |engine| kept += engine.kept_bytes());
            if kept <= self.max_snapshot_bytes.load(Ordering::Relaxed) {
                return;
            }
            let _ = self.ended_below.fetch_max(oldest + 1, Ordering::AcqRel);
        }
    }

    /// Lower the cap on versions kept for snapshots.
    #[cfg(all(test, feature = "content"))]
    pub(crate) fn set_max_snapshot_bytes(&self, bytes: usize) {
        self.max_snapshot_bytes.store(bytes, Ordering::Relaxed);
    }

    /// Reclaim if a snapshot that held versions back has ended since the
    /// last reclaim (see [`SnapshotGuard`]'s drop). Cheap when none has.
    pub(crate) fn reclaim_if_pending(&self, engines: &dyn Registry) {
        if self.reclaim_pending.load(Ordering::Relaxed)
            && self.reclaim_pending.swap(false, Ordering::AcqRel)
        {
            self.reclaim(engines);
        }
    }
}

fn halted_error() -> Error {
    Error::storage("committing", "writes stopped after an earlier failed write")
}

/// Log records kept for a first backup by [`Core::pin_log`].
pub(crate) struct LogPin<'c> {
    core: &'c Core,
    seq: Seq,
}

impl Drop for LogPin<'_> {
    fn drop(&mut self) {
        let mut pins = self
            .core
            .log_pins
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(i) = pins.iter().position(|s| *s == self.seq) {
            let _ = pins.swap_remove(i);
        }
        self.core.pins_freed.notify_all();
    }
}

/// Writes stopped by [`Core::freeze`].
pub(crate) struct Frozen<'c> {
    core: &'c Core,
    last: Seq,
    /// How long the freeze waited for the commits sequenced before it to
    /// be synced and applied.
    in_flight: Duration,
    _checkpointing: MutexGuard<'c, ()>,
    _commit: MutexGuard<'c, CommitState>,
}

#[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
impl Frozen<'_> {
    /// The last commit: everything the database holds.
    pub(crate) fn last(&self) -> Seq {
        self.last
    }

    /// How long the freeze waited for the commits sequenced before it to
    /// be synced and applied.
    pub(crate) fn in_flight(&self) -> Duration {
        self.in_flight
    }

    /// Make every engine's files hold everything through the last commit,
    /// and return what each now says for the state record.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    pub(crate) fn checkpoint_facts(
        &self,
        engines: &dyn Registry,
    ) -> Result<Vec<(crate::engine::EngineId, u32, super::state::Fact)>> {
        self.checkpoint(engines)?;
        let mut facts = Vec::new();
        engines.each(&mut |engine| {
            if let Some((collection, fact)) = engine.state_fact() {
                facts.push((engine.id(), collection, fact));
            }
        });
        Ok(facts)
    }

    /// Stop writes after `err` left the files in a state only an open can
    /// sort out (a re-key that failed at or after its switch, or a store's
    /// checkpoint that failed under a first backup): every later commit is
    /// refused, and a failure of the disk marks the database.
    pub(crate) fn halt(&self, err: &Error) {
        self.core.order.halt();
        self.core.mark_if_disk(err);
    }

    /// Make every engine's files hold everything through the last commit.
    /// A failure stops writes, as for any failed flush, and every failure
    /// of the disk marks the database, not only the one returned.
    pub(crate) fn checkpoint(&self, engines: &dyn Registry) -> Result<()> {
        let mut failed = Vec::new();
        engines.each(&mut |engine| {
            if let Err(err) = engine.checkpoint(self.last) {
                failed.push(err);
            }
        });
        if !failed.is_empty() {
            self.core.order.halt();
            for err in &failed {
                self.core.mark_if_disk(err);
            }
        }
        reported(failed).map_or(Ok(()), Err)
    }

    /// Each record of the log, in order.
    pub(crate) fn records(&self, f: impl FnMut(u64, &[u8]) -> Result<()>) -> Result<()> {
        self.core.log.replay(f)
    }

    /// Each record of the log from log offset `from` on; from the start
    /// when a checkpoint dropped the records below it.
    pub(crate) fn records_from(
        &self,
        from: u64,
        f: impl FnMut(u64, &[u8]) -> Result<()>,
    ) -> Result<()> {
        self.core.log.replay_from(from, f)
    }
}

/// Of the errors one pass over the engines gave, the one to return: the
/// first that is not the auth process gone, so a failure of the disk is
/// never reported as that.
fn reported(errors: Vec<Error>) -> Option<Error> {
    #[cfg(feature = "split-auth")]
    let errors = {
        let mut errors = errors;
        if let Some(at) = errors
            .iter()
            .position(|err| !crate::auth::split::channel::is_gone(err))
        {
            errors.swap(0, at);
        }
        errors
    };
    errors.into_iter().next()
}

/// The snapshot a write was staged at: a registered transaction snapshot,
/// or a sequence number no snapshot holds (catalog writes).
#[derive(Debug, Clone, Copy)]
pub(crate) enum Snapshot<'s> {
    Registered(&'s SnapshotGuard<'s>),
    Unregistered(Seq),
}

impl Snapshot<'_> {
    fn seq(self) -> Seq {
        match self {
            Snapshot::Registered(guard) => guard.seq,
            Snapshot::Unregistered(seq) => seq,
        }
    }

    fn registered(self) -> Option<Seq> {
        match self {
            Snapshot::Registered(guard) => Some(guard.seq),
            Snapshot::Unregistered(_) => None,
        }
    }
}

impl<'s> From<&'s SnapshotGuard<'s>> for Snapshot<'s> {
    fn from(guard: &'s SnapshotGuard<'s>) -> Self {
        Snapshot::Registered(guard)
    }
}

/// A running transaction's snapshot, registered so conflict tables keep the
/// entries it may conflict with.
#[derive(Debug)]
pub(crate) struct SnapshotGuard<'c> {
    core: &'c Core,
    seq: Seq,
    started: Instant,
}

impl SnapshotGuard<'_> {
    /// The snapshot's sequence number.
    pub(crate) fn seq(&self) -> Seq {
        self.seq
    }

    /// True once the snapshot has run past [`MAX_SNAPSHOT_AGE`], or was
    /// ended early to keep the kept versions under [`MAX_SNAPSHOT_BYTES`]:
    /// its versions may be gone.
    pub(crate) fn expired(&self) -> bool {
        #[cfg(test)]
        let age = TEST_SNAPSHOT_AGE
            .with(std::cell::Cell::get)
            .min(MAX_SNAPSHOT_AGE);
        #[cfg(not(test))]
        let age = MAX_SNAPSHOT_AGE;
        self.seq < self.core.ended_below.load(Ordering::Acquire) || self.started.elapsed() >= age
    }
}

#[cfg(test)]
thread_local! {
    /// Tests only: the snapshot age limit for this thread's transactions,
    /// below the real one.
    pub(crate) static TEST_SNAPSHOT_AGE: std::cell::Cell<Duration> =
        const { std::cell::Cell::new(MAX_SNAPSHOT_AGE) };

    /// Tests only: the largest commit this thread's transactions may make,
    /// below the real one.
    pub(crate) static TEST_MAX_RECORD: std::cell::Cell<usize> =
        const { std::cell::Cell::new(MAX_RECORD) };
}

impl Drop for SnapshotGuard<'_> {
    fn drop(&mut self) {
        let mut snapshots = self
            .core
            .snapshots
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some((count, _)) = snapshots.get_mut(&self.seq) {
            *count -= 1;
            if *count == 0 {
                let _ = snapshots.remove(&self.seq);
                // The oldest snapshot ended, and commits landed while it
                // ran: versions may be kept for it alone. The next read or
                // commit boundary reclaims them (this guard has no engines).
                let was_oldest = snapshots.keys().next().is_none_or(|s| *s > self.seq);
                if was_oldest && self.core.order.visible() > self.seq {
                    self.core.reclaim_pending.store(true, Ordering::Release);
                }
            }
        }
    }
}

/// The collection an engine is always hosted for: the default realm or
/// space.
fn default_collection(engine: EngineId) -> u32 {
    if engine == EngineId::CONTENT {
        crate::core::catalog::DEFAULT_SPACE.id
    } else {
        crate::core::catalog::DEFAULT_REALM.id
    }
}
