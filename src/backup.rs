//! Backups and point-in-time restore.
//!
//! A backup directory holds a base, the database's files at one commit,
//! and an archive of the commit log from that commit on:
//!
//! ```text
//! <backup>/
//! ├─ BACKUP           the manifest
//! ├─ base/            the base: files as they were, each store as a dump
//! └─ log/             archived log records, from the base's commit on
//! ```
//!
//! The first backup into an empty directory copies the files checkpoints
//! write, then dumps every store as it was at one commit (the base) while
//! writes go on, then copies the log from its start: writes wait only for
//! a moment at the base and while the last records are added (D-219).
//! Every later backup into the same directory appends the log records
//! committed since, and copies the data key files again.
//! A restore rebuilds the stores from their dumps and writes the archived
//! records up to the chosen point as the new database's log; opening it
//! replays them. Revocations committed after the point (ended sessions,
//! sign-outs everywhere, blocking standings, password changes, revoked API
//! keys, erasures) are kept aside and applied again when the restored
//! database first opens, so a restore never brings back access that was
//! taken away.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use crate::{
    backup_record::{self as rec, PendingWriter, Record},
    core::{
        codec::{Reader, Writer},
        fs as nfs,
        log::{CommitLog, DumpLog},
        pipeline::{Core, Frozen},
        record::{self, Class, Seq},
    },
    engine::{BackupSink, Engine, Kept, Registry},
    error::{Error, Result},
    feed::Position,
};

const MANIFEST: &str = "BACKUP";
const MAGIC: &[u8; 8] = b"NXDBBKUP";
/// The manifest of a backup whose archive starts at its base.
const FORMAT: u16 = 1;
/// The manifest of a backup whose archive starts before its base (0.9.52):
/// it adds where the archive starts.
const FORMAT_FROM: u16 = 2;
/// The memory a first backup may keep, over every store, for the values
/// keys held at its base while writes change them; past it the stores are
/// copied again with writes held.
const DUMP_KEPT_BYTES: usize = 64 * 1024 * 1024;
/// Backups started in this process, for the tokens their dumps carry.
static TOKENS: AtomicU64 = AtomicU64::new(1);

#[cfg(test)]
thread_local! {
    /// Tests only: the dump's memory cap for backups on this thread.
    static TEST_CAP: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    /// Tests only: first backups on this thread hold writes for all of it.
    pub(crate) static TEST_FROZEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Tests only: called by backups on this thread after the last copy
    /// pass, just before writes are held for the log tail.
    static TEST_BEFORE_TAIL: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
    /// Tests only: called by first backups on this thread once they have
    /// looked for the sealed mark, before they copy it.
    static TEST_BEFORE_MARK: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
    /// Tests only: called by later backups on this thread at each step;
    /// an error ends the backup there, as a failed write would.
    static TEST_STEP: std::cell::RefCell<Option<StepHook>> =
        const { std::cell::RefCell::new(None) };
    /// Tests only: called by restores on this thread once they hold the
    /// backup directory's lock.
    static TEST_RESTORE_LOCKED: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
    /// Tests only: how long restores on this thread wait for the lock.
    static TEST_LOCK_WAIT: std::cell::Cell<Option<Duration>> = const { std::cell::Cell::new(None) };
}

/// Tests only: a hook on the steps of a later backup.
#[cfg(test)]
type StepHook = Box<dyn FnMut(Step) -> Result<()>>;

/// A step of a later backup, for tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) enum Step {
    /// Pass `n` read the last visible commit, before its key copy.
    BeforeKeys(usize),
    /// Pass `n` copied the key files, before its log append.
    AfterKeys(usize),
    /// Pass `n` appended and synced the log.
    AfterLog(usize),
    /// Writes are held; the key files are next.
    Frozen,
    /// Writes held, the key files copied; the log tail is next.
    FrozenKeys,
    /// The tail appended and synced; the manifest is next.
    BeforeManifest,
}

/// Tests only: run the step hook set for this thread, if any.
#[cfg_attr(not(test), allow(clippy::unnecessary_wraps))]
fn step(at: Step) -> Result<()> {
    let _ = at;
    #[cfg(test)]
    {
        let hook = TEST_STEP.with(std::cell::RefCell::take);
        if let Some(mut hook) = hook {
            let result = hook(at);
            TEST_STEP.with(|cell| *cell.borrow_mut() = Some(hook));
            return result;
        }
    }
    Ok(())
}

/// Tests only: run the hook set for this thread, if any.
fn before_tail() {
    #[cfg(test)]
    {
        let hook = TEST_BEFORE_TAIL.with(std::cell::RefCell::take);
        if let Some(mut hook) = hook {
            hook();
            TEST_BEFORE_TAIL.with(|cell| *cell.borrow_mut() = Some(hook));
        }
    }
}

/// Tests only: run the sealed-mark hook set for this thread, if any.
fn before_mark() {
    #[cfg(test)]
    {
        let hook = TEST_BEFORE_MARK.with(std::cell::RefCell::take);
        if let Some(mut hook) = hook {
            hook();
            TEST_BEFORE_MARK.with(|cell| *cell.borrow_mut() = Some(hook));
        }
    }
}

/// How long a restore or a check of a backup waits for a backup into the
/// same directory to finish before it refuses with [`Error::Locked`].
const READ_LOCK_WAIT: Duration = Duration::from_secs(30);

/// The lock on the backup directory `dir`, taken by a restore or a check
/// before it opens anything there. The archive and the dumps are opened
/// for writing (the open cuts an unfinished last record), so a reader
/// next to a backup that appends would cut the record the backup is
/// writing, and the backup would go on past the cut. Waits up to
/// [`READ_LOCK_WAIT`] for a backup that runs. The same lock as the
/// backup's: the system lets go of it when its process ends, however it
/// ends.
fn lock_to_read(dir: &Path) -> Result<nfs::DirLock> {
    // The lock file is opened for writing: never through a planted link.
    refuse_links(dir, nfs::LOCK_FILE)?;
    #[cfg(test)]
    let wait = TEST_LOCK_WAIT
        .with(std::cell::Cell::get)
        .unwrap_or(READ_LOCK_WAIT);
    #[cfg(not(test))]
    let wait = READ_LOCK_WAIT;
    let started = Instant::now();
    loop {
        match nfs::DirLock::acquire(dir) {
            Err(Error::Locked) if started.elapsed() < wait => {
                std::thread::sleep(Duration::from_millis(20));
            }
            other => return other,
        }
    }
}

/// Tests only: the hook a restore calls once it holds the lock.
fn restore_locked() {
    #[cfg(test)]
    {
        let hook = TEST_RESTORE_LOCKED.with(std::cell::RefCell::take);
        if let Some(mut hook) = hook {
            hook();
            TEST_RESTORE_LOCKED.with(|cell| *cell.borrow_mut() = Some(hook));
        }
    }
}

/// The archive's last record must be `last`, the commit the manifest is
/// about to claim: a missing tail fails the backup instead of leaving one
/// that holds less than it says. One record is read.
fn ends_at(archive: &CommitLog, last: Seq) -> Result<()> {
    match last_record(archive)? {
        Some((seq, _)) if seq == last => Ok(()),
        found => Err(Error::corrupt(
            "the backup log (it does not end at the backup's last commit)",
            found.map_or(0, |(seq, _)| seq),
        )),
    }
}

/// The most bytes per second a first backup writes its store dumps at
/// while writes go on (D-221). Written as fast as it can go, a dump of
/// several hundred MiB fills the operating system's cache, and its one
/// sync at the end then competes with every commit's log sync; paced,
/// most of it reaches the disk as it is written. A dump made with writes
/// held is never paced.
const DUMP_RATE: u64 = 128 * 1024 * 1024;

/// Measurements only: the rate store dumps made while writes go on are
/// written at, in bytes per second (0: as fast as they go).
#[cfg(test)]
pub(crate) static TEST_DUMP_RATE: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(DUMP_RATE);

/// Measurements only: the bytes every store dump wrote.
#[cfg(test)]
#[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
pub(crate) static TEST_DUMP_BYTES: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// The rate a store dump made while writes go on is written at, in bytes
/// per second, if paced.
fn dump_rate() -> Option<u64> {
    #[cfg(test)]
    let rate = TEST_DUMP_RATE.load(Ordering::Relaxed);
    #[cfg(not(test))]
    let rate = DUMP_RATE;
    (rate > 0).then_some(rate)
}

/// Keeps a stream of writes at or under a rate: after every MiB it sleeps
/// until the bytes written so far are due at that rate. It stops pacing
/// for good once the backup's stores keep more than half their cap: a
/// slower dump keeps more of what writes replace, and past the cap the
/// backup copies again with writes held, which costs far more than the
/// disk bandwidth pacing saves.
#[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
struct Pace {
    rate: Option<u64>,
    kept: Option<Arc<Kept>>,
    began: Instant,
    bytes: u64,
    unchecked: u64,
}

#[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
impl Pace {
    fn new(rate: Option<u64>, kept: Option<Arc<Kept>>) -> Self {
        Self {
            rate,
            kept,
            began: Instant::now(),
            bytes: 0,
            unchecked: 0,
        }
    }

    fn wrote(&mut self, n: u64) {
        self.bytes += n;
        self.unchecked += n;
        let Some(rate) = self.rate else { return };
        if self.unchecked < 1 << 20 {
            return;
        }
        self.unchecked = 0;
        if self.kept.as_ref().is_some_and(|kept| kept.past_half()) {
            self.rate = None;
            return;
        }
        let due = Duration::from_secs_f64(self.bytes as f64 / rate as f64);
        if let Some(ahead) = due.checked_sub(self.began.elapsed()) {
            span!("bk.dump.pace");
            std::thread::sleep(ahead);
        }
    }
}

/// The memory a first backup's dump may keep.
fn dump_cap() -> usize {
    #[cfg(test)]
    if let Some(cap) = TEST_CAP.with(std::cell::Cell::get) {
        return cap;
    }
    DUMP_KEPT_BYTES
}
const BASE: &str = "base";
const ARCHIVE: &str = "log";
/// Records of commits after a restore point that take access away, applied
/// again when the restored database opens.
pub(crate) const REAPPLY: &str = "reapply";
/// In `core/reapply`, once the pass that applied it has committed: the
/// folder is never read again, only removed.
const DONE: &str = "DONE";
/// `core/reapply` renamed once applied, so that a removal stopped part way
/// leaves nothing any version takes for removals waiting.
const REAPPLY_DONE: &str = "reapply.done";

/// Whether removals a restore kept aside wait in `dir`'s `core/reapply`:
/// the folder is there without its `DONE` mark. A failure to tell is an
/// error, never "none waiting": that answer lets auth calls through, a
/// backup be taken, or keys be kept. Each caller returns the error, or
/// treats it as removals waiting.
pub(crate) fn removals_waiting(dir: &Path) -> Result<bool> {
    #[cfg(test)]
    if PLANT_REAPPLY_ERROR
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_deref()
        == Some(dir)
    {
        return Err(Error::storage(
            "looking for the removals a restore kept aside",
            std::io::Error::other("planted"),
        ));
    }
    let folder = dir.join("core").join(REAPPLY);
    let look = io("looking for the removals a restore kept aside");
    Ok(folder.try_exists().map_err(&look)? && !folder.join(DONE).try_exists().map_err(&look)?)
}

/// Tests only: `removals_waiting` fails for this database directory.
#[cfg(test)]
pub(crate) static PLANT_REAPPLY_ERROR: std::sync::Mutex<Option<std::path::PathBuf>> =
    std::sync::Mutex::new(None);
/// What a manifest item is.
const ITEM_FILE: u8 = 1;
const ITEM_STORE: u8 = 2;
const ITEM_KEYS: u8 = 3;
/// Pairs written to a restored store per batch.
#[cfg(any(feature = "auth", feature = "content"))]
const RESTORE_BATCH: usize = 4096;

/// What [`Database::backup`](crate::Database::backup) did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupInfo {
    position: Position,
    base: Position,
    incremental: bool,
    holds_key: bool,
    held: Duration,
    steps: HoldSteps,
}

impl BackupInfo {
    /// The last commit the backup holds: a restore can reach it.
    #[must_use]
    pub const fn position(&self) -> Position {
        self.position
    }

    /// The commit of the backup's base: the earliest a restore can reach.
    #[must_use]
    pub const fn base(&self) -> Position {
        self.base
    }

    /// True when this call added to an existing backup.
    #[must_use]
    pub const fn incremental(&self) -> bool {
        self.incremental
    }

    /// True when the backup holds the database's root key, as it does for a
    /// database whose key lives in its own directory
    /// ([`Keys::in_directory`](crate::Keys::in_directory)): keep such a
    /// backup as safe as the key itself.
    #[must_use]
    pub const fn holds_key(&self) -> bool {
        self.holds_key
    }

    /// How long commits waited for the backup (0.9.52): while it fixed its
    /// base and while it added the last log records, or, for a backup that
    /// copied a store with writes held, while it did that.
    #[must_use]
    pub const fn held(&self) -> Duration {
        self.held
    }

    /// How [`held`](Self::held) divides between the backup's steps
    /// (0.9.54).
    #[must_use]
    pub const fn held_steps(&self) -> HoldSteps {
        self.steps
    }
}

/// How long commits waited for each step of a backup (0.9.54), from
/// [`BackupInfo::held_steps`]. A step the backup did not take is zero. The
/// steps add up to [`BackupInfo::held`] but for the moment writes take to
/// go on again.
///
/// The steps are for finding out where a backup's hold goes. How the hold
/// is split may change between versions: a step can be added or divided,
/// so read the ones you need by name and do not rely on their sum.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HoldSteps {
    base: Duration,
    freeze: Duration,
    in_flight: Duration,
    checks: Duration,
    log_tail: Duration,
    sync: Duration,
    keys: Duration,
    copy: Duration,
}

impl HoldSteps {
    /// A first backup fixing its base: the commits in flight finish and
    /// each store starts its copy.
    #[must_use]
    pub const fn base(&self) -> Duration {
        self.base
    }

    /// The commits in flight finishing before the last log records are
    /// added.
    #[must_use]
    pub const fn freeze(&self) -> Duration {
        self.freeze
    }

    /// Of [`base`](Self::base) and [`freeze`](Self::freeze), the wait for
    /// the commits sequenced before the hold to be synced and applied: the
    /// sync of a commit in flight, which takes as long with no backup
    /// running. New commits are held meanwhile.
    #[must_use]
    pub const fn in_flight(&self) -> Duration {
        self.in_flight
    }

    /// Checking that the key files, and for a first backup the seal, are
    /// as they were when the backup started.
    #[must_use]
    pub const fn checks(&self) -> Duration {
        self.checks
    }

    /// Adding the last log records to the backup's log.
    #[must_use]
    pub const fn log_tail(&self) -> Duration {
        self.log_tail
    }

    /// Syncing the backup's log.
    #[must_use]
    pub const fn sync(&self) -> Duration {
        self.sync
    }

    /// Copying the engines' key files, and the whole store of an engine
    /// created after the base.
    #[must_use]
    pub const fn keys(&self) -> Duration {
        self.keys
    }

    /// A first backup that copied every store with writes held: all of
    /// that copy. Zero for a backup that copied the stores while writes
    /// went on.
    #[must_use]
    pub const fn copy(&self) -> Duration {
        self.copy
    }
}

/// The time since the last lap, for [`HoldSteps`].
struct Lap(Instant);

impl Lap {
    fn take(&mut self) -> Duration {
        let now = Instant::now();
        let took = now - self.0;
        self.0 = now;
        took
    }
}

/// How far [`restore`] replays.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestorePoint {
    /// Every commit the backup holds.
    Latest,
    /// The commits made at or before this time: up to the last one before
    /// the first commit made after it.
    At(SystemTime),
    /// The commits up to and including this one.
    Position(Position),
}

/// The manifest.
struct Manifest {
    base: Seq,
    /// The archive's first record: the base, or before it when the stores
    /// were copied while writes went on.
    from: Seq,
    holds_key: bool,
    items: Vec<(u8, String)>,
}

impl Manifest {
    fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut w = Writer::new(&mut out);
        w.bytes(MAGIC);
        if self.from == self.base {
            w.u16(FORMAT);
            w.u64(self.base);
        } else {
            w.u16(FORMAT_FROM);
            w.u64(self.base);
            w.u64(self.from);
        }
        w.u8(u8::from(self.holds_key));
        w.u16(
            u16::try_from(self.items.len())
                .map_err(|_| Error::invalid("backup", "too many files"))?,
        );
        for (kind, path) in &self.items {
            w.u8(*kind);
            w.str16(path)?;
        }
        Ok(out)
    }

    fn decode(bytes: &[u8]) -> Result<Manifest> {
        let corrupt = || Error::corrupt("the backup manifest", 0);
        let mut r = Reader::new(bytes, "the backup manifest", 0);
        if r.fixed::<8>()? != *MAGIC {
            return Err(corrupt());
        }
        let format = r.u16()?;
        if format != FORMAT && format != FORMAT_FROM {
            return Err(corrupt());
        }
        let base = r.u64()?;
        let from = if format == FORMAT_FROM {
            r.u64()?
        } else {
            base
        };
        if from > base {
            return Err(corrupt());
        }
        let holds_key = r.u8()? == 1;
        let mut items = Vec::new();
        for _ in 0..r.u16()? {
            let kind = r.u8()?;
            if !matches!(kind, ITEM_FILE | ITEM_STORE | ITEM_KEYS) {
                return Err(corrupt());
            }
            let path = r.str16()?.to_owned();
            // A path stays inside the backup and the database, and names a
            // file on every system: no part that Windows reads as a device
            // or as another name.
            if path.is_empty()
                || path.split('/').any(|part| !portable_part(part))
                || path.contains('\\')
                || path.contains(':')
            {
                return Err(corrupt());
            }
            items.push((kind, path));
        }
        r.finish()?;
        Ok(Manifest {
            base,
            from,
            holds_key,
            items,
        })
    }

    fn read(dir: &Path) -> Result<Option<Manifest>> {
        match nfs::read_optional(&dir.join(MANIFEST))? {
            Some(bytes) => Manifest::decode(&bytes).map(Some),
            None => Ok(None),
        }
    }
}

/// Whether `part`, one part of a manifest path, names the same file on
/// every system: not empty, `.`, or `..`; not ending in a dot or a space,
/// which Windows drops (`keys.` and `keys` are one file there); and not a
/// name Windows reads as a device (`NUL`, `COM1`, ..., with any extension),
/// whose copy would be lost without an error.
fn portable_part(part: &str) -> bool {
    if part.is_empty() || part.ends_with('.') || part.ends_with(' ') {
        return false;
    }
    let stem = part
        .split('.')
        .next()
        .unwrap_or(part)
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    let numbered = |prefix: &str| {
        stem.strip_prefix(prefix).is_some_and(|n| {
            let mut chars = n.chars();
            matches!(
                (chars.next(), chars.next()),
                (Some('0'..='9' | '\u{b9}' | '\u{b2}' | '\u{b3}'), None)
            )
        })
    };
    let device = matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || numbered("COM")
        || numbered("LPT");
    !device
}

/// Refuse a link (or, on Windows, a junction) at `rel` under `root` or at
/// any directory on the way below `root`, and inside it when it is a
/// directory: a restore reads only files the backup itself holds, never one
/// a link planted in it points at. `root` itself may be a link.
fn refuse_links(root: &Path, rel: &str) -> Result<()> {
    let linked = || Error::invalid("backup", "holds a link");
    let mut at = root.to_path_buf();
    let check = |path: &Path| -> Result<bool> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => Err(linked()),
            Ok(meta) => Ok(meta.is_dir()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(Error::storage("reading a backed-up file", e)),
        }
    };
    for part in rel.split('/') {
        at.push(part);
        let _ = check(&at)?;
    }
    if check(&at)? {
        for entry in fs::read_dir(&at).map_err(io("listing a backed-up directory"))? {
            let entry = entry.map_err(io("listing a backed-up directory"))?;
            if entry
                .file_type()
                .map_err(io("listing a backed-up directory"))?
                .is_symlink()
            {
                return Err(linked());
            }
        }
    }
    Ok(())
}

/// The backed-up file `path`, or the copy a crash left under its `.next`
/// name alone (a rename over a file is two steps on FAT and exFAT; see
/// `write_atomic`), read where it is: a restore or a check writes nothing
/// in the backup directory.
fn settled(path: &Path) -> PathBuf {
    let next = nfs::next_of(path);
    if fs::symlink_metadata(path).is_err() && fs::symlink_metadata(&next).is_ok() {
        next
    } else {
        path.to_path_buf()
    }
}

/// `path` under `root`, `/`-separated.
fn relative(root: &Path, path: &Path) -> Result<String> {
    let rel = path
        .strip_prefix(root)
        .map_err(|_| Error::invalid("backup", "a file outside the database"))?;
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    Ok(parts.join("/"))
}

/// `rel` (`/`-separated) under `root`.
fn under(root: &Path, rel: &str) -> PathBuf {
    rel.split('/')
        .fold(root.to_path_buf(), |p, part| p.join(part))
}

fn io(what: &'static str) -> impl Fn(std::io::Error) -> Error {
    move |e| Error::storage(what, e)
}

/// Write `bytes` to `to` and sync it; through a temporary file and a
/// rename, so `to` is the old file or the new one. A file's digest is taken
/// from the same bytes, so the copy is what was digested even if the source
/// changes between two reads.
fn write_synced(to: &Path, bytes: &[u8]) -> Result<()> {
    put_synced(to, |tmp| fs::write(tmp, bytes))
}

fn put_synced(to: &Path, fill: impl FnOnce(&Path) -> std::io::Result<()>) -> Result<()> {
    span!("bk.copy_file");
    if let Some(parent) = to.parent() {
        fs::create_dir_all(parent).map_err(io("creating a backup directory"))?;
    }
    // A new name, taken with `create_new`: the copy goes through no file
    // or link that was there before.
    let tmp = nfs::temp_name(to).map_err(io("copying a file"))?;
    drop(nfs::create_new(&tmp).map_err(io("copying a file"))?);
    if let Err(e) = fill(&tmp) {
        let _ = fs::remove_file(&tmp);
        return Err(Error::storage("copying a file", e));
    }
    // Windows syncs only a handle open for writing.
    fs::OpenOptions::new()
        .write(true)
        .open(&tmp)
        .and_then(|f| f.sync_all())
        .map_err(io("syncing a copied file"))?;
    fs::rename(&tmp, to).map_err(io("renaming a copied file"))?;
    if let Some(parent) = to.parent() {
        nfs::sync_names(parent)?;
    }
    Ok(())
}

/// One key and value of a store dump, as a log record.
#[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
fn encode_pair(key: &[u8], value: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(8 + key.len() + value.len());
    let mut w = Writer::new(&mut out);
    w.bytes32(key)?;
    w.bytes32(value)?;
    Ok(out)
}

/// Writes the base of a first backup, or the key files of a later one.
pub(crate) struct Sink<'a> {
    root: &'a Path,
    base: PathBuf,
    items: Vec<(u8, String)>,
    /// A later backup: only key files are copied.
    keys_only: bool,
    /// The rate store dumps are written at: only while writes go on.
    rate: Option<u64>,
    /// What the dumps keep, while they are paced.
    kept: Option<Arc<Kept>>,
    /// Where a damaged slot of a key file is reported; none in the auth
    /// process, which keeps them in `damaged` for its reply.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    report: Option<Report<'a>>,
    #[cfg_attr(not(feature = "split-auth"), allow(dead_code))]
    damaged: DamagedSlots,
    /// Which copy of the key files this is.
    pub(crate) pass: crate::engine::KeysPass,
    /// For a later backup: whether the database was sealed when it began.
    #[cfg_attr(not(feature = "auth"), allow(dead_code))]
    pub(crate) began_sealed: Option<bool>,
    /// Where a key file's new digest goes before the file is rewritten,
    /// under a backup's record (0.9.57).
    pub(crate) pending: Option<PendingWriter>,
    /// The digest of each file and store dump, as written.
    pub(crate) dumps: Vec<(String, [u8; 32])>,
}

impl Sink<'_> {
    /// Keep the digest of what was just written at `rel`.
    fn written(&mut self, rel: &str, digest: [u8; 32]) {
        self.dumps.retain(|(r, _)| r != rel);
        self.dumps.push((rel.to_owned(), digest));
    }
}

/// Damaged key file slots a backup found: the file, the slot, and whether
/// the copy kept its earlier bytes.
pub(crate) type DamagedSlots = Vec<(PathBuf, u32, bool)>;

/// Where a backup reports what it found, as storage events.
pub(crate) type Report<'a> = &'a dyn Fn(&crate::observe::StorageEvent);

#[cfg(feature = "split-auth")]
impl<'a> Sink<'a> {
    /// A sink for the auth process, which writes its engines' files into
    /// the backup the application takes.
    pub(crate) fn new(root: &'a Path, base: PathBuf, keys_only: bool) -> Self {
        Sink {
            root,
            base,
            items: Vec::new(),
            keys_only,
            rate: None,
            kept: None,
            report: None,
            damaged: Vec::new(),
            pass: crate::engine::KeysPass::Last,
            began_sealed: None,
            pending: None,
            dumps: Vec::new(),
        }
    }

    /// What it wrote, for the application's manifest, and the damaged
    /// slots it found.
    pub(crate) fn into_items(self) -> (Vec<(u8, String)>, DamagedSlots) {
        (self.items, self.damaged)
    }
}

impl BackupSink for Sink<'_> {
    fn target(&self) -> (&Path, &Path, bool) {
        (self.root, &self.base, self.keys_only)
    }

    fn backed_up(&self, path: &Path) -> Result<Option<Vec<u8>>> {
        // As `keys` reads it: a copy under its `.next` name alone counts.
        // Read only: the check before a later backup writes nothing, so
        // the `.next` copy keeps its name until the key copy renames it.
        let at = under(&self.base, &relative(self.root, path)?);
        let read = |p: &Path| match fs::read(p) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::storage("reading a backup file", e)),
        };
        match read(&at)? {
            Some(bytes) => Ok(Some(bytes)),
            None => read(&nfs::next_of(&at)),
        }
    }

    fn keys_pass(&self) -> crate::engine::KeysPass {
        self.pass
    }

    fn began_sealed(&self) -> Option<bool> {
        self.began_sealed
    }

    fn pending_pass(&self) -> Option<(u64, Seq, Seq)> {
        self.pending.as_ref().map(|p| (p.pass, p.base, p.from))
    }

    fn slot_damaged(&mut self, path: &Path, slot: u32, kept: bool) {
        // Each pass of a later backup finds it again: told once.
        if self
            .damaged
            .iter()
            .any(|(p, n, _)| p.as_path() == path && *n == slot)
        {
            return;
        }
        self.damaged.push((path.to_path_buf(), slot, kept));
        if let Some(report) = self.report {
            report(&crate::observe::StorageEvent::DataKeySlotDamaged {
                file: path.to_path_buf(),
                slot,
                kept,
            });
        }
    }

    fn merge(&mut self, items: Vec<(u8, String)>) -> Result<()> {
        for (kind, rel) in items {
            if !matches!(kind, ITEM_FILE | ITEM_STORE | ITEM_KEYS) {
                return Err(Error::corrupt("a backup item from the auth process", 0));
            }
            if !self.items.iter().any(|(_, r)| *r == rel) {
                self.items.push((kind, rel));
            }
        }
        Ok(())
    }

    fn file(&mut self, path: &Path) -> Result<()> {
        if self.keys_only || !path.exists() {
            return Ok(());
        }
        let rel = relative(self.root, path)?;
        let mark = rel.starts_with("auth/sealed");
        if mark {
            before_mark();
        }
        // Digested as written: the record vouches for these bytes, not for
        // whatever the backup directory holds when it is written.
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            // An unseal removes the sealed mark, and a seal renames the
            // copy it writes first, and neither waits for a backup: a mark
            // gone since it was found is the seal's turn, which ends the
            // backup as its later look at the turn would.
            Err(e) if mark && e.kind() == std::io::ErrorKind::NotFound => {
                return Err(sealed_changed());
            }
            Err(e) => return Err(io("reading a file to back up")(e)),
        };
        write_synced(&under(&self.base, &rel), &bytes)?;
        self.written(&rel, rec::file_digest(&bytes));
        if !self.items.iter().any(|(_, r)| *r == rel) {
            self.items.push((ITEM_FILE, rel));
        }
        Ok(())
    }

    fn keys(&mut self, path: &Path, read: crate::engine::KeysRead<'_>) -> Result<()> {
        if !path.exists() {
            return Ok(());
        }
        let rel = relative(self.root, path)?;
        let to = under(&self.base, &rel);
        // Through `read_optional`: a copy a crash left under its `.next`
        // name alone on FAT or exFAT is the copy.
        let old = nfs::read_optional(&to)?;
        let (bytes, damaged) = read(old.as_deref())?;
        for (slot, kept) in damaged {
            self.slot_damaged(path, slot, kept);
        }
        // Written only when it changed: each pass of a later backup copies
        // the file before the part of the log it covers.
        if old.as_deref() != Some(bytes.as_slice()) {
            // Under a record: the new digest first, so a stop here leaves
            // a copy the record or this pass vouches for.
            if let Some(pending) = &self.pending {
                pending.add(&rel, rec::file_digest(&bytes))?;
            }
            if let Some(parent) = to.parent() {
                fs::create_dir_all(parent).map_err(io("creating a backup directory"))?;
            }
            nfs::write_atomic(&to, &bytes)?;
        }
        self.written(&rel, rec::file_digest(&bytes));
        if !self.items.iter().any(|(_, r)| *r == rel) {
            self.items.push((ITEM_KEYS, rel));
        }
        Ok(())
    }

    fn store(
        &mut self,
        dir: &Path,
        pairs: &mut dyn Iterator<Item = (Vec<u8>, Vec<u8>)>,
    ) -> Result<()> {
        if self.keys_only {
            return Ok(());
        }
        let rel = relative(self.root, dir)?;
        let dump = CommitLog::open(&under(&self.base, &format!("{rel}.dump")))?;
        let mut digest = rec::DumpDigest::new();
        {
            span!("bk.dump.write");
            let mut pace = Pace::new(self.rate, self.kept.clone());
            for (key, value) in pairs {
                let pair = encode_pair(&key, &value)?;
                dump.append(&pair)?;
                digest.add(&pair);
                pace.wrote(pair.len() as u64);
            }
            #[cfg(test)]
            let _ = TEST_DUMP_BYTES.fetch_add(pace.bytes, Ordering::Relaxed);
        }
        {
            span!("bk.dump.sync");
            dump.sync()?;
        }
        self.written(&rel, digest.finish());
        self.items.push((ITEM_STORE, rel));
        Ok(())
    }
}

/// The sequence number of a log record (it follows the two-byte format).
/// At the first open of a database restored to the latest point its
/// backup's record covers: the log in `log_dir` holds the records the
/// restore wrote, which end at the record's end and give its chain digest
/// (checked under the key with `restored`). A log changed since (a record
/// emptied, one added) is refused. A log that ends before the record's end
/// is a restore to an earlier point, whose records the record does not
/// cover one by one: not checked here.
pub(crate) fn check_restored_log(restored: &rec::Restored, log_dir: &Path) -> Result<()> {
    let log = CommitLog::open(log_dir)?;
    let mut chain = [0u8; 32];
    let mut last = None;
    log.replay(|at, bytes| {
        last = Some(seq_of(bytes, at)?);
        chain = rec::chain(&chain, bytes);
        Ok(())
    })?;
    let changed = || {
        Error::corrupt(
            "the restored database's log (not the one its backup's record names)",
            last.unwrap_or(0),
        )
    };
    match last {
        Some(last) if last > restored.end => Err(changed()),
        Some(last) if last == restored.end && chain != restored.chain => Err(changed()),
        _ => Ok(()),
    }
}

fn seq_of(bytes: &[u8], at: u64) -> Result<Seq> {
    bytes
        .get(2..10)
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map(u64::from_le_bytes)
        .ok_or(Error::corrupt("a log record", at))
}

/// The last record of `log`: its sequence number and bytes. Reads that one
/// record; opening the log checked every record before it.
fn last_record(log: &CommitLog) -> Result<Option<(Seq, Vec<u8>)>> {
    match log.last()? {
        Some((at, bytes)) => Ok(Some((seq_of(&bytes, at)?, bytes))),
        None => Ok(None),
    }
}

/// Back up the database (its directory `root`) into `to`; see
/// [`Database::backup`](crate::Database::backup).
///
/// A later backup copies the key files before each part of the log they
/// cover, so whatever the directory holds after a crash, a full disk, or a
/// seal, it holds the keys of: each pass reads the last visible commit
/// `P`, copies the key files (written only when they changed), then
/// appends the log up to `P`. A slot is synced before its account's commit
/// and `P` is read before the file, so every commit up to `P` has its slot
/// in the copy. A key file the manifest does not name yet (a new realm's)
/// is named before the log that needs it is appended, since a restore
/// copies only what the manifest names. The last pass runs with writes
/// held. No seal lock is held:
/// a seal or unseal while it runs ends it with `Invalid` at its next step,
/// and the directory restores whole to its last finished pass.
pub(crate) fn backup(
    core: &Core,
    engines: &dyn Registry,
    root: &Path,
    to: &Path,
    report: Report<'_>,
) -> Result<BackupInfo> {
    // One backup at a time into a directory, from any process: the archive
    // is opened before writes wait, and two handles on it would interleave.
    nfs::create_dir(to)?;
    let _lock = nfs::DirLock::acquire(to)?;
    let existing = Manifest::read(to)?;
    if existing.is_none() && holds_more_than_its_lock(to)? {
        return Err(Error::invalid(
            "backup directory",
            "not empty and not a backup",
        ));
    }
    let key_check = root.join("auth").join(crate::core::keys::CHECK_FILE);
    // The key of the backup's record: none in a build that keeps no state
    // record (no engine holds a key).
    let record_key = core.state_record().map(|r| r.backup_key());
    let Some(manifest) = existing else {
        let result = first_backup(core, engines, root, to, &key_check, report);
        if result.is_err() {
            remove_first_backup(to);
        }
        return result;
    };
    // A seal or an unseal from here on ends the backup at its next step.
    let turn = engines.seal_turn();
    let was_sealed = sealed_mark(root).is_some();
    let moved = || engines.seal_turn() != turn || sealed_mark(root).is_some() != was_sealed;
    // Before anything is read from or appended to the archive: each engine
    // refuses now what its key copy would refuse, so a refused backup
    // leaves the directory as it was.
    let sealed = sealed_base(&manifest.items);
    let head = (manifest.base, manifest.from, manifest.holds_key);
    // A backup of another database (or from before a re-key) is refused
    // as before, ahead of its record, which this database's key does not
    // check.
    same_keys(to, &key_check)?;
    // Under the backup's record, before anything is written: the record,
    // the manifest, and every file the manifest names are ones a pass of
    // this database wrote.
    let mut prior = match &record_key {
        Some(key) => Some(start_pass(to, key)?),
        None => None,
    };
    let mut sink = Sink {
        root,
        base: to.join(BASE),
        items: manifest.items,
        keys_only: true,
        rate: None,
        kept: None,
        report: Some(report),
        damaged: Vec::new(),
        pass: crate::engine::KeysPass::Scan,
        began_sealed: Some(was_sealed),
        pending: None,
        dumps: Vec::new(),
    };
    let mut failed = None;
    engines.each(&mut |engine| {
        if failed.is_none() {
            failed = engine.backup_check(&sink).err();
        }
    });
    if let Some(err) = failed {
        return Err(err);
    }
    // The archive is opened before writes wait (the open reads and checks
    // every record, flushes what it cannot vouch for, and leaves the names
    // of its directories to the first sync), and its last record read.
    // Nothing else writes to the archive while the lock is held.
    let archive = CommitLog::open(&to.join(ARCHIVE))?;
    let (seq, bytes) = last_record(&archive)?.ok_or_else(|| Error::corrupt("the backup log", 0))?;
    if let (Some(prior), Some(key)) = (&prior, &record_key) {
        // Records past the record's end: a pass that stopped, or one by a
        // version before 0.9.57. Taken only as the live log's own.
        match seq.cmp(&prior.end) {
            std::cmp::Ordering::Greater => past_end_is_live(core, &archive, prior)?,
            std::cmp::Ordering::Less => {
                return Err(Error::corrupt(
                    "the backup log (shorter than its record)",
                    seq,
                ));
            }
            std::cmp::Ordering::Equal => {}
        }
        sink.pending = Some(PendingWriter {
            dir: to.to_path_buf(),
            key: key.clone(),
            base: manifest.base,
            from: manifest.from,
            pass: prior.pass + 1,
        });
    }
    // Keep the log from the archive's last record on: a checkpoint during
    // the passes below cannot cut what the backup continues from. Taken
    // with checkpoints held off; a log already past it fails below.
    let _pin = {
        let _checkpoints = core.hold_checkpoints();
        core.pin_log(seq)
    };
    let mut tail = Tail {
        seq,
        bytes,
        at: None,
    };
    // Before any key file is written: the live log still holds the
    // archive's last record, the same bytes (this database's backup, and
    // nothing missing between), and a base taken sealed has no auth
    // commit after it yet. Appends nothing.
    let durable = core.visible();
    same_keys(to, &key_check)?;
    check_durable(core, &mut tail, durable, sealed)?;
    // The items the manifest on disk names.
    let mut named = sink.items.len();
    for (n, pass) in [
        crate::engine::KeysPass::Scan,
        crate::engine::KeysPass::Again,
        crate::engine::KeysPass::Again,
    ]
    .into_iter()
    .enumerate()
    {
        // Read before the key files: every commit up to it has its slot
        // in their copy.
        let durable = core.visible();
        step(Step::BeforeKeys(n))?;
        // Read after `durable`: a re-key writes the new key check before
        // anything commits under the new keys, so while it still matches,
        // every commit up to `durable` is under this backup's.
        same_keys(to, &key_check)?;
        sink.pass = pass;
        copy_keys(engines, &mut sink)?;
        if moved() {
            return Err(sealed_changed());
        }
        name_new_keys(to, head, &sink.items, &mut named, sink.pending.as_ref())?;
        // A stop here leaves key files ahead of the log: they cover it.
        crash_point!();
        step(Step::AfterKeys(n))?;
        copy_durable(core, &archive, &mut tail, durable, sealed)?;
        archive.sync()?;
        // Under a record: one for what this pass copied, so a backup that
        // stops later restores to here. Cost: a small write and sync, and
        // a read of the key files and of the records just copied.
        if let (Some(prior), Some(key), Some(pending)) =
            (prior.as_mut(), &record_key, sink.pending.as_mut())
        {
            record_pass(
                to,
                key,
                prior,
                head,
                (&sink.items, &sink.dumps),
                &archive,
                pending,
            )?;
        }
        crash_point!();
        step(Step::AfterLog(n))?;
    }
    before_tail();
    let held = Instant::now();
    let mut lap = Lap(held);
    let mut steps = HoldSteps::default();
    let frozen = core.freeze()?;
    steps.freeze = lap.take();
    steps.in_flight = frozen.in_flight();
    let last = frozen.last();
    step(Step::Frozen)?;
    same_keys(to, &key_check)?;
    if moved() {
        return Err(sealed_changed());
    }
    steps.checks = lap.take();
    // Every erasure up to `last` has cleared its slot (a commit is visible
    // once applied, and the freeze waits for that): the copy holds no key
    // of an account erased in the log it covers.
    sink.pass = crate::engine::KeysPass::Last;
    copy_keys(engines, &mut sink)?;
    // A realm made since the last pass: named before the tail that holds
    // it, with writes held. Cost: one manifest write and sync, only then.
    name_new_keys(to, head, &sink.items, &mut named, sink.pending.as_ref())?;
    steps.keys = lap.take();
    crash_point!();
    step(Step::FrozenKeys)?;
    // The live log must still hold the archive's last record, the same
    // bytes, so nothing between them is missing. Only the commits made
    // since it was copied are left to append.
    append_tail(&frozen, &archive, &tail, sealed)?;
    steps.log_tail = lap.take();
    archive.sync()?;
    steps.sync = lap.take();
    step(Step::BeforeManifest)?;
    let next = Manifest {
        base: manifest.base,
        from: manifest.from,
        holds_key: manifest.holds_key,
        items: sink.items,
    };
    drop(frozen);
    let held = held.elapsed();
    // Only this backup writes the archive (it holds the directory's
    // lock), so its end is checked after writes go on again.
    ends_at(&archive, last.max(tail.seq))?;
    match (prior.as_mut(), &record_key, sink.pending.as_mut()) {
        (Some(prior), Some(key), Some(pending)) => {
            record_pass(
                to,
                key,
                prior,
                head,
                (&next.items, &sink.dumps),
                &archive,
                pending,
            )?;
        }
        _ => nfs::write_atomic(&to.join(MANIFEST), &next.encode()?)?,
    }
    Ok(BackupInfo {
        position: Position(last.max(tail.seq)),
        base: Position(manifest.base),
        incremental: true,
        holds_key: manifest.holds_key,
        held,
        steps,
    })
}

/// Write the manifest with `items` when a key copy added one the manifest
/// on disk does not name (`named` counts those): a restore copies only
/// what the manifest names, so the key file of a realm made since the
/// directory's last finished backup is named before the log that needs it
/// is appended. The base and the archive's start stay as they were.
fn name_new_keys(
    to: &Path,
    head: (Seq, Seq, bool),
    items: &[(u8, String)],
    named: &mut usize,
    pending: Option<&PendingWriter>,
) -> Result<()> {
    if items.len() == *named {
        return Ok(());
    }
    let (base, from, holds_key) = head;
    let now = Manifest {
        base,
        from,
        holds_key,
        items: items.to_vec(),
    };
    let bytes = now.encode()?;
    if let Some(pending) = pending {
        pending.add(rec::MANIFEST_ITEM, rec::file_digest(&bytes))?;
    }
    nfs::write_atomic(&to.join(MANIFEST), &bytes)?;
    *named = items.len();
    Ok(())
}

/// What a restore names when the backup's copy of `rel` is not the one its
/// record names: the file, and the way to restore the rest.
fn changed_file(rel: &str) -> &'static str {
    let name = rel.rsplit(['/', '\\']).next().unwrap_or(rel);
    match name {
        "account-keys" => {
            "the backup's copy of an account-keys file (not the one its record names: \
             one flipped bit is enough; restore_unauthenticated restores the rest, from a \
             copy you trust)"
        }
        crate::core::keys::KEY_FILE => {
            "the backup's copy of a keys file (not the one its record names; \
             restore_unauthenticated restores the rest, from a copy you trust)"
        }
        crate::core::keys::CHECK_FILE => {
            "the backup's copy of a key.check file (not the one its record names; \
             restore_unauthenticated restores the rest, from a copy you trust)"
        }
        crate::core::keys::RING_FILE => {
            "the backup's copy of a keyring file (not the one its record names; \
             restore_unauthenticated restores the rest, from a copy you trust)"
        }
        crate::core::keys::ID_FILE => {
            "the backup's copy of the database id (not the one its record names; \
             restore_unauthenticated restores the rest, from a copy you trust)"
        }
        _ => {
            "a backup file (not the one its record names; restore_unauthenticated \
             restores the rest, from a copy you trust)"
        }
    }
}

/// Before a later pass under a backup's record writes anything: the record
/// and the pending digests of the next pass pass their MACs, and the
/// manifest and every file it names (but the dumps, which no pass
/// rewrites) equal the record or a pending digest. A backup without a
/// record was started before 0.9.57; one whose files differ was extended
/// by a version before 0.9.57 (or changed without the key).
fn start_pass(to: &Path, key: &[u8; 32]) -> Result<Record> {
    let (record, bytes) = Record::read(to)?.ok_or(Error::BackupBeforeAuthentication)?;
    Record::check(&bytes, key)?;
    let (pending, _) = rec::read_pending(to)?;
    rec::check_pending(key, &record, &pending)?;
    let extended = || Error::BackupExtendedByOlderVersion {
        position: Position(record.end),
    };
    let manifest = nfs::read_optional(&to.join(MANIFEST))?.ok_or_else(extended)?;
    if !rec::accepts(
        &record,
        &pending,
        rec::MANIFEST_ITEM,
        &rec::file_digest(&manifest),
    ) {
        return Err(extended());
    }
    let manifest = Manifest::decode(&manifest)?;
    if manifest.base != record.base || manifest.from != record.from {
        return Err(extended());
    }
    let base = to.join(BASE);
    for (kind, rel) in &manifest.items {
        if *kind == ITEM_STORE {
            if record.digest_of(rel).is_none() {
                return Err(extended());
            }
            continue;
        }
        let bytes = nfs::read_optional(&under(&base, rel))?.ok_or_else(extended)?;
        if !rec::accepts(&record, &pending, rel, &rec::file_digest(&bytes)) {
            return Err(extended());
        }
    }
    Ok(record)
}

/// The backup log's records past the end `record` covers, each equal to
/// the live log's record of the same number: copied from this database by
/// a pass that stopped, or by a version before 0.9.57. Cost: a read of
/// those records and of the live log up to them, only when there are any.
fn past_end_is_live(core: &Core, archive: &CommitLog, record: &Record) -> Result<()> {
    let extended = || Error::BackupExtendedByOlderVersion {
        position: Position(record.end),
    };
    let mut past: Vec<[u8; 32]> = Vec::new();
    let mut next = record.end + 1;
    archive.replay_from(record.end_at, |at, bytes| {
        let seq = seq_of(bytes, at)?;
        if seq <= record.end {
            return Ok(());
        }
        if seq != next {
            return Err(Error::corrupt("the backup log sequence", seq));
        }
        past.push(rec::file_digest(bytes));
        next += 1;
        Ok(())
    })?;
    let mut matched = 0usize;
    let mut differs = false;
    let mut stopped = false;
    let read = core.records(|at, bytes| {
        let seq = seq_of(bytes, at)?;
        if seq > record.end {
            match usize::try_from(seq - record.end - 1)
                .ok()
                .and_then(|i| past.get(i))
            {
                Some(digest) if *digest == rec::file_digest(bytes) => matched += 1,
                Some(_) => {
                    differs = true;
                    return Err(extended());
                }
                None => {
                    stopped = true;
                    return Err(Error::invalid("backup", "stop"));
                }
            }
        }
        Ok(())
    });
    if differs {
        return Err(extended());
    }
    // The live log not read to its end, for any other reason than having
    // seen enough, answers for itself.
    if !stopped {
        read?;
    }
    if matched != past.len() {
        return Err(extended());
    }
    Ok(())
}

/// Under a record, after a pass of a later backup synced its log: the
/// manifest with `items` (under a pending digest when it changes), then a
/// record for all of it, then the pending digests go and the next ones
/// are for the pass after.
// The items and the digests written for them go together.
#[allow(clippy::type_complexity)]
fn record_pass(
    to: &Path,
    key: &[u8; 32],
    prior: &mut Record,
    head: (Seq, Seq, bool),
    (items, written): (&[(u8, String)], &[(String, [u8; 32])]),
    archive: &CommitLog,
    pending: &mut PendingWriter,
) -> Result<()> {
    let (base, from, holds_key) = head;
    let manifest = Manifest {
        base,
        from,
        holds_key,
        items: items.to_vec(),
    };
    let bytes = manifest.encode()?;
    if nfs::read_optional(&to.join(MANIFEST))?.as_deref() != Some(bytes.as_slice()) {
        pending.add(rec::MANIFEST_ITEM, rec::file_digest(&bytes))?;
        nfs::write_atomic(&to.join(MANIFEST), &bytes)?;
    }
    *prior = finish_record(to, key, Some(prior), &manifest, &bytes, archive, written)?;
    pending.pass = prior.pass + 1;
    rec::clear_pending(to)
}

/// Write the backup's record for the pass that just finished: the digest
/// of the manifest's bytes, of every file it names as this process wrote
/// it, or else as the backup holds it (a dump: as written, or as the
/// record before had it), and the chain
/// over the backup log from the record before (or its start) to its end.
/// Cost: a read of the small files and of the log records this pass
/// added; for a dump written by the auth process of split auth, a read of
/// the dump.
fn finish_record(
    to: &Path,
    key: &[u8; 32],
    prior: Option<&Record>,
    manifest: &Manifest,
    manifest_bytes: &[u8],
    archive: &CommitLog,
    dumps: &[(String, [u8; 32])],
) -> Result<Record> {
    let base = to.join(BASE);
    let mut items = Vec::with_capacity(manifest.items.len());
    for (kind, rel) in &manifest.items {
        let written = dumps.iter().find(|(r, _)| r == rel).map(|(_, d)| *d);
        let digest = if let (Some(digest), false) = (written, *kind == ITEM_STORE) {
            digest
        } else if *kind == ITEM_STORE {
            match written.or_else(|| prior.and_then(|p| p.digest_of(rel))) {
                Some(digest) => digest,
                None => {
                    let dump =
                        DumpLog::open(&under(&base, &format!("{rel}.dump")), dump_name(rel))?;
                    let mut digest = rec::DumpDigest::new();
                    dump.replay(|_, bytes| {
                        digest.add(bytes);
                        Ok(())
                    })?;
                    digest.finish()
                }
            }
        } else {
            let bytes = nfs::read_optional(&under(&base, rel))?
                .ok_or_else(|| Error::corrupt("a backup file (missing)", 0))?;
            rec::file_digest(&bytes)
        };
        items.push((*kind, rel.clone(), digest));
    }
    let (mut end, mut end_at, mut chain) =
        prior.map_or((0, 0, [0; 32]), |p| (p.end, p.end_at, p.chain));
    let mut started = prior.is_some();
    let mut step = |at: u64, bytes: &[u8]| -> Result<()> {
        let seq = seq_of(bytes, at)?;
        if started && seq <= end {
            return Ok(());
        }
        let expected = if started { end + 1 } else { manifest.from };
        if seq != expected {
            return Err(Error::corrupt("the backup log sequence", seq));
        }
        started = true;
        chain = rec::chain(&chain, bytes);
        end = seq;
        end_at = at;
        Ok(())
    };
    match prior {
        Some(p) => archive.replay_from(p.end_at, &mut step)?,
        None => archive.replay(&mut step)?,
    }
    let record = Record {
        pass: prior.map_or(1, |p| p.pass + 1),
        base: manifest.base,
        from: manifest.from,
        manifest: rec::file_digest(manifest_bytes),
        end,
        end_at,
        chain,
        items,
    };
    record.write(to, key)?;
    Ok(record)
}

/// Copy every engine's key files into the backup.
fn copy_keys(engines: &dyn Registry, sink: &mut Sink<'_>) -> Result<()> {
    let mut failed = None;
    engines.each(&mut |engine| {
        if failed.is_none() {
            failed = engine.backup(sink).err();
        }
    });
    failed.map_or(Ok(()), Err)
}

/// Append to `archive` the records of the frozen log after the archive's
/// last one (`tail`), which the log must still hold with the same bytes.
fn append_tail(
    frozen: &Frozen<'_>,
    archive: &CommitLog,
    tail: &Tail,
    sealed_base: bool,
) -> Result<()> {
    let mut found = false;
    let mut refused = false;
    let mut scan = |at, record: &[u8]| {
        let seq = seq_of(record, at)?;
        if seq == tail.seq {
            if record != tail.bytes.as_slice() {
                return Err(another_database());
            }
            found = true;
        } else if seq > tail.seq && found {
            if sealed_base && touches_auth(record, at)? {
                refused = true;
                return Err(sealed_base_moved_on());
            }
            archive.append(record)?;
        }
        Ok(())
    };
    let read = match tail.at {
        Some(at) => frozen.records_from(at, &mut scan),
        None => frozen.records(&mut scan),
    };
    if refused {
        return Err(sealed_base_moved_on());
    }
    read?;
    if !found {
        return Err(moved_past());
    }
    Ok(())
}

/// An engine's address, to know it again within one backup: engines stay
/// where they are while the database is open.
fn identity(engine: &dyn Engine) -> usize {
    std::ptr::from_ref(engine).cast::<()>() as usize
}

/// Ends the dumps of a backup when dropped, on every path out.
struct EndDumps<'a> {
    engines: &'a dyn Registry,
    token: u64,
}

impl Drop for EndDumps<'_> {
    fn drop(&mut self) {
        let token = self.token;
        self.engines.each(&mut |engine| engine.end_dump(token));
    }
}

/// The first backup into an empty directory, with writes held only for a
/// moment at the base and while the last log records are added:
///
/// 1. With checkpoints held off (commits go on), copy the files checkpoints
///    write (the catalog, the session checkpoints, the audit chains, the
///    key ring and check) and pin the log at its first record, so no
///    checkpoint cuts what the backup still copies.
/// 2. Freeze writes, take the last commit as the base, and start a dump of
///    every store in this process (see `engine::kept`); writes go on.
/// 3. Dump each store as it was at the base.
/// 4. Copy the log from its first record to the last durable commit.
/// 5. Freeze writes, append the records since, copy the data key files,
///    and copy whole, with a checkpoint, any engine whose stores could not
///    be dumped while writes went on (one in another process). The base is
///    then the last commit.
///
/// What it leaves is what a crash would: checkpoint files from one
/// checkpoint, each store as it was at one commit with its own marks, and
/// the log from below every mark; the open replays each engine from its
/// own mark. A restore can reach the base or any commit after it.
fn first_backup(
    core: &Core,
    engines: &dyn Registry,
    root: &Path,
    to: &Path,
    key_check: &Path,
    report: Report<'_>,
) -> Result<BackupInfo> {
    #[cfg(test)]
    if TEST_FROZEN.with(std::cell::Cell::get) {
        return frozen_first(core, engines, root, to, key_check, report);
    }
    let token = TOKENS.fetch_add(1, Ordering::Relaxed);
    let kept = Kept::new(dump_cap());
    let mut sink = Sink {
        root,
        base: to.join(BASE),
        items: Vec::new(),
        keys_only: false,
        rate: None,
        kept: None,
        report: Some(report),
        damaged: Vec::new(),
        pass: crate::engine::KeysPass::Last,
        began_sealed: None,
        pending: None,
        dumps: Vec::new(),
    };
    let key = root.join("auth").join(crate::core::keys::KEY_FILE);
    let holds_key = key.exists();
    // 1. The files checkpoints write, and the log pinned at its start.
    let turn = engines.seal_turn();
    let sealed = sealed_mark(root);
    let (from, pin) = {
        span!("bk.1.files");
        let _checkpoints = core.hold_checkpoints();
        let from = core
            .log_start()?
            .ok_or_else(|| Error::corrupt("the commit log (empty)", 0))?;
        let pin = core.pin_log(from);
        // Sealed, the session checkpoint copied below is older than the
        // log's start (checkpoints cut the log past it, since no session
        // changes while sealed). The mark goes with it, so the restored
        // database opens sealed and starts sessions from its store's mark.
        if let Some(mark) = &sealed {
            sink.file(mark)?;
        }
        sink.file(&root.join("core").join(crate::core::catalog::CHECKPOINT))?;
        sink.file(key_check)?;
        sink.file(&root.join("auth").join(crate::core::keys::RING_FILE))?;
        // The database id, which the state record and the stores' state bind.
        sink.file(&root.join("auth").join(crate::core::keys::ID_FILE))?;
        if engines.copies_root_key() {
            sink.file(&key)?;
        }
        let mut failed = None;
        engines.each(&mut |engine| {
            if failed.is_none() && engine.dumps_live() {
                failed = engine.backup_files(&mut sink).err();
            }
        });
        if let Some(err) = failed {
            return Err(err);
        }
        (from, pin)
    };
    crash_point!();
    // 2. The base.
    let mut whole: Vec<usize> = Vec::new();
    let (base, mut held, in_flight) = {
        span!("bk.2.base");
        let started = Instant::now();
        let frozen = core.freeze()?;
        engines.each(&mut |engine| {
            if !(engine.dumps_live() && engine.begin_dump(token, &kept)) {
                whole.push(identity(engine));
            }
        });
        let base = frozen.last();
        let in_flight = frozen.in_flight();
        drop(frozen);
        (base, started.elapsed(), in_flight)
    };
    let mut steps = HoldSteps {
        base: held,
        in_flight,
        ..HoldSteps::default()
    };
    let dumps = EndDumps { engines, token };
    crash_point!();
    // 3. Each store as at the base, while writes go on.
    let mut failed = None;
    engines.each(&mut |engine| {
        if failed.is_none() {
            span!("bk.3.stores");
            sink.rate = dump_rate();
            sink.kept = Some(Arc::clone(&kept));
            failed = engine.backup_stores(token, &mut sink).err();
            sink.rate = None;
            sink.kept = None;
            // Its writes need keep nothing more.
            engine.end_dump(token);
            crash_point!();
        }
    });
    drop(dumps);
    if let Some(err) = failed {
        if !kept.over() {
            return Err(err);
        }
        // Writes changed more keys than the dump may keep: copy again,
        // with writes held, into the emptied directory.
        drop(sink);
        drop(pin);
        let base_dir = to.join(BASE);
        if base_dir.exists() {
            fs::remove_dir_all(&base_dir).map_err(io("emptying the backup directory"))?;
        }
        return frozen_first(core, engines, root, to, key_check, report);
    }
    // 4. The log from its pinned start, while writes go on.
    let archive = CommitLog::open(&to.join(ARCHIVE))?;
    let mut tail = {
        span!("bk.4.log");
        copy_log(core, &archive, from, core.visible())?
    };
    // Catch up while writes go on: each pass reads only the records
    // committed since the last, so the hold below adds only the few
    // committed during the last pass.
    for _ in 0..2 {
        span!("bk.4.catch_up");
        copy_durable(core, &archive, &mut tail, core.visible(), false)?;
    }
    {
        span!("bk.4.sync");
        archive.sync()?;
    }
    crash_point!();
    before_tail();
    // 5. The last records, with writes held.
    span!("bk.5.tail");
    let started = Instant::now();
    let mut lap = Lap(started);
    let frozen = core.freeze()?;
    steps.freeze = lap.take();
    steps.in_flight += frozen.in_flight();
    let last = frozen.last();
    same_keys(to, key_check)?;
    if engines.seal_turn() != turn || sealed_mark(root).is_some() != sealed.is_some() {
        return Err(sealed_changed());
    }
    steps.checks = lap.take();
    append_tail(&frozen, &archive, &tail, false)?;
    steps.log_tail = lap.take();
    archive.sync()?;
    steps.sync = lap.take();
    let mut failed = None;
    engines.each(&mut |engine| {
        if failed.is_some() {
            return;
        }
        // An engine created after the base is rebuilt from the log; one
        // dumped gives its data key files, which change outside the log.
        if whole.contains(&identity(engine)) {
            sink.keys_only = false;
            // A failed checkpoint stops writes and marks a failed disk, as
            // every other checkpoint does: a store whose flush failed may
            // report the next one done without the data.
            failed = match engine.checkpoint(last) {
                Ok(_) => engine.backup(&mut sink).err(),
                Err(err) => {
                    frozen.halt(&err);
                    Some(err)
                }
            };
        } else {
            sink.keys_only = true;
            failed = engine.backup(&mut sink).err();
        }
    });
    if let Some(err) = failed {
        return Err(err);
    }
    steps.keys = lap.take();
    let base = if whole.is_empty() { base } else { last };
    drop(frozen);
    held += started.elapsed();
    drop(pin);
    // Checked with writes going on again: only this backup writes the
    // archive.
    ends_at(&archive, last)?;
    span!("bk.6.manifest");
    let manifest = Manifest {
        base,
        from,
        holds_key,
        items: sink.items,
    };
    let bytes = manifest.encode()?;
    // The record before the manifest: a directory with no manifest is no
    // backup yet.
    if let Some(key) = core.state_record().map(|r| r.backup_key()) {
        let _ = finish_record(to, &key, None, &manifest, &bytes, &archive, &sink.dumps)?;
    }
    nfs::write_atomic(&to.join(MANIFEST), &bytes)?;
    Ok(BackupInfo {
        position: Position(last),
        base: Position(base),
        incremental: false,
        holds_key,
        held,
        steps,
    })
}

/// Copy to `archive` the live log's records from its first, `from`, to
/// `upto`, while commits go on, and return the last one copied. Commits up
/// to `upto` are synced and stay as read; the log is pinned at `from`.
fn copy_log(core: &Core, archive: &CommitLog, from: Seq, upto: Seq) -> Result<Tail> {
    let mut tail: Option<Tail> = None;
    let mut failed = None;
    let read = core.records(|at, record| {
        let seq = seq_of(record, at)?;
        if tail.is_none() && seq != from {
            failed = Some(Error::corrupt("the commit log's first record", seq));
        } else if seq <= upto {
            if let Err(err) = archive.append(record) {
                failed = Some(err);
            } else {
                tail = Some(Tail {
                    seq,
                    bytes: record.to_vec(),
                    at: Some(at),
                });
                return Ok(());
            }
        }
        // Stop reading: the records after `upto` are added with writes
        // held.
        Err(Error::invalid("backup", "copied"))
    });
    if let Some(err) = failed {
        return Err(err);
    }
    let mut tail = tail.ok_or_else(|| Error::corrupt("the commit log (empty)", 0))?;
    if read.is_err() && tail.seq < upto {
        // The read stopped short (a record being written): the records
        // after the tail are found again from the log's start.
        tail.at = None;
    }
    Ok(tail)
}

/// A first backup with writes held for all of it: a checkpoint, then every
/// file and store as it is. For when the stores could not be dumped while
/// writes went on.
fn frozen_first(
    core: &Core,
    engines: &dyn Registry,
    root: &Path,
    to: &Path,
    key_check: &Path,
    report: Report<'_>,
) -> Result<BackupInfo> {
    let started = Instant::now();
    let turn = engines.seal_turn();
    let sealed = sealed_mark(root);
    let frozen = core.freeze()?;
    let last = frozen.last();
    frozen.checkpoint(engines)?;
    let mut sink = Sink {
        root,
        base: to.join(BASE),
        items: Vec::new(),
        keys_only: false,
        rate: None,
        kept: None,
        report: Some(report),
        damaged: Vec::new(),
        pass: crate::engine::KeysPass::Last,
        began_sealed: None,
        pending: None,
        dumps: Vec::new(),
    };
    // As in `first_backup`: a checkpoint while sealed leaves the session
    // checkpoint as the seal wrote it.
    if let Some(mark) = &sealed {
        sink.file(mark)?;
    }
    sink.file(&root.join("core").join(crate::core::catalog::CHECKPOINT))?;
    sink.file(key_check)?;
    sink.file(&root.join("auth").join(crate::core::keys::RING_FILE))?;
    // The database id, which the state record and the stores' state bind.
    sink.file(&root.join("auth").join(crate::core::keys::ID_FILE))?;
    let key = root.join("auth").join(crate::core::keys::KEY_FILE);
    let holds_key = key.exists();
    if engines.copies_root_key() {
        sink.file(&key)?;
    }
    let mut failed = None;
    engines.each(&mut |engine| {
        if failed.is_none() {
            failed = engine.backup(&mut sink).err();
        }
    });
    if let Some(err) = failed {
        return Err(err);
    }
    // The archive starts at the base's own record: a log always holds the
    // record at the lowest mark of the stores.
    let archive = CommitLog::open(&to.join(ARCHIVE))?;
    frozen.records(|at, bytes| {
        if seq_of(bytes, at)? == last {
            archive.append(bytes)?;
        }
        Ok(())
    })?;
    archive.sync()?;
    if engines.seal_turn() != turn || sealed_mark(root).is_some() != sealed.is_some() {
        return Err(sealed_changed());
    }
    let manifest = Manifest {
        base: last,
        from: last,
        holds_key,
        items: sink.items,
    };
    // The manifest holds nothing the log changes, and the lock keeps other
    // backups out: writes go on while it is written.
    drop(frozen);
    let held = started.elapsed();
    let bytes = manifest.encode()?;
    if let Some(key) = core.state_record().map(|r| r.backup_key()) {
        let _ = finish_record(to, &key, None, &manifest, &bytes, &archive, &sink.dumps)?;
    }
    nfs::write_atomic(&to.join(MANIFEST), &bytes)?;
    Ok(BackupInfo {
        position: Position(last),
        base: Position(last),
        incremental: false,
        holds_key,
        held,
        steps: HoldSteps {
            copy: held,
            ..HoldSteps::default()
        },
    })
}

/// The file a one-way switch writes into its backup directory once the
/// backup is written and read back, before the switch commits. A directory
/// holding it takes the same switch again after a crash in between.
pub(crate) const SWITCH_MARK: &str = "SWITCH";

/// True when `dir` holds a backup a switch wrote and read back
/// ([`SWITCH_MARK`]).
#[cfg_attr(not(feature = "content"), allow(dead_code))]
pub(crate) fn switch_marked(dir: &Path) -> bool {
    dir.join(SWITCH_MARK).is_file() && dir.join(MANIFEST).is_file()
}

/// Mark `dir` as a backup a switch wrote and read back.
#[cfg_attr(not(feature = "content"), allow(dead_code))]
pub(crate) fn mark_switch(dir: &Path, what: &str) -> Result<()> {
    nfs::write_atomic(&dir.join(SWITCH_MARK), what.as_bytes())
}

/// Read back the backup in `dir` that `info` describes, changing nothing:
/// the manifest; every file it names, whole; every record of every store
/// dump and of the log archive, each against its checksum; and that the
/// archive runs from the base to `info`'s last commit without a gap.
///
/// # Errors
///
/// [`Error::LogDamaged`] for a damaged record of the archive,
/// [`Error::Corrupt`] naming the store for a damaged or cut store dump
/// (which is left as it is), [`Error::Unreadable`] or [`Error::Storage`]
/// naming what failed, or
/// [`Error::Invalid`] when the backup is not the one `info` describes.
#[cfg_attr(not(feature = "content"), allow(dead_code))]
pub(crate) fn verify(dir: &Path, info: &BackupInfo) -> Result<()> {
    let _lock = lock_to_read(dir)?;
    let manifest =
        Manifest::read(dir)?.ok_or_else(|| Error::corrupt("the backup manifest (missing)", 0))?;
    if manifest.base != info.base.get() {
        return Err(Error::invalid(
            "backup",
            "the manifest names another base than the backup just taken",
        ));
    }
    let archive = CommitLog::open(&dir.join(ARCHIVE))?;
    let mut last: Option<Seq> = None;
    archive.replay(|at, bytes| {
        let view = record::decode(bytes, at)?;
        let expected = last.map_or(manifest.from, |seq| seq + 1);
        if view.seq != expected {
            return Err(Error::corrupt("the backup log sequence", view.seq));
        }
        last = Some(view.seq);
        Ok(())
    })?;
    if last != Some(info.position.get()) {
        return Err(Error::corrupt(
            "the backup log (it does not end at the backup's last commit)",
            last.unwrap_or(0),
        ));
    }
    let base = dir.join(BASE);
    for (kind, rel) in &manifest.items {
        if *kind == ITEM_STORE {
            let dump = DumpLog::open(&under(&base, &format!("{rel}.dump")), dump_name(rel))?;
            dump.replay(|at, bytes| {
                let mut r = Reader::new(bytes, "a store dump record", at);
                let _key = r.bytes32()?;
                let _value = r.bytes32()?;
                r.finish()
            })?;
        } else {
            let _ =
                fs::read(settled(&under(&base, rel))).map_err(io("reading a backed-up file"))?;
        }
    }
    Ok(())
}

/// The last record of a later backup's archive: its sequence number, its
/// bytes, and its offset in the live log once found there.
struct Tail {
    seq: Seq,
    bytes: Vec<u8>,
    at: Option<u64>,
}

fn another_database() -> Error {
    Error::invalid("backup directory", "a backup of another database")
}

/// Refuse a later backup into `to` unless its base has the key check the
/// database has now (`key_check`).
fn same_keys(to: &Path, key_check: &Path) -> Result<()> {
    let theirs = nfs::read_optional(&under(&to.join(BASE), "auth/key.check"))?;
    let ours = nfs::read_optional(key_check)?;
    // The check names the root key alone; after a re-key back to an
    // earlier root key only the ring's generation differs, and the
    // backup's record is under the key of the generation it was taken in.
    let ring =
        |auth: &Path| crate::core::keys::ring_generation(&auth.join(crate::core::keys::RING_FILE));
    let live_auth = key_check.parent().unwrap_or(key_check);
    if theirs != ours || ring(&under(&to.join(BASE), "auth"))? != ring(live_auth)? {
        return Err(Error::invalid(
            "backup directory",
            "a backup of another database, or from before a re-key: back up into a new directory",
        ));
    }
    Ok(())
}

/// Check, appending nothing, that the live log holds the archive's last
/// record (`tail`) with the same bytes, and, for a base taken while sealed,
/// that no auth commit up to `durable` follows it: what `copy_durable`
/// would refuse, found before a later backup writes any file. Records the
/// tail's offset, so the passes read only what follows. Cost: a read of
/// the log up to the tail record, and for a sealed base on to `durable`.
fn check_durable(core: &Core, tail: &mut Tail, durable: Seq, sealed_base: bool) -> Result<()> {
    let mut found = false;
    let mut failed = None;
    let mut scan = |at, record: &[u8]| {
        let seq = seq_of(record, at)?;
        if seq == tail.seq {
            if record != tail.bytes.as_slice() {
                failed = Some(another_database());
                return Err(another_database());
            }
            found = true;
            tail.at = Some(at);
            if !sealed_base {
                // Nothing after it to look at: stop the read here.
                return Err(Error::invalid("backup", "stop"));
            }
        } else if found && seq > tail.seq && seq <= durable && touches_auth(record, at)? {
            failed = Some(sealed_base_moved_on());
            return Err(sealed_base_moved_on());
        }
        Ok(())
    };
    let read = core.records(&mut scan);
    match (read, failed) {
        (_, Some(err)) => Err(err),
        (_, None) if found => Ok(()),
        (Ok(()), None) => Err(moved_past()),
        (Err(err), None) => Err(err),
    }
}

/// Copy to `archive` the live log's commits after the archive's last one
/// (`tail`) up to `durable`, while commits go on, and move `tail` to the
/// last one copied. Commits up to `durable` are synced and stay as read.
/// A checkpoint that drops records while they are read ends the copy
/// early: the backup finds the rest with writes held. A whole read that
/// does not find the archive's last record fails: the log moved past it.
fn copy_durable(
    core: &Core,
    archive: &CommitLog,
    tail: &mut Tail,
    durable: Seq,
    sealed_base: bool,
) -> Result<()> {
    let mut found = false;
    let mut failed = None;
    let start = tail.at;
    let mut scan = |at, record: &[u8]| {
        let seq = seq_of(record, at)?;
        if seq == tail.seq {
            if record != tail.bytes.as_slice() {
                failed = Some(another_database());
                return Err(another_database());
            }
            found = true;
            tail.at = Some(at);
        } else if found && seq > tail.seq && seq <= durable {
            if sealed_base && touches_auth(record, at)? {
                failed = Some(sealed_base_moved_on());
                return Err(sealed_base_moved_on());
            }
            if let Err(err) = archive.append(record) {
                failed = Some(err);
                return Err(Error::corrupt("the backup log", at));
            }
            tail.seq = seq;
            record.clone_into(&mut tail.bytes);
            tail.at = Some(at);
        }
        Ok(())
    };
    // From the tail's own record when its offset is known: only the
    // records after it are read.
    let read = match start {
        Some(at) => core.records_from(at, &mut scan),
        None => core.records(&mut scan),
    };
    match (read, failed) {
        (_, Some(err)) => Err(err),
        (Ok(()), None) if !found => Err(moved_past()),
        (Ok(()), None) => Ok(()),
        (Err(_), None) => {
            tail.at = None;
            Ok(())
        }
    }
}

/// The sealed mark of the database at `root` (or the copy a crash left
/// under its next name, which the open also reads), when it is sealed.
#[cfg(feature = "auth")]
fn sealed_mark(root: &Path) -> Option<PathBuf> {
    let auth = root.join("auth");
    if !crate::auth::is_sealed(&auth) {
        return None;
    }
    let mark = auth.join(crate::auth::SEALED_FILE);
    Some(if mark.exists() {
        mark
    } else {
        nfs::next_of(&mark)
    })
}

#[cfg(not(feature = "auth"))]
fn sealed_mark(_root: &Path) -> Option<PathBuf> {
    None
}

/// True when the backup items name a sealed mark: the base was taken while
/// the database was sealed, and the restored database opens sealed.
fn sealed_base(items: &[(u8, String)]) -> bool {
    items.iter().any(|(_, rel)| rel.starts_with("auth/sealed"))
}

/// A backup that saw the database sealed or unsealed between its base and
/// its end: its files and its log would disagree on what is sealed.
pub(crate) fn sealed_changed() -> Error {
    Error::invalid(
        "backup",
        "the database was sealed or unsealed while the backup ran; take it again",
    )
}

/// True when `record` holds an auth section.
fn touches_auth(record: &[u8], at: u64) -> Result<bool> {
    Ok(record::decode(record, at)?
        .sections
        .iter()
        .any(|section| section.engine == crate::engine::EngineId::AUTH))
}

/// A later backup into a directory whose base was taken sealed, of a commit
/// with auth changes: the restored database opens sealed, and could not
/// apply it.
fn sealed_base_moved_on() -> Error {
    Error::invalid(
        "backup directory",
        "its base was taken while the database was sealed and auth changes \
         followed; back up into a new directory",
    )
}

/// The error for a backup directory whose last commit the log no longer
/// holds (a checkpoint dropped it).
fn moved_past() -> Error {
    Error::invalid(
        "backup directory",
        "the log no longer holds the commits after this backup: back up into a new directory",
    )
}

/// Remove what a failed first backup wrote into `to`, which held nothing
/// but its lock before (the backup checked): the manifest first, in any of
/// its names (a failed directory sync can leave it written), so a crash
/// here never leaves one naming files that are gone; then its base and its
/// log. Best effort; the backup's own error is the one returned. A disk
/// the backup filled is free again, and the next backup into `to` starts
/// afresh.
fn remove_first_backup(to: &Path) {
    let manifest = to.join(MANIFEST);
    for file in [
        manifest.clone(),
        nfs::next_of(&manifest),
        manifest.with_extension("tmp"),
    ] {
        let _ = fs::remove_file(file);
    }
    for dir in [BASE, ARCHIVE] {
        let _ = fs::remove_dir_all(to.join(dir));
    }
}

/// True when `dir` holds anything but the lock file of a backup into it.
fn holds_more_than_its_lock(dir: &Path) -> Result<bool> {
    for entry in fs::read_dir(dir).map_err(io("reading the backup directory"))? {
        let entry = entry.map_err(io("reading the backup directory"))?;
        if entry.file_name() != nfs::LOCK_FILE {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Restore the backup in `backup` into the new directory `into`, up to
/// `point`, and return the position of the last commit restored.
///
/// The restored database opens with the key source of the database backed
/// up (the backup holds the key only for one whose key lives in its own
/// directory). When it opens, the revocations committed after `point` are
/// applied again in one commit.
///
/// A restore may tidy the end of the backup's log: it writes again,
/// unchanged, the bytes past the log's synced mark, and cuts an unfinished
/// last record (a later backup into `backup` that stopped). A damaged last
/// record is cut the same way, so [`RestorePoint::Latest`] then reaches one
/// commit less than the backup returned: compare the position returned
/// with [`BackupInfo::position`], or restore to a known position, which is
/// refused when the backup no longer holds it.
///
/// ```no_run
/// # fn main() -> nex_db::Result<()> {
/// use nex_db::RestorePoint;
/// let db = nex_db::open("data/site")?;
/// let info = db.backup("backups/site")?;
/// drop(db);
/// let at = nex_db::restore("backups/site", "data/site-restored", RestorePoint::Latest)?;
/// assert_eq!(at, info.position());
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// - [`Error::Invalid`] when `backup` holds no backup, `into` is not empty,
///   `point` is before the backup's base or after its last commit, or a
///   file or directory of the backup is a link (a junction on Windows).
/// - [`Error::Corrupt`] when the backup fails its checks, among them a
///   manifest path that a system could read as another file: a part that
///   ends in a dot or a space, or a device name such as `NUL`; and a copy
///   of a store whose last record is damaged or cut short, named in the
///   error. Every store copy is checked before anything is written into
///   `into`, and none is ever written.
/// - [`Error::Locked`] when a backup into `backup` runs for longer than
///   30 seconds: a restore waits for it before it opens anything there,
///   and then refuses. Restores of one backup run one after another.
/// - [`Error::Storage`] when a file cannot be read or written, among them
///   the backup's lock file: a backup on read-only storage cannot be
///   restored in place. Copy it first.
pub fn restore(
    backup: impl AsRef<Path>,
    into: impl AsRef<Path>,
    point: RestorePoint,
) -> Result<Position> {
    restore_checked(backup.as_ref(), into.as_ref(), point, false).map_err(Error::at_open)
}

/// Restore a backup with nothing authenticated (0.9.57): one started by a
/// version before 0.9.57, which carries no record
/// ([`Error::BackupBeforeAuthentication`]), or one such a version added to
/// after going back ([`Error::BackupExtendedByOlderVersion`]), to any
/// commit it holds. Its record, if any, is not read.
///
/// Restore only a copy you trust: someone who could write the backup's
/// files may have changed anything in it that is not plaintext. The
/// restored database opens with [`Error::BackupBeforeAuthentication`]
/// until [`reauthenticate`](crate::reauthenticate) accepts it; plaintext
/// is refused even then. Removing a 0.9.57 backup's record makes it look
/// like a backup from before 0.9.57: an application that knows which
/// backups it took after upgrading refuses this path for those.
///
/// # Errors
///
/// As [`restore`], without the record's checks.
pub fn restore_unauthenticated(
    backup: impl AsRef<Path>,
    into: impl AsRef<Path>,
    point: RestorePoint,
) -> Result<Position> {
    restore_checked(backup.as_ref(), into.as_ref(), point, true).map_err(Error::at_open)
}

/// [`restore`], where a backup that fails a check is still
/// [`Error::Corrupt`].
fn restore_checked(
    backup: &Path,
    into: &Path,
    point: RestorePoint,
    unauthenticated: bool,
) -> Result<Position> {
    // Not a backup: refused before a lock file is made there.
    if Manifest::read(backup)?.is_none() {
        return Err(Error::invalid("backup", "no backup here"));
    }
    // A backup into the directory is waited for, and none starts until
    // this restore ends. Read again under the lock: the backup that ran
    // may have written it.
    let _lock = lock_to_read(backup)?;
    restore_locked();
    let manifest_bytes = nfs::read_optional(&backup.join(MANIFEST))?
        .ok_or_else(|| Error::invalid("backup", "no backup here"))?;
    let manifest = Manifest::decode(&manifest_bytes)?;
    // The backup's record (0.9.57), read without the key: what it vouches
    // for is compared here, and its MAC checked at the first open.
    let authenticated = match (Record::read(backup)?, unauthenticated) {
        (_, true) => None,
        (Some((record, bytes)), false) => {
            let (pending, pending_bytes) = rec::read_pending(backup)?;
            Some((record, bytes, pending, pending_bytes))
        }
        // A build that can run auth in its own process without the content
        // engine keeps no record for such a database (its application
        // process holds no key), so its backups have none either.
        (None, false)
            if cfg!(any(
                feature = "content",
                all(feature = "auth", not(feature = "split-auth"))
            )) =>
        {
            return Err(Error::BackupBeforeAuthentication);
        }
        (None, false) => None,
    };
    let manifest_digest = rec::file_digest(&manifest_bytes);
    // Answered once the log shows whether a later pass went past the
    // record.
    let manifest_named = authenticated
        .as_ref()
        .is_none_or(|(record, _, pending, _)| {
            rec::accepts(record, pending, rec::MANIFEST_ITEM, &manifest_digest)
                && record.base == manifest.base
                && record.from == manifest.from
        });
    if into.exists()
        && fs::read_dir(into)
            .map_err(io("reading the restore directory"))?
            .next()
            .is_some()
    {
        return Err(Error::invalid("restore directory", "not empty"));
    }
    // Nothing is read through a link planted in the backup.
    for (kind, rel) in &manifest.items {
        match *kind {
            ITEM_STORE => refuse_links(backup, &format!("{BASE}/{rel}.dump"))?,
            _ => {
                refuse_links(backup, &format!("{BASE}/{rel}"))?;
                refuse_links(backup, &format!("{BASE}/{rel}.next"))?;
            }
        }
    }
    refuse_links(backup, ARCHIVE)?;
    // Every archived record: its sequence number, time, and class.
    let archive = CommitLog::open(&backup.join(ARCHIVE))?;
    let mut records: Vec<(Seq, u64, Class)> = Vec::new();
    // Under a record: the chain digest up to its end, and nothing past it.
    let covered = authenticated.as_ref().map(|(r, _, _, _)| r.end);
    let mut chain = [0u8; 32];
    let mut previous: Option<Seq> = None;
    archive.replay(|at, bytes| {
        let view = record::decode(bytes, at)?;
        if let Some(seq) = previous {
            if view.seq != seq + 1 {
                return Err(Error::corrupt("the backup log sequence", view.seq));
            }
        } else if view.seq != manifest.from {
            return Err(Error::corrupt("the backup log start", view.seq));
        }
        previous = Some(view.seq);
        if covered.is_some_and(|end| view.seq > end) {
            return Ok(());
        }
        chain = rec::chain(&chain, bytes);
        records.push((view.seq, view.time_ms, view.class));
        Ok(())
    })?;
    let last = records
        .last()
        .map(|(s, _, _)| *s)
        .ok_or_else(|| Error::corrupt("the backup log", 0))?;
    if let Some((record, _, _, _)) = &authenticated {
        if last != record.end || chain != record.chain {
            return Err(Error::corrupt(
                "the backup log (not the one its record names)",
                last,
            ));
        }
    }
    // A file the record does not name, in a backup whose log goes past the
    // record: a later pass by a version before 0.9.57 (after going back)
    // rewrote it, or someone made it look so. Refused either way; the
    // error says which way out there is. Pending entries of the next pass
    // show a pass of this version stopped there instead: `Corrupt`.
    let stopped = authenticated
        .as_ref()
        .is_some_and(|(record, _, pending, _)| rec::pass_stopped(record, pending));
    let past_record = !stopped && covered.is_some_and(|end| previous.is_some_and(|l| l > end));
    let not_named = |what: &'static str| {
        if past_record {
            Error::BackupExtendedByOlderVersion {
                position: Position(last),
            }
        } else {
            Error::corrupt(what, 0)
        }
    };
    if !manifest_named {
        return Err(not_named(
            "the backup manifest (not the one its record names)",
        ));
    }
    let target = match point {
        RestorePoint::Latest => last,
        RestorePoint::Position(Position(p))
            if covered.is_some_and(|end| p > end) && previous.is_some_and(|l| p <= l) =>
        {
            return Err(Error::BackupExtendedByOlderVersion {
                position: Position(last),
            });
        }
        RestorePoint::Position(Position(p)) => {
            if p < manifest.base || p > last {
                return Err(Error::invalid(
                    "restore point",
                    "outside the commits the backup holds",
                ));
            }
            p
        }
        RestorePoint::At(time) => {
            let ms = time
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
            let before = records.iter().take_while(|(_, t, _)| *t <= ms).last();
            match before {
                // The archive can start before the base: the stores hold
                // the base, so no earlier point can be restored.
                Some((seq, _, _)) if *seq >= manifest.base => *seq,
                _ => {
                    return Err(Error::invalid("restore point", "before the backup's base"));
                }
            }
        }
    };
    // Every store dump opens, and is checked to its end, before anything
    // is written into `into`. A dump is never changed: a damaged one is
    // refused as it is.
    let base = backup.join(BASE);
    let mut dumps = Vec::new();
    for (kind, rel) in &manifest.items {
        if *kind == ITEM_STORE {
            let dir = under(&base, &format!("{rel}.dump"));
            dumps.push(DumpLog::open(&dir, dump_name(rel))?);
        }
    }
    nfs::create_dir(into)?;
    let mut dumps = dumps.iter();
    let mut digests = Vec::with_capacity(manifest.items.len());
    for (kind, rel) in &manifest.items {
        let digest = match *kind {
            ITEM_STORE => {
                let dump = dumps
                    .next()
                    .ok_or_else(|| Error::corrupt("the backup manifest", 0))?;
                restore_store(dump, &under(into, rel))?
            }
            _ => {
                let from = settled(&under(&base, rel));
                let bytes = fs::read(&from).map_err(io("reading a backup file"))?;
                write_synced(&under(into, rel), &bytes)?;
                rec::file_digest(&bytes)
            }
        };
        if let Some((record, _, pending, _)) = &authenticated {
            if !rec::accepts(record, pending, rel, &digest) {
                // Nothing restored stays: the directory was empty.
                let _ = fs::remove_dir_all(into);
                return Err(not_named(changed_file(rel)));
            }
        }
        digests.push((rel.clone(), digest));
    }
    let log = CommitLog::open(&into.join("core").join("log"))?;
    let reapply_dir = into.join("core").join(REAPPLY);
    let mut reapply: Option<CommitLog> = None;
    archive.replay(|at, bytes| {
        let seq = seq_of(bytes, at)?;
        if covered.is_some_and(|end| seq > end) {
            return Ok(());
        }
        if seq <= target {
            log.append(bytes)?;
        } else if record::decode(bytes, at)?.class == Class::Priority {
            if reapply.is_none() {
                reapply = Some(CommitLog::open(&reapply_dir)?);
            }
            if let Some(r) = &reapply {
                r.append(bytes)?;
            }
        }
        Ok(())
    })?;
    log.sync()?;
    if let Some(r) = &reapply {
        r.sync()?;
    }
    // What the restore read, for the first open to check under the key;
    // or the mark of a backup that carried nothing to check.
    let auth = into.join("auth");
    nfs::create_dir(&auth)?;
    match authenticated {
        Some((record, record_bytes, _, pending_bytes)) => {
            let restored = rec::Restored {
                record: record_bytes,
                pending: pending_bytes,
                manifest: manifest_digest,
                items: digests,
                end: record.end,
                chain,
            };
            nfs::write_atomic(&auth.join(rec::RESTORED_FILE), &restored.encode()?)?;
        }
        None if unauthenticated => {
            nfs::write_atomic(
                &auth.join(rec::UNAUTHENTICATED_FILE),
                b"restored unauthenticated",
            )?;
        }
        None => {}
    }
    nfs::sync_names(&into.join("core"))?;
    nfs::sync_names(into)?;
    Ok(Position(target))
}

/// Apply again the revocations a restore kept aside, in one commit, then
/// drop them. Called when a database opens, after recovery, and when one
/// opened sealed is unsealed.
///
/// The end of the pass is one step: once its commit is synced, the mark
/// `DONE` is written into `core/reapply` and synced, and only then does
/// this return, so that anyone may be served. A folder with the mark is
/// never read again, whatever is left of it. It is then renamed and
/// removed ([`finish_removal`]); a removal that cannot finish (a file
/// another program holds) is reported and tried again at the next open.
/// A stop before the mark leaves the whole log, and the pass runs again
/// over all of it: right, since nobody was served in between.
// Without auth the list is only handed on: nothing is told.
#[cfg_attr(not(feature = "auth"), allow(clippy::ptr_arg))]
pub(crate) fn reapply(db: &crate::Database, told: &mut Vec<crate::db::Told>) -> Result<()> {
    let core_dir = db.path().join("core");
    let dir = core_dir.join(REAPPLY);
    if removals_waiting(db.path())? {
        let mut records = Vec::new();
        {
            let log = CommitLog::open(&dir)?;
            log.replay(|_, bytes| {
                records.push(bytes.to_vec());
                Ok(())
            })?;
        }
        reapply_records(db, &records, told)?;
        stop_point!("reapply.committed");
        mark_applied(&dir)?;
        stop_point!("reapply.marked");
    }
    finish_removal(&core_dir, told);
    Ok(())
}

/// Write the mark that the pass over `dir` has committed, synced, with the
/// folder synced where the system can. On an error the mark is taken away
/// again where it can be, and the pass fails: nobody is served.
///
/// Its order rests on the pass's commit being synced before this runs: a
/// commit returns only once `Core::complete` has made it durable
/// (`order.make_durable`, which syncs the log), so the records are on disk
/// before the mark that says they are applied.
fn mark_applied(dir: &Path) -> Result<()> {
    let mark = dir.join(DONE);
    let written = (|| {
        fail_point!("reapply.mark");
        let mut file = fs::File::create(&mark).map_err(io("marking the removals applied"))?;
        std::io::Write::write_all(&mut file, b"applied\n")
            .and_then(|()| file.sync_all())
            .map_err(io("marking the removals applied"))?;
        drop(file);
        nfs::sync_names(dir)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&mark);
    }
    written
}

/// Remove `done`, removals already applied.
fn remove_applied(done: &Path) -> Result<()> {
    fail_point!("reapply.remove");
    fs::remove_dir_all(done).map_err(io("removing the revocations applied again"))
}

/// Rename `dir`, removals applied, to `done`.
fn rename_applied(dir: &Path, done: &Path) -> Result<()> {
    fail_point!("reapply.rename");
    fs::rename(dir, done).map_err(io("removing the revocations applied again"))
}

/// Remove what is left of removals already applied: `core/reapply` with
/// its mark is renamed to `core/reapply.done` and the name change synced,
/// then that folder is removed, file by file. Never fails: what cannot be
/// renamed or removed is reported ([`StorageEvent::LeftoverKept`]) and
/// tried again at the next open, and nothing reads it in between.
///
/// [`StorageEvent::LeftoverKept`]: crate::StorageEvent::LeftoverKept
#[cfg_attr(not(feature = "auth"), allow(clippy::ptr_arg))]
fn finish_removal(core: &Path, told: &mut Vec<crate::db::Told>) {
    let dir = core.join(REAPPLY);
    let done = core.join(REAPPLY_DONE);
    let mut kept = |path: &Path, error: Error| {
        told.push(crate::db::Told::Storage(
            crate::observe::StorageEvent::LeftoverKept {
                path: path.to_path_buf(),
                error,
            },
        ));
    };
    let gone = io("removing the revocations applied again");
    let applied = match dir.join(DONE).try_exists() {
        Ok(applied) => applied,
        Err(e) => return kept(&dir, gone(e)),
    };
    match done.try_exists() {
        // An earlier removal that stopped: gone first, so the rename below
        // finds its name free.
        // The rename that made it synced first: a power cut must not keep
        // removals of its files and lose the rename, which could bring
        // `reapply` back in part.
        Ok(true) => {
            if let Err(err) = nfs::sync_names(core) {
                return kept(core, err);
            }
            let removed = remove_applied(&done);
            if let Err(err) = removed {
                return kept(&done, err);
            }
            if let Err(err) = nfs::sync_names(core) {
                return kept(core, err);
            }
        }
        Ok(false) => {}
        Err(e) => return kept(&done, gone(e)),
    }
    if !applied {
        return;
    }
    let renamed = rename_applied(&dir, &done);
    if let Err(err) = renamed {
        return kept(&dir, err);
    }
    stop_point!("reapply.renamed");
    if let Err(err) = nfs::sync_names(core) {
        return kept(core, err);
    }
    let removed = remove_applied(&done);
    if let Err(err) = removed {
        return kept(&done, err);
    }
    if let Err(err) = nfs::sync_names(core) {
        kept(core, err);
    }
}

/// The accounts of one realm whose change a restore's replay could not
/// read: each with the last commit holding such a change, and whether the
/// account is there at the restore point.
#[cfg(feature = "auth")]
type Unapplied = Vec<(crate::AccountId, Seq, bool)>;

#[cfg(feature = "auth")]
fn reapply_records(
    db: &crate::Database,
    records: &[Vec<u8>],
    told: &mut Vec<crate::db::Told>,
) -> Result<()> {
    use crate::engine::EngineId;
    db.commit_told(told, &mut |tx: &mut crate::Transaction<'_>| {
        #[cfg(test)]
        std::thread::sleep(TEST_PASS_DELAY.with(std::cell::Cell::get));
        // By realm: the accounts with a change that could not be read and
        // no erasure after it, as the last section staged answered.
        let mut unapplied: Vec<(u32, Unapplied)> = Vec::new();
        // By realm: the accounts a second factor was removed again for and
        // that no later commit erases, as the last section staged answered.
        let mut removed: Vec<(u32, Vec<crate::AccountId>)> = Vec::new();
        for (at, bytes) in records.iter().enumerate() {
            let view = record::decode(bytes, at as u64)?;
            for section in &view.sections {
                // A realm defined after the restore point is not there.
                if section.engine == EngineId::AUTH
                    && db.catalog_binds(section.collection, EngineId::AUTH)
                {
                    let (left, gone) = tx.auth_of(section.collection).reapply(view.seq, section)?;
                    match unapplied.iter_mut().find(|(c, _)| *c == section.collection) {
                        Some((_, now)) => *now = left,
                        None => unapplied.push((section.collection, left)),
                    }
                    match removed.iter_mut().find(|(c, _)| *c == section.collection) {
                        Some((_, now)) => *now = gone,
                        None => removed.push((section.collection, gone)),
                    }
                }
            }
        }
        // Raised once this commit lands, and only for an account still
        // there then.
        for (collection, accounts) in removed {
            for account in accounts {
                tx.auth_of(collection)
                    .security
                    .push(crate::SecurityEvent::RestoreRemovedSecondFactor { account });
            }
        }
        // Refused before this commit: nothing is written, the removals stay
        // aside, and the next open (or a restore again) finds the same.
        // The first account, and the last commit with any such change: a
        // restore to it or later applies none of them again.
        let left = unapplied.iter().flat_map(|(_, left)| left.iter());
        if let Some(&(account, _, _)) = left.clone().find(|(_, _, live)| *live) {
            let last = left.map(|(_, seq, _)| *seq).max().unwrap_or_default();
            return Err(Error::RestoreRefused {
                account,
                position: crate::Position::from_u64(last),
            });
        }
        Ok(())
    })
    // Nothing else commits while the pass runs: a conflict on every try is
    // the snapshot age limit, never damage. A commit too large is refused
    // before anything is written. Either way a restore to a later point
    // applies fewer again, and one to the latest point none.
    .map_err(|err| match err {
        Error::Conflict => Error::invalid(
            "restored database",
            "the revocations made after the restore point took longer to apply \
             again than a commit may run (60 s); nothing was applied and the \
             backup is not damaged; a restore to the latest point applies none",
        ),
        Error::Invalid {
            field: "commit",
            reason: "larger than 16 MiB",
        } => Error::invalid(
            "restored database",
            "the revocations made after the restore point are larger than one \
             commit may be (16 MiB); nothing was applied and the backup is not \
             damaged; restore again, into a new directory, to a later point: \
             the latest point applies none",
        ),
        err => err,
    })
}

#[cfg(all(test, feature = "auth"))]
thread_local! {
    /// Tests only: how long each try of a pass on this thread waits first,
    /// as a slow pass would.
    pub(crate) static TEST_PASS_DELAY: std::cell::Cell<std::time::Duration> =
        const { std::cell::Cell::new(std::time::Duration::ZERO) };
}

#[cfg(not(feature = "auth"))]
fn reapply_records(
    _db: &crate::Database,
    records: &[Vec<u8>],
    _told: &mut [crate::db::Told],
) -> Result<()> {
    if records.is_empty() {
        return Ok(());
    }
    Err(Error::invalid(
        "restored database",
        "holds revocations to apply again, and this build has no auth engine",
    ))
}

/// Rebuild the store in `dir` from the dump in `dump`.
#[cfg(any(feature = "auth", feature = "content"))]
fn restore_store(dump: &DumpLog, dir: &Path) -> Result<[u8; 32]> {
    nfs::create_dir(dir)?;
    let store = nfs::open_store(dir, lsm_db::LsmConfig::new().secure_delete(true))?;
    let mut batch = lsm_db::Batch::new();
    let mut failed = None;
    let mut digest = rec::DumpDigest::new();
    dump.replay(|at, bytes| {
        digest.add(bytes);
        let mut r = Reader::new(bytes, "a store dump record", at);
        let key = r.bytes32()?;
        let value = r.bytes32()?;
        r.finish()?;
        batch.put(key, value);
        if batch.len() >= RESTORE_BATCH {
            if let Err(err) = store.write(std::mem::take(&mut batch)) {
                failed = Some(Error::from(err));
            }
        }
        Ok(())
    })?;
    if let Some(err) = failed {
        return Err(err);
    }
    if !batch.is_empty() {
        store.write(batch)?;
    }
    store.flush()?;
    Ok(digest.finish())
}

#[cfg(not(any(feature = "auth", feature = "content")))]
fn restore_store(_dump: &DumpLog, _dir: &Path) -> Result<[u8; 32]> {
    Err(Error::invalid(
        "backup",
        "holds a store, and this build has no engine to read it",
    ))
}

/// The digests of every item the backup record in `restored` names, as
/// they are now under `root` (0.9.57): a file whole, a store by its pairs
/// in order, as its dump was digested. Read at the first open after a
/// restore, before any store opens: a genuine restore leaves exactly what
/// it read, so an `auth/restored` file planted beside other files does not
/// vouch for them. A missing item gives a digest of zeros, which matches
/// nothing.
pub(crate) fn live_digests(
    root: &Path,
    restored: &rec::Restored,
) -> Result<Vec<(String, [u8; 32])>> {
    let record = Record::decode(&restored.record)?;
    let mut out = Vec::with_capacity(record.items.len());
    for (kind, rel, _) in &record.items {
        let path = under(root, rel);
        let digest = match *kind {
            ITEM_STORE => store_digest(&path)?,
            _ => nfs::read_optional(&path)?.map_or([0; 32], |b| rec::file_digest(&b)),
        };
        out.push((rel.clone(), digest));
    }
    Ok(out)
}

/// The digest of the store at `dir`, over its pairs in order as a dump
/// writes them.
#[cfg(any(feature = "auth", feature = "content"))]
fn store_digest(dir: &Path) -> Result<[u8; 32]> {
    if !dir.is_dir() {
        return Ok([0; 32]);
    }
    let store = nfs::open_store(dir, lsm_db::LsmConfig::new().secure_delete(true))?;
    let mut digest = rec::DumpDigest::new();
    for (key, value) in store.scan(..)? {
        digest.add(&encode_pair(&key, &value)?);
    }
    Ok(digest.finish())
}

#[cfg(not(any(feature = "auth", feature = "content")))]
fn store_digest(_dir: &Path) -> Result<[u8; 32]> {
    Ok([0; 32])
}

/// The name of the store a dump at `rel` holds, for an error.
fn dump_name(rel: &str) -> &'static str {
    match rel {
        "auth/accounts" => "the backup's dump of the account store (auth/accounts)",
        "keys/store" => "the backup's dump of the key store (keys/store)",
        "content/store" => "the backup's dump of the content store (content/store)",
        _ if rel.starts_with("auth/realms/") => {
            "the backup's dump of a realm's account store (auth/realms)"
        }
        _ if rel.starts_with("content/spaces/") => {
            "the backup's dump of a space's content store (content/spaces)"
        }
        _ => "a store dump of the backup",
    }
}

/// Runs this module's decoders on `data`, for fuzzing and tests. Errors are
/// expected; a panic, a hang, or an allocation the input asked for is a bug.
#[cfg(any(fuzzing, test))]
pub(crate) fn fuzz(data: &[u8]) {
    let _ = Manifest::decode(data);
}

#[cfg(all(test, feature = "content"))]
mod tests {
    use super::*;

    /// Run the cases `0..n` of `case` side by side and return their results
    /// in case order. Each test's cases run on at most as many threads as
    /// the machine has cores, and every test that uses this shares one
    /// limit of that many cases running at once, so tests run together
    /// never ask for more. A case that panics fails the test (once the
    /// other cases have finished).
    #[cfg(feature = "auth")]
    fn side_by_side<T: Send>(n: usize, case: impl Fn(usize) -> T + Sync) -> Vec<T> {
        use std::sync::{
            Condvar, Mutex, PoisonError,
            atomic::{AtomicUsize, Ordering},
        };
        static RUNNING: Mutex<usize> = Mutex::new(0);
        static FREED: Condvar = Condvar::new();
        /// A place among the running cases, given back on drop, a panic
        /// included.
        struct Place;
        impl Drop for Place {
            fn drop(&mut self) {
                *RUNNING.lock().unwrap_or_else(PoisonError::into_inner) -= 1;
                FREED.notify_one();
            }
        }
        let cores = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        let place = || {
            let mut running = RUNNING.lock().unwrap_or_else(PoisonError::into_inner);
            while *running >= cores {
                running = FREED.wait(running).unwrap_or_else(PoisonError::into_inner);
            }
            *running += 1;
            Place
        };
        let next = AtomicUsize::new(0);
        let results: Mutex<Vec<Option<T>>> = Mutex::new((0..n).map(|_| None).collect());
        std::thread::scope(|scope| {
            for _ in 0..cores.min(n) {
                let _ = scope.spawn(|| {
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= n {
                            break;
                        }
                        let _place = place();
                        let result = case(i);
                        results.lock().unwrap_or_else(PoisonError::into_inner)[i] = Some(result);
                    }
                });
            }
        });
        results
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
            .into_iter()
            .map(|r| r.expect("every case ran"))
            .collect()
    }

    fn temp_dir() -> PathBuf {
        std::env::temp_dir().join(format!(
            "nex-db-backup-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ))
    }

    /// The largest file under `dir`.
    fn largest(dir: &Path) -> PathBuf {
        let mut best: Option<(u64, PathBuf)> = None;
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let found = if path.is_dir() { largest(&path) } else { path };
            let len = fs::metadata(&found).map_or(0, |m| m.len());
            if best.as_ref().is_none_or(|(l, _)| len > *l) {
                best = Some((len, found));
            }
        }
        best.unwrap().1
    }

    #[test]
    fn test_a_manifest_path_part_names_one_file_everywhere() {
        for good in [
            "auth",
            "account-keys",
            "store.dump",
            "nul2",
            "com10",
            "a.b",
            "connect",
        ] {
            assert!(portable_part(good), "{good}");
        }
        for bad in [
            "",
            ".",
            "..",
            "keys.",
            "keys ",
            "NUL",
            "nul.txt",
            "Con",
            "aux.dump",
            "COM1",
            "lpt9.log",
            "COM\u{b9}",
            "conin$",
            "NUL .txt",
        ] {
            assert!(!portable_part(bad), "{bad:?}");
        }
    }

    /// A link anywhere below the backup's directory, or inside a directory
    /// a restore reads, is refused; the directory itself may be a link.
    #[cfg(unix)]
    #[test]
    fn test_a_restore_refuses_links_in_the_backup() {
        let root = temp_dir();
        let backup = root.join("backup");
        fs::create_dir_all(backup.join("base/auth")).unwrap();
        fs::write(root.join("elsewhere"), b"not the backup's").unwrap();
        fs::write(backup.join("base/auth/keys"), b"k").unwrap();
        assert!(refuse_links(&backup, "base/auth/keys").is_ok());
        std::os::unix::fs::symlink(root.join("elsewhere"), backup.join("base/auth/linked"))
            .unwrap();
        assert!(refuse_links(&backup, "base/auth/linked").is_err());
        // Inside a directory read whole.
        assert!(refuse_links(&backup, "base/auth").is_err());
        let outer = root.join("outer");
        std::os::unix::fs::symlink(&backup, &outer).unwrap();
        assert!(refuse_links(&outer, "base/auth/keys").is_ok());
        let _ = fs::remove_dir_all(&root);
    }

    /// The read-back passes on a backup as written and fails, naming the
    /// damage, on one whose store dump lost a byte, or against the wrong
    /// description.
    #[test]
    fn test_verify_reads_every_record_back() {
        let root = temp_dir();
        let db = crate::Database::open(root.join("db")).unwrap();
        let body = "x".repeat(20_000);
        let rid = db
            .content()
            .create(
                crate::Entity::new("page")
                    .field("body", body.as_str())
                    .path("/a"),
            )
            .unwrap();
        let _ = db.content().publish(rid).unwrap();
        let to = root.join("backup");
        let info = db.backup(&to).unwrap();
        drop(db);
        verify(&to, &info).unwrap();

        let other = BackupInfo {
            position: Position(info.position.get() + 1),
            ..info
        };
        assert!(verify(&to, &other).is_err());

        let dump = largest(&under(&to.join(BASE), "content/store.dump"));
        let mut bytes = fs::read(&dump).unwrap();
        let at = bytes.len() / 2;
        bytes[at] ^= 0x55;
        fs::write(&dump, bytes).unwrap();
        assert!(matches!(
            verify(&to, &info),
            Err(Error::LogDamaged { .. }
                | Error::Unreadable { .. }
                | Error::Corrupt { .. }
                | Error::Storage { .. })
        ));
        let _ = fs::remove_dir_all(root);
    }

    /// One change a test writer made while a first backup ran, with the
    /// position of the commit that made it.
    #[derive(Clone)]
    enum Change {
        Create {
            rid: crate::EntityId,
            path: String,
            title: String,
        },
        Retitle {
            rid: crate::EntityId,
            title: String,
        },
        /// A page in the space `late`, which job 2 defines.
        SpacePage(String),
        #[cfg(feature = "auth")]
        SignUp(String),
    }

    /// A database of `pages` published pages with 2 KiB bodies, and the
    /// changes that made them (at position 0: before any backup).
    fn seeded(root: &Path, pages: usize) -> (crate::Database, Vec<(Seq, Change)>) {
        let db = crate::Database::open(root.join("db")).unwrap();
        let body = "b".repeat(2048);
        let mut made = Vec::new();
        for chunk in 0..pages.div_ceil(50) {
            let from = chunk * 50;
            let to = pages.min(from + 50);
            let rids = db
                .commit(|tx| {
                    let mut rids = Vec::new();
                    for i in from..to {
                        rids.push(
                            tx.content().put(
                                crate::Entity::new("page")
                                    .field("title", format!("s{i}").as_str())
                                    .field("body", body.as_str())
                                    .path(format!("/s/{i}")),
                            )?,
                        );
                    }
                    Ok(rids)
                })
                .unwrap();
            for (i, rid) in (from..to).zip(rids) {
                made.push((
                    0,
                    Change::Create {
                        rid,
                        path: format!("/s/{i}"),
                        title: format!("s{i}"),
                    },
                ));
            }
        }
        (db, made)
    }

    /// The changes job `job` of a test writer makes: a new page and a new
    /// title for a seeded one (and, every third job, an account), each
    /// with the position of its commit.
    fn job(
        db: &crate::Database,
        job: usize,
        seeded: &[(Seq, Change)],
        out: &mut Vec<(Seq, Change)>,
    ) {
        let path = format!("/w/{job}");
        let title = format!("w{job}");
        let rid = db
            .content()
            .put(
                crate::Entity::new("page")
                    .field("title", title.as_str())
                    .path(path.as_str()),
            )
            .unwrap();
        out.push((db.core().visible(), Change::Create { rid, path, title }));
        let Change::Create { rid, .. } = &seeded[(job * 7) % seeded.len()].1 else {
            unreachable!()
        };
        let title = format!("u{job}");
        db.content()
            .save_draft(*rid, crate::Patch::new().set("title", title.as_str()))
            .unwrap();
        out.push((db.core().visible(), Change::Retitle { rid: *rid, title }));
        let _ = db.content().publish(*rid).unwrap();
        // A store created while the backup copies the others.
        if job == 2 {
            db.define_space("late", crate::SpaceSpec::new(crate::Locale::EN))
                .unwrap();
            let path = "/late".to_owned();
            let _ = db
                .content_space("late")
                .unwrap()
                .put(crate::Entity::new("page").path(path.as_str()))
                .unwrap();
            out.push((db.core().visible(), Change::SpacePage(path)));
        }
        #[cfg(feature = "auth")]
        if job % 3 == 0 {
            let who = format!("user{job}@example.test");
            let _ = db
                .auth()
                .sign_up(&who, "generated test password 1")
                .unwrap();
            out.push((db.core().visible(), Change::SignUp(who)));
        }
    }

    /// Check that `db` holds exactly the changes up to position `at`.
    fn holds_through(db: &crate::Database, changes: &[(Seq, Change)], at: Seq) {
        let mut titles = std::collections::BTreeMap::new();
        for (seq, change) in changes {
            match change {
                Change::Create { rid, path, title } => {
                    let draft = db.content().draft(*rid).ok().flatten();
                    let routed = db
                        .content()
                        .resolve(crate::DEFAULT_SITE, path)
                        .unwrap()
                        .is_some();
                    if *seq <= at {
                        assert!(draft.is_some() && routed, "{path} missing at {at}");
                        let _ = titles.insert(*rid, title.clone());
                    } else {
                        assert!(draft.is_none() && !routed, "{path} present at {at}");
                    }
                }
                Change::Retitle { rid, title } => {
                    if *seq <= at {
                        let _ = titles.insert(*rid, title.clone());
                    }
                }
                Change::SpacePage(path) => {
                    let routed = db.content_space("late").is_ok_and(|space| {
                        space.resolve(crate::DEFAULT_SITE, path).unwrap().is_some()
                    });
                    assert_eq!(routed, *seq <= at, "late {path} at {at}");
                }
                #[cfg(feature = "auth")]
                Change::SignUp(who) => {
                    let check = db
                        .auth()
                        .verify_password(who, "generated test password 1")
                        .unwrap();
                    let found = matches!(check, crate::PasswordCheck::Verified(_));
                    assert_eq!(found, *seq <= at, "{who} at {at}");
                }
            }
        }
        for (rid, title) in titles {
            let draft = db.content().draft(rid).unwrap().unwrap();
            let held = draft.field("title").and_then(crate::Value::as_text);
            assert_eq!(held, Some(title.as_str()), "at {at}");
        }
    }

    /// Restore `backup` at `point` and check it holds exactly the changes
    /// up to `at`.
    fn restores_through(
        root: &Path,
        backup: &Path,
        point: RestorePoint,
        changes: &[(Seq, Change)],
        at: Seq,
    ) {
        let into = root.join(format!("restored-{}", id_forge::ulid::Ulid::new()));
        let position = restore(backup, &into, point).unwrap();
        assert_eq!(position.get(), at);
        let db = crate::Database::open(&into).unwrap();
        holds_through(&db, changes, at);
        drop(db);
        let _ = fs::remove_dir_all(into);
    }

    /// Run a first backup of `db` into `to` while a writer thread makes
    /// the changes of one [`job`] after each of the first `jobs` pages the
    /// dump reads; `between(job)` runs on the writer after each job. Each
    /// job must be acknowledged within ten seconds: writes go on while the
    /// backup copies. Returns the backup and the changes made.
    fn backup_while_writing(
        db: &crate::Database,
        root: &Path,
        to: &Path,
        jobs: usize,
        seeded: &[(Seq, Change)],
        between: impl Fn(usize) + Send + Sync,
    ) -> (BackupInfo, Vec<(Seq, Change)>) {
        use std::sync::mpsc;
        let (ask, asked) = mpsc::channel::<usize>();
        let (done, acked) = mpsc::channel::<()>();
        let mut fired = 0;
        let mut late = false;
        let late_seen = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let late_flag = late_seen.clone();
        crate::engine::dump_hook::set(root, move |_| {
            if fired >= jobs || late {
                return;
            }
            fired += 1;
            if ask.send(fired).is_err() || acked.recv_timeout(Duration::from_secs(10)).is_err() {
                late = true;
                late_flag.store(true, Ordering::Release);
            }
        });
        let (info, changes) = std::thread::scope(|scope| {
            let between = &between;
            let writer = scope.spawn(move || {
                let mut changes = Vec::new();
                while let Ok(n) = asked.recv() {
                    job(db, n, seeded, &mut changes);
                    between(n);
                    if done.send(()).is_err() {
                        break;
                    }
                }
                changes
            });
            let info = db.backup(to);
            crate::engine::dump_hook::clear(root);
            (info, writer.join().unwrap())
        });
        assert!(
            !late_seen.load(Ordering::Acquire),
            "a write waited for the backup's copy"
        );
        (info.unwrap(), changes)
    }

    /// A first backup copies the stores while writes go on: each store as
    /// it was at the backup's base, whatever the writes since changed,
    /// created, or deleted, and the log from below every store's mark. It
    /// restores to exactly the base, to exactly each commit made during the
    /// copy, and to the last commit acknowledged before the backup
    /// returned.
    #[test]
    fn test_a_first_backup_under_writes_restores_to_each_commit() {
        let root = temp_dir();
        let (db, mut changes) = seeded(&root, 300);
        let to = root.join("backup");
        let (info, during) = backup_while_writing(&db, &root, &to, 12, &changes, |_| {});
        assert!(!info.incremental());
        // A job after each page the dump read, three at least.
        assert!(during.len() >= 6, "{}", during.len());
        let base = info.base().get();
        // Every write during the copy came after the base, and before the
        // last commit the backup holds.
        assert!(during.iter().all(|(seq, _)| *seq > base));
        let last = during.iter().map(|(seq, _)| *seq).max().unwrap();
        assert!(info.position().get() >= last);
        let manifest = Manifest::read(&to).unwrap().unwrap();
        assert!(
            manifest.from < manifest.base,
            "the archive starts below the base"
        );
        changes.extend(during.iter().cloned());
        drop(db);
        verify(&to, &info).unwrap();

        restores_through(
            &root,
            &to,
            RestorePoint::Position(Position(base)),
            &changes,
            base,
        );
        for (seq, _) in during.iter().step_by(5) {
            restores_through(
                &root,
                &to,
                RestorePoint::Position(Position(*seq)),
                &changes,
                *seq,
            );
        }
        restores_through(
            &root,
            &to,
            RestorePoint::Latest,
            &changes,
            info.position().get(),
        );
        // Nothing before the base: the stores hold it.
        assert!(
            restore(
                &to,
                root.join("early"),
                RestorePoint::Position(Position(base - 1))
            )
            .is_err()
        );
        let _ = fs::remove_dir_all(root);
    }

    /// An account erased while a first backup copies stays erased in a
    /// restore to the backup's base, though the stores were copied as they
    /// were before the erasure: the key file, copied at the end, no longer
    /// holds the account's data key, and the restore applies the erasure
    /// again from the log. Its session, API key, and identifier give
    /// nothing back.
    #[cfg(feature = "auth")]
    #[test]
    fn test_an_erasure_during_a_first_backup_stays_in_a_restore_to_its_base() {
        use crate::{ApiKeyCheck, SessionSpec, Validation};
        let root = temp_dir();
        let (db, changes) = seeded(&root, 300);
        let password = "an erased account's password";
        let ann = db.auth().sign_up("ann@example.com", password).unwrap();
        let token = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
        let key = db
            .auth()
            .create_api_key(ann, &["posts:write"], None)
            .unwrap();
        let to = root.join("backup");
        let erased = std::sync::atomic::AtomicU64::new(0);
        let (info, _) = backup_while_writing(&db, &root, &to, 2, &changes, |n| {
            if n == 1 {
                db.auth().erase_account(ann).unwrap();
                erased.store(db.position().get(), Ordering::Release);
            }
        });
        let erased = erased.load(Ordering::Acquire);
        assert!(info.base().get() < erased && erased <= info.position().get());
        drop(db);
        for point in [RestorePoint::Position(info.base()), RestorePoint::Latest] {
            let into = root.join(format!("restored-{point:?}"));
            let _ = restore(&to, &into, point).unwrap();
            for _ in 0..2 {
                let db = crate::Database::open(&into).unwrap();
                assert!(db.auth().account(ann).unwrap().is_none(), "{point:?}");
                assert!(
                    !matches!(db.auth().validate(&token).unwrap(), Validation::Valid(_)),
                    "{point:?}: the erased account's session is valid again"
                );
                assert!(
                    !matches!(
                        db.auth().validate_api_key(key.as_str()).unwrap(),
                        ApiKeyCheck::Valid { .. }
                    ),
                    "{point:?}: the erased account's API key is valid again"
                );
            }
            // The identifier is free again.
            let db = crate::Database::open(&into).unwrap();
            let _ = db.auth().sign_up("ann@example.com", password).unwrap();
        }
        let _ = fs::remove_dir_all(root);
    }

    /// A seal that starts while a later backup runs does not wait for it:
    /// it returns at once, the backup ends with `Invalid` at its next step,
    /// and the directory restores whole to its last finished pass, with the
    /// damaged slot's whole copy kept.
    #[cfg(feature = "auth")]
    #[test]
    fn test_a_seal_never_waits_for_a_later_backup() {
        use std::sync::mpsc;
        let root = temp_dir();
        let dir = root.join("db");
        let to = root.join("backup");
        let password = "a password for the seal test";
        let ann = {
            let db = crate::Database::open(&dir).unwrap();
            let ann = db.auth().sign_up("ann@example.com", password).unwrap();
            let _ = db.auth().sign_up("bob@example.com", password).unwrap();
            let _ = db.backup(&to).unwrap();
            ann
        };
        let path = dir.join("auth").join("account-keys");
        let mut bytes = fs::read(&path).unwrap();
        let n = (0..(bytes.len() - 16) / 96)
            .find(|n| bytes[16 + n * 96..32 + n * 96] == ann.as_bytes()[..])
            .unwrap();
        let whole = bytes[16 + n * 96..16 + (n + 1) * 96].to_vec();
        bytes[16 + n * 96 + 40] ^= 1;
        fs::write(&path, &bytes).unwrap();
        let db = crate::Database::open(&dir).unwrap();
        let _ = db
            .content()
            .put(crate::Entity::new("page").path("/since"))
            .unwrap();
        let since = db.position();
        let (ask, asked) = std::sync::mpsc::channel::<()>();
        let (done, acked) = mpsc::channel::<()>();
        TEST_BEFORE_TAIL.with(|cell| {
            *cell.borrow_mut() = Some(Box::new(move || {
                ask.send(()).unwrap();
                acked.recv().unwrap();
            }));
        });
        let result = std::thread::scope(|scope| {
            let db = &db;
            let sealing = scope.spawn(move || {
                asked.recv().unwrap();
                // The backup waits in its hook: the seal must not.
                db.seal().unwrap();
                done.send(()).unwrap();
            });
            let result = db.backup(&to);
            TEST_BEFORE_TAIL.with(|cell| drop(cell.borrow_mut().take()));
            sealing.join().unwrap();
            result
        });
        assert!(db.is_sealed());
        match result {
            Err(Error::Invalid {
                field: "backup",
                reason,
            }) => {
                assert!(reason.contains("sealed or unsealed"), "{reason}");
            }
            other => panic!("{other:?}"),
        }
        drop(db);
        let restored = root.join("restored");
        let at = restore(&to, &restored, RestorePoint::Latest).unwrap();
        assert!(at >= since, "{at:?} < {since:?}");
        let copy = fs::read(to.join(BASE).join("auth").join("account-keys")).unwrap();
        assert_eq!(copy[16 + n * 96..16 + (n + 1) * 96], whole[..]);
        // The passes before the seal reached the page, and the slot kept
        // whole gives ann her key.
        let back = crate::Database::open(&restored).unwrap();
        assert!(matches!(
            back.auth().verify_password("ann@example.com", password),
            Ok(crate::PasswordCheck::Verified(_))
        ));
        drop(back);
        let _ = fs::remove_dir_all(root);
    }

    /// A seal or an unseal landing while a first backup copies fails the
    /// backup: its files would disagree with its log on what is sealed.
    /// The failed backup removes what it wrote, and one taken again into
    /// the same directory works.
    #[cfg(feature = "auth")]
    #[test]
    fn test_a_seal_during_a_first_backup_fails_it() {
        use std::sync::mpsc;
        let root = temp_dir();
        let (db, _) = seeded(&root, 300);
        for (n, to) in ["sealed-during", "unsealed-during"].into_iter().enumerate() {
            let to = root.join(to);
            let (ask, asked) = std::sync::mpsc::channel::<()>();
            let (done, acked) = mpsc::channel::<()>();
            let mut fired = false;
            crate::engine::dump_hook::set(&root, move |_| {
                if !fired {
                    fired = true;
                    let _ = ask.send(());
                    let _ = acked.recv_timeout(Duration::from_secs(30));
                }
            });
            let result = std::thread::scope(|scope| {
                let db = &db;
                let _ = scope.spawn(move || {
                    if asked.recv().is_ok() {
                        if n == 0 {
                            db.seal().unwrap();
                        } else {
                            db.unseal().unwrap();
                        }
                        let _ = done.send(());
                    }
                });
                let result = db.backup(&to);
                crate::engine::dump_hook::clear(&root);
                result
            });
            assert!(
                matches!(
                    result,
                    Err(Error::Invalid {
                        field: "backup",
                        ..
                    })
                ),
                "{n}: {result:?}"
            );
            // The failed backup took away what it wrote, so the directory
            // takes a first backup again, and with nothing changing it
            // works.
            assert!(!holds_more_than_its_lock(&to).unwrap(), "{n}");
            let info = db.backup(&to).unwrap();
            assert!(!info.incremental());
            verify(&to, &info).unwrap();
        }
        drop(db);
        let _ = fs::remove_dir_all(root);
    }

    /// Commits made after a backup's last copy pass, just before writes
    /// are held for the log tail, are in the backup, first and later alike:
    /// it reads back to the commit it names, and restores to it.
    #[test]
    fn test_commits_just_before_the_tail_are_in_the_backup() {
        use std::sync::mpsc;
        let root = temp_dir();
        let (db, _) = seeded(&root, 100);
        let to = root.join("backup");
        for round in 0..2 {
            let (ask, asked) = std::sync::mpsc::channel::<()>();
            let (done, acked) = mpsc::channel::<()>();
            TEST_BEFORE_TAIL.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move || {
                    ask.send(()).unwrap();
                    acked.recv().unwrap();
                }));
            });
            let info = std::thread::scope(|scope| {
                let db = &db;
                let _ = scope.spawn(move || {
                    while asked.recv().is_ok() {
                        for i in 0..3 {
                            let _ = db
                                .content()
                                .put(crate::Entity::new("page").path(format!("/tail/{round}/{i}")))
                                .unwrap();
                        }
                        let _ = done.send(());
                    }
                });
                let info = db.backup(&to);
                TEST_BEFORE_TAIL.with(|cell| drop(cell.borrow_mut().take()));
                info.unwrap()
            });
            assert_eq!(info.incremental(), round == 1);
            assert_eq!(info.position().get(), db.core().visible());
            verify(&to, &info).unwrap();
            let into = root.join(format!("restored-{round}"));
            assert_eq!(
                restore(&to, &into, RestorePoint::Latest).unwrap(),
                info.position()
            );
            let restored = crate::Database::open(&into).unwrap();
            assert!(
                restored
                    .content()
                    .resolve(crate::DEFAULT_SITE, &format!("/tail/{round}/2"))
                    .unwrap()
                    .is_some()
            );
        }
        drop(db);
        let _ = fs::remove_dir_all(root);
    }

    /// A checkpoint landing while a first backup copies neither waits for
    /// it nor cuts the log records the backup still copies; the backup
    /// restores to its base and to every commit after, and once it is done
    /// the next checkpoint cuts the log again.
    #[test]
    fn test_a_checkpoint_during_a_first_backup_keeps_what_it_copies() {
        let root = temp_dir();
        let (db, mut changes) = seeded(&root, 300);
        let start = db.core().log_start().unwrap().unwrap();
        let to = root.join("backup");
        let cut = std::sync::atomic::AtomicU64::new(0);
        let (info, during) = backup_while_writing(&db, &root, &to, 8, &changes, |n| {
            if n == 3 {
                db.checkpoint_now().unwrap();
                cut.store(db.core().log_start().unwrap().unwrap(), Ordering::Release);
            }
        });
        // The checkpoint ran mid-copy and left the log where it was pinned.
        assert_eq!(cut.load(Ordering::Acquire), start);
        let base = info.base().get();
        changes.extend(during.iter().cloned());
        db.checkpoint_now().unwrap();
        assert!(db.core().log_start().unwrap().unwrap() > start);
        drop(db);
        verify(&to, &info).unwrap();
        restores_through(
            &root,
            &to,
            RestorePoint::Position(Position(base)),
            &changes,
            base,
        );
        restores_through(
            &root,
            &to,
            RestorePoint::Latest,
            &changes,
            info.position().get(),
        );
        let _ = fs::remove_dir_all(root);
    }

    /// A first backup whose dump would keep more than its cap of the
    /// values writes replaced copies again with writes held, into the
    /// emptied directory, and writes the manifest format of a backup
    /// whose archive starts at its base.
    #[test]
    fn test_a_first_backup_past_its_cap_copies_with_writes_held() {
        let root = temp_dir();
        let (db, mut changes) = seeded(&root, 300);
        let to = root.join("backup");
        TEST_CAP.with(|cap| cap.set(Some(1024)));
        // One job: the copy again with writes held reads pages too.
        let (info, during) = backup_while_writing(&db, &root, &to, 1, &changes, |_| {});
        TEST_CAP.with(|cap| cap.set(None));
        let last = during.iter().map(|(seq, _)| *seq).max().unwrap();
        assert!(info.base().get() >= last, "the base came after the writes");
        // All of the hold was the copy.
        let steps = info.held_steps();
        assert_eq!(steps.copy(), info.held());
        assert_eq!(steps.base() + steps.freeze() + steps.keys(), Duration::ZERO);
        let manifest = fs::read(to.join(MANIFEST)).unwrap();
        assert_eq!(manifest[8..10], FORMAT.to_le_bytes());
        changes.extend(during.iter().cloned());
        drop(db);
        verify(&to, &info).unwrap();
        restores_through(
            &root,
            &to,
            RestorePoint::Latest,
            &changes,
            info.position().get(),
        );
        let _ = fs::remove_dir_all(root);
    }

    /// A backup in the layout before 0.9.52 (format 1: the archive starts
    /// at the base) takes later backups and restores; the manifest formats
    /// read back as written, and one whose archive would start past its
    /// base is refused.
    #[test]
    fn test_a_format_1_backup_still_takes_later_backups_and_restores() {
        let root = temp_dir();
        let (db, mut changes) = seeded(&root, 40);
        let to = root.join("backup");
        TEST_FROZEN.with(|frozen| frozen.set(true));
        let first = db.backup(&to).unwrap();
        TEST_FROZEN.with(|frozen| frozen.set(false));
        let manifest = fs::read(to.join(MANIFEST)).unwrap();
        assert_eq!(manifest[8..10], FORMAT.to_le_bytes());
        let mut more = Vec::new();
        job(&db, 1, &changes, &mut more);
        changes.extend(more);
        let later = db.backup(&to).unwrap();
        assert!(later.incremental());
        assert_eq!(later.base(), first.base());
        assert_eq!(
            fs::read(to.join(MANIFEST)).unwrap()[8..10],
            FORMAT.to_le_bytes()
        );
        drop(db);
        verify(&to, &later).unwrap();
        restores_through(
            &root,
            &to,
            RestorePoint::Latest,
            &changes,
            later.position().get(),
        );

        for (base, from) in [(9, 9), (9, 4)] {
            let manifest = Manifest {
                base,
                from,
                holds_key: false,
                items: vec![(ITEM_FILE, "core/catalog.ckpt".to_owned())],
            };
            let bytes = manifest.encode().unwrap();
            let format = if from == base { FORMAT } else { FORMAT_FROM };
            assert_eq!(bytes[8..10], format.to_le_bytes());
            let back = Manifest::decode(&bytes).unwrap();
            assert_eq!((back.base, back.from), (base, from));
        }
        let past = Manifest {
            base: 4,
            from: 9,
            holds_key: false,
            items: Vec::new(),
        };
        assert!(Manifest::decode(&past.encode().unwrap()).is_err());
        let _ = fs::remove_dir_all(root);
    }

    /// A later backup into a directory whose last commit a checkpoint has
    /// dropped from the log is refused before writes wait, and the
    /// directory is left as it was.
    #[test]
    fn test_a_later_backup_the_log_moved_past_fails_before_writes_wait() {
        let root = temp_dir();
        let (db, changes) = seeded(&root, 20);
        let to = root.join("backup");
        let first = db.backup(&to).unwrap();
        let mut more = Vec::new();
        job(&db, 1, &changes, &mut more);
        db.checkpoint_now().unwrap();
        job(&db, 2, &changes, &mut more);
        let manifest = fs::read(to.join(MANIFEST)).unwrap();
        let freezes = db.core().freezes.load(Ordering::Relaxed);
        assert!(matches!(db.backup(&to), Err(Error::Invalid { .. })));
        assert_eq!(db.core().freezes.load(Ordering::Relaxed), freezes);
        assert_eq!(fs::read(to.join(MANIFEST)).unwrap(), manifest);
        drop(db);
        verify(&to, &first).unwrap();
        let _ = fs::remove_dir_all(root);
    }

    /// Pacing stops for good once the stores keep more than half their
    /// cap: 4 MiB at 4 MiB/s takes about a second paced, while 8 MiB takes
    /// a fraction of that once the kept values are past half the cap.
    #[test]
    fn test_pacing_stops_past_half_the_cap() {
        let rate = Some(4 << 20);
        let kept = Kept::new(1000);
        let paced = Instant::now();
        let mut pace = Pace::new(rate, Some(Arc::clone(&kept)));
        for _ in 0..4 {
            pace.wrote(1 << 20);
        }
        let paced = paced.elapsed();
        assert!(paced >= Duration::from_millis(500), "{paced:?}");
        kept.add(400);
        assert!(!kept.past_half());
        kept.add(101);
        assert!(kept.past_half());
        let unpaced = Instant::now();
        let mut pace = Pace::new(rate, Some(kept));
        for _ in 0..8 {
            pace.wrote(1 << 20);
        }
        assert!(pace.rate.is_none());
        let unpaced = unpaced.elapsed();
        assert!(unpaced < Duration::from_millis(250), "{unpaced:?}");
    }

    /// A later backup keeps the log from the archive's last record on for
    /// as long as it runs: a checkpoint between its copy passes and its
    /// tail, one that would cut that record, leaves it, and the backup
    /// holds every commit to the one it names.
    #[test]
    fn test_a_checkpoint_during_a_later_backup_keeps_its_place() {
        use std::sync::mpsc;
        let root = temp_dir();
        let (db, changes) = seeded(&root, 20);
        let to = root.join("backup");
        let _ = db.backup(&to).unwrap();
        let mut more = Vec::new();
        job(&db, 1, &changes, &mut more);
        let (ask, asked) = std::sync::mpsc::channel::<()>();
        let (done, acked) = mpsc::channel::<()>();
        TEST_BEFORE_TAIL.with(|cell| {
            *cell.borrow_mut() = Some(Box::new(move || {
                ask.send(()).unwrap();
                acked.recv().unwrap();
            }));
        });
        let info = std::thread::scope(|scope| {
            let (db, changes) = (&db, &changes);
            let _ = scope.spawn(move || {
                let mut more = Vec::new();
                while asked.recv().is_ok() {
                    job(db, 2, changes, &mut more);
                    db.checkpoint_now().unwrap();
                    job(db, 3, changes, &mut more);
                    let _ = done.send(());
                }
            });
            let info = db.backup(&to);
            TEST_BEFORE_TAIL.with(|cell| drop(cell.borrow_mut().take()));
            info
        })
        .unwrap();
        assert!(info.incremental());
        assert_eq!(info.position().get(), db.core().visible());
        drop(db);
        verify(&to, &info).unwrap();
        assert_eq!(
            restore(&to, root.join("restored"), RestorePoint::Latest).unwrap(),
            info.position()
        );
        let _ = fs::remove_dir_all(root);
    }

    /// `compact` promises that no record written before it stays in the
    /// log: while a first backup has the log pinned it waits for the pin,
    /// then cuts the log.
    #[test]
    fn test_compact_waits_for_a_first_backup_copying_the_log() {
        let root = temp_dir();
        let (db, _) = seeded(&root, 20);
        let start = db.core().log_start().unwrap().unwrap();
        let pin = {
            let _checkpoints = db.core().hold_checkpoints();
            db.core().pin_log(start)
        };
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            let compact = scope.spawn(|| {
                db.compact().unwrap();
                done.store(true, Ordering::Release);
            });
            std::thread::sleep(Duration::from_millis(300));
            assert!(!done.load(Ordering::Acquire), "compact did not wait");
            assert_eq!(db.core().log_start().unwrap().unwrap(), start);
            drop(pin);
            compact.join().unwrap();
        });
        assert!(db.core().log_start().unwrap().unwrap() > start);
        drop(db);
        let _ = fs::remove_dir_all(root);
    }

    /// A later backup of `db` into `to`, with `act` run on another thread
    /// at each step writes are not held (the backup waits for it), and the
    /// backup ended at `stop`, as by a failed write (a full disk).
    #[cfg(feature = "auth")]
    fn backup_stepping(
        db: &crate::Database,
        to: &Path,
        act: impl Fn(&crate::Database, Step) + Send,
        stop: Option<Step>,
    ) -> Result<BackupInfo> {
        use std::sync::mpsc;
        let (ask, asked) = mpsc::channel::<Step>();
        let (done, acked) = mpsc::channel::<()>();
        TEST_STEP.with(|cell| {
            *cell.borrow_mut() = Some(Box::new(move |at| {
                if !matches!(at, Step::Frozen | Step::FrozenKeys | Step::BeforeManifest) {
                    ask.send(at).unwrap();
                    acked.recv().unwrap();
                }
                if Some(at) == stop {
                    return Err(Error::storage(
                        "a test stop",
                        std::io::Error::other("no space left on the device"),
                    ));
                }
                Ok(())
            }));
        });
        std::thread::scope(|scope| {
            let worker = scope.spawn(move || {
                while let Ok(at) = asked.recv() {
                    act(db, at);
                    done.send(()).unwrap();
                }
            });
            let result = db.backup(to);
            TEST_STEP.with(|cell| drop(cell.borrow_mut().take()));
            worker.join().unwrap();
            result
        })
    }

    /// The slot of the data key file `bytes` that names `account`.
    #[cfg(feature = "auth")]
    fn slot_of(bytes: &[u8], account: crate::AccountId) -> Option<usize> {
        (0..(bytes.len() - 16) / 96)
            .find(|n| bytes[16 + n * 96..32 + n * 96] == account.as_bytes()[..])
    }

    /// Whether `identifier` signs in on `db` with `password`: `Some(true)`,
    /// `Some(false)` when there is no such account, `None` when its record
    /// cannot be read.
    #[cfg(feature = "auth")]
    fn signs_in(db: &crate::Database, identifier: &str, password: &str) -> Option<bool> {
        match db.auth().verify_password(identifier, password) {
            Ok(crate::PasswordCheck::Verified(_)) => Some(true),
            Ok(crate::PasswordCheck::Failed) => Some(false),
            Ok(other) => panic!("{identifier}: {other:?}"),
            Err(err) if err.is_corrupt() => None,
            Err(err) => panic!("{identifier}: {err}"),
        }
    }

    #[cfg(feature = "auth")]
    const STEP_PASSWORD: &str = "a password for the step tests";

    /// A copy of the directory tree `from` at `to`.
    #[cfg(feature = "auth")]
    fn copy_tree(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let to = to.join(entry.file_name());
            if entry.path().is_dir() {
                copy_tree(&entry.path(), &to);
            } else {
                let _ = fs::copy(entry.path(), to).unwrap();
            }
        }
    }

    /// Ann is banned (or, after a new password, erased) at every step of a
    /// later backup, which then stops at every later step, or finishes. The
    /// directory, with ann's slot damaged where it was at the first
    /// backup's point, restored to that point: the open is refused exactly
    /// when the directory's log holds a change to ann that the replay must
    /// apply (the ban; the new password with no erasure after it), and
    /// otherwise opens as the log leaves ann (not banned, signing in with
    /// her password once her slot is repaired; erased). Never the account
    /// at the point with a later change in the log lost.
    #[cfg(feature = "auth")]
    fn stopped_backup_table(erase: bool) {
        let root = temp_dir();
        let (live, first, whole) = (root.join("live"), root.join("first"), root.join("whole"));
        let (ann, point, slot) = {
            let db = crate::open(&live).unwrap();
            let ann = db.auth().sign_up("ann@example.com", STEP_PASSWORD).unwrap();
            let _ = db.auth().sign_up("bob@example.com", STEP_PASSWORD).unwrap();
            // Ann's slot whole, for a repair; taken first, as a first backup
            // into a directory may let the log go past an earlier one.
            let _ = db.backup(&whole).unwrap();
            let point = db.backup(&first).unwrap().position();
            let keys = fs::read(first.join("base").join("auth").join("account-keys")).unwrap();
            let slot = slot_of(&keys, ann).unwrap();
            (ann, point, slot)
        };
        let mut order = Vec::new();
        for n in 0..3 {
            order.extend([Step::BeforeKeys(n), Step::AfterKeys(n), Step::AfterLog(n)]);
        }
        order.extend([Step::Frozen, Step::FrozenKeys, Step::BeforeManifest]);
        let mut cases = Vec::new();
        for at in 0..9 {
            for stop in order[at..].iter().copied().map(Some).chain([None]) {
                cases.push((order[at], stop));
            }
        }
        assert_eq!(cases.len(), 81);
        let outcomes = side_by_side(cases.len(), |i| {
            let (at, stop) = cases[i];
            let case = root.join(format!("case-{i}"));
            let (db_dir, to) = (case.join("db"), case.join("to"));
            copy_tree(&live, &db_dir);
            copy_tree(&first, &to);
            let db = crate::open(&db_dir).unwrap();
            // Made with the database open: a close lets the log go.
            let changed = if erase {
                let hash = db.auth().hash_password("a later password").unwrap();
                db.auth().set_password(ann, &hash).unwrap();
                Some(db.position())
            } else {
                None
            };
            let result = backup_stepping(
                &db,
                &to,
                move |db, step| {
                    if step == at {
                        if erase {
                            db.auth().erase_account(ann).unwrap();
                        } else {
                            db.auth()
                                .set_standing(ann, crate::Standing::Banned { reason: 7 }, None)
                                .unwrap();
                        }
                    }
                },
                stop,
            );
            // An erasure lets the log go past the directory's last step,
            // so a backup it runs across can fail with no stop as well.
            if !erase || stop.is_some() {
                assert_eq!(
                    result.is_ok(),
                    stop.is_none(),
                    "{at:?} {stop:?}: {result:?}"
                );
            }
            drop(db);
            // What the directory's log holds, read from a copy with the
            // slot whole.
            let clean = case.join("clean");
            copy_tree(&to, &clean);
            // The record takes it (to its end, which a stop between the
            // last log sync and the record leaves at the pass before).
            let _ = restore(&clean, case.join("checked"), RestorePoint::Latest).unwrap();
            // What the whole log holds, as the replay below reads it.
            for file in [rec::RECORD_FILE, rec::PENDING_FILE] {
                rec::remove_synced(&clean.join(file)).unwrap();
            }
            let latest = case.join("latest");
            let _ = restore_unauthenticated(&clean, &latest, RestorePoint::Latest).unwrap();
            let _ = crate::reauthenticate(&latest, crate::Keys::default()).unwrap();
            let (in_log, changed_in_log) = {
                let db = crate::open(&latest).unwrap();
                let changed_in_log = changed.is_none_or(|at| db.position() >= at);
                let in_log = if erase {
                    // Still stored, its slot cleared, when the key file
                    // was copied after the erasure and the log not.
                    matches!(db.auth().account(ann), Ok(None))
                } else {
                    db.auth().standing(ann).unwrap() == Some(crate::Standing::Banned { reason: 7 })
                };
                (in_log, changed_in_log)
            };
            let copy = to.join("base").join("auth").join("account-keys");
            let mut bytes = fs::read(&copy).unwrap();
            bytes[16 + slot * 96..32 + slot * 96].copy_from_slice(ann.as_bytes());
            bytes[16 + slot * 96 + 50] ^= 1;
            fs::write(&copy, bytes).unwrap();
            let back = case.join("back");
            let opened = rec::open_changed_backup(&to, &back, RestorePoint::Position(point));
            // A refusal is right when the log holds the ban, or holds the
            // new password and not the erasure.
            let must_refuse = if erase {
                changed_in_log && !in_log
            } else {
                in_log
            };
            let refused = matches!(opened, Err(Error::RestoreRefused { .. }));
            let right = match opened {
                Err(Error::RestoreRefused { account, .. }) => account == ann && must_refuse,
                Ok(db) if !must_refuse && erase && in_log => {
                    db.auth().account(ann).unwrap().is_none()
                }
                Ok(db) if !must_refuse => {
                    let _ = db.auth().repair_data_key_slot(ann, &whole).unwrap();
                    signs_in(&db, "ann@example.com", STEP_PASSWORD) == Some(true)
                        && db.auth().standing(ann).unwrap() == Some(crate::Standing::Active)
                }
                Ok(_) => false,
                Err(err) => panic!("{at:?} {stop:?}: {err}"),
            };
            fs::remove_dir_all(&case).unwrap();
            (right, refused, at, stop, in_log)
        });
        let _ = fs::remove_dir_all(root);
        assert_eq!(outcomes.len(), 81);
        let bad: Vec<_> = outcomes
            .iter()
            .filter(|o| !o.0)
            .map(|&(_, _, at, stop, in_log)| (at, stop, in_log))
            .collect();
        let refusals = outcomes.iter().filter(|o| o.1).count();
        assert!(bad.is_empty(), "{} wrong of 81: {bad:?}", bad.len());
        // Both answers occur in the table.
        assert!(refusals > 0 && refusals < 81, "{refusals} refusals of 81");
    }

    #[cfg(feature = "auth")]
    #[test]
    fn test_a_ban_during_a_stopped_backup_is_refused_or_applied() {
        stopped_backup_table(false);
    }

    #[cfg(feature = "auth")]
    #[test]
    fn test_an_erasure_during_a_stopped_backup_is_refused_or_applied() {
        stopped_backup_table(true);
    }

    /// Ann is erased and Bob signs up into her slot after a pass read its
    /// commit, and the backup stops after the key copy, before either
    /// commit is in the directory's log. Its restore has Ann's record and
    /// Bob's slot under her number: Ann reads as damaged and is erased by
    /// id, and a later sign-up, Bob's own included, takes another slot.
    /// The next backup into the directory finishes, and its restore has
    /// Bob and not Ann.
    #[cfg(feature = "auth")]
    #[test]
    fn test_a_slot_reused_while_a_backup_stops_restores_either_way() {
        let root = temp_dir();
        let (dir, to) = (root.join("db"), root.join("backup"));
        let db = crate::Database::open(&dir).unwrap();
        let ann = db.auth().sign_up("ann@example.com", STEP_PASSWORD).unwrap();
        let _ = db.backup(&to).unwrap();
        let live = dir.join("auth").join("account-keys");
        let n = slot_of(&fs::read(&live).unwrap(), ann).unwrap();
        let result = backup_stepping(
            &db,
            &to,
            |db, at| {
                if at == Step::BeforeKeys(0) {
                    db.auth().erase_account(ann).unwrap();
                    let _ = db.auth().sign_up("bob@example.com", STEP_PASSWORD).unwrap();
                }
            },
            Some(Step::AfterKeys(0)),
        );
        assert!(matches!(result, Err(Error::Storage { .. })), "{result:?}");
        let Ok(crate::PasswordCheck::Verified(bob)) =
            db.auth().verify_password("bob@example.com", STEP_PASSWORD)
        else {
            panic!("bob")
        };
        assert_eq!(
            slot_of(&fs::read(&live).unwrap(), bob),
            Some(n),
            "not reused"
        );
        let copy = fs::read(to.join(BASE).join("auth").join("account-keys")).unwrap();
        assert_eq!(slot_of(&copy, bob), Some(n));
        // The stopped backup's directory.
        let stopped = root.join("stopped");
        let _ = restore(&to, &stopped, RestorePoint::Latest).unwrap();
        {
            let back = crate::Database::open(&stopped).unwrap();
            assert_eq!(signs_in(&back, "ann@example.com", STEP_PASSWORD), None);
            assert_eq!(
                signs_in(&back, "bob@example.com", STEP_PASSWORD),
                Some(false)
            );
            back.auth().erase_account(ann).unwrap();
            assert_eq!(
                signs_in(&back, "ann@example.com", STEP_PASSWORD),
                Some(false)
            );
            let _ = back
                .auth()
                .sign_up("bob@example.com", STEP_PASSWORD)
                .unwrap();
            let _ = back
                .auth()
                .sign_up("cy@example.com", STEP_PASSWORD)
                .unwrap();
            assert_eq!(
                signs_in(&back, "bob@example.com", STEP_PASSWORD),
                Some(true)
            );
            assert_eq!(signs_in(&back, "cy@example.com", STEP_PASSWORD), Some(true));
        }
        // Finished into the same directory.
        let _ = db.backup(&to).unwrap();
        let finished = root.join("finished");
        let _ = restore(&to, &finished, RestorePoint::Latest).unwrap();
        {
            let back = crate::Database::open(&finished).unwrap();
            assert_eq!(
                signs_in(&back, "ann@example.com", STEP_PASSWORD),
                Some(false)
            );
            assert_eq!(
                signs_in(&back, "bob@example.com", STEP_PASSWORD),
                Some(true)
            );
        }
        drop(db);
        let _ = fs::remove_dir_all(root);
    }

    /// An account erased in the log a finished backup covers has no slot in
    /// its key copy: the erasure lands after the last pass, before writes
    /// are held for the tail.
    #[cfg(feature = "auth")]
    #[test]
    fn test_a_finished_backup_holds_no_key_of_an_account_it_has_erased() {
        let root = temp_dir();
        let (dir, to) = (root.join("db"), root.join("backup"));
        let db = crate::Database::open(&dir).unwrap();
        let ann = db.auth().sign_up("ann@example.com", STEP_PASSWORD).unwrap();
        let _ = db.auth().sign_up("bob@example.com", STEP_PASSWORD).unwrap();
        let _ = db.backup(&to).unwrap();
        for at in [Step::AfterLog(2), Step::BeforeKeys(1), Step::AfterKeys(0)] {
            let gone = db
                .auth()
                .sign_up("gone@example.com", STEP_PASSWORD)
                .unwrap();
            let info = backup_stepping(
                &db,
                &to,
                |db, now| {
                    if now == at {
                        db.auth().erase_account(gone).unwrap();
                    }
                },
                None,
            )
            .unwrap();
            let copy = fs::read(to.join(BASE).join("auth").join("account-keys")).unwrap();
            assert_eq!(slot_of(&copy, gone), None, "{at:?}");
            let back = root.join(format!("back-{at:?}"));
            let got = restore(&to, &back, RestorePoint::Latest).unwrap();
            assert_eq!(got, info.position());
            let back = crate::Database::open(&back).unwrap();
            assert_eq!(
                signs_in(&back, "gone@example.com", STEP_PASSWORD),
                Some(false)
            );
            assert_eq!(
                signs_in(&back, "bob@example.com", STEP_PASSWORD),
                Some(true)
            );
        }
        let _ = ann;
        drop(db);
        let _ = fs::remove_dir_all(root);
    }

    /// A backup stopped at any step of a later backup, with an account and
    /// a new realm with an account of its own made at every step writes
    /// are not held, leaves a directory that restores to at least its last
    /// finished backup, in which every account signs in, the newest
    /// included, and a realm it holds has its account readable (its key
    /// file is named before the log that holds it); the next backup into
    /// it finishes, and its restore has them all.
    #[cfg(feature = "auth")]
    #[test]
    fn test_a_later_backup_stopped_at_any_step_restores_and_signs_in() {
        let mut steps = Vec::new();
        for n in 0..3 {
            steps.extend([Step::BeforeKeys(n), Step::AfterKeys(n), Step::AfterLog(n)]);
        }
        steps.extend([Step::Frozen, Step::FrozenKeys, Step::BeforeManifest]);
        assert_eq!(steps.len(), 12);
        let done = side_by_side(steps.len(), |i| {
            let stop = steps[i];
            let root = temp_dir();
            let (dir, to) = (root.join("db"), root.join("backup"));
            let db = crate::Database::open(&dir).unwrap();
            let _ = db
                .auth()
                .sign_up("first@example.com", STEP_PASSWORD)
                .unwrap();
            let _ = db.backup(&to).unwrap();
            let _ = db
                .auth()
                .sign_up("second@example.com", STEP_PASSWORD)
                .unwrap();
            let before = db.backup(&to).unwrap().position();
            let made = std::sync::Mutex::new(Vec::new());
            let realms = std::sync::Mutex::new(Vec::new());
            let result = backup_stepping(
                &db,
                &to,
                |db, at| {
                    let who = format!("{at:?}@example.com").to_lowercase();
                    let who = who.replace(['(', ')'], "-");
                    let _ = db.auth().sign_up(&who, STEP_PASSWORD).unwrap();
                    made.lock().unwrap().push(who);
                    let mut realms = realms.lock().unwrap();
                    let name = format!("r{}", realms.len());
                    db.define_realm(&name, crate::RealmPolicy::new()).unwrap();
                    let _ = db
                        .auth_realm(&name)
                        .unwrap()
                        .sign_up("staff@example.com", STEP_PASSWORD)
                        .unwrap();
                    realms.push(name);
                },
                Some(stop),
            );
            assert!(result.is_err(), "{stop:?}");
            let made = made.into_inner().unwrap();
            let realms = realms.into_inner().unwrap();
            // A realm's account in `db`: `Some(true)` signs in, `Some(false)`
            // no such realm or account yet, `None` unreadable.
            let staff = |db: &crate::Database, name: &str| match db.auth_realm(name) {
                Err(_) => Some(false),
                Ok(auth) => match auth.verify_password("staff@example.com", STEP_PASSWORD) {
                    Ok(crate::PasswordCheck::Verified(_)) => Some(true),
                    Ok(crate::PasswordCheck::Failed) => Some(false),
                    Ok(other) => panic!("{name}: {other:?}"),
                    Err(err) if err.is_corrupt() => None,
                    Err(err) => panic!("{name}: {err}"),
                },
            };
            let back = root.join("stopped");
            let got = restore(&to, &back, RestorePoint::Latest)
                .unwrap_or_else(|e| panic!("{stop:?}: {e}"));
            assert!(got >= before, "{stop:?}");
            {
                let back = crate::Database::open(&back).unwrap();
                for who in ["first@example.com", "second@example.com"] {
                    assert_eq!(
                        signs_in(&back, who, STEP_PASSWORD),
                        Some(true),
                        "{stop:?} {who}"
                    );
                }
                // In order: once one is missing, the later ones are too.
                let mut missing = false;
                for who in &made {
                    match signs_in(&back, who, STEP_PASSWORD) {
                        Some(true) => assert!(!missing, "{stop:?}: {who} after a gap"),
                        Some(false) => missing = true,
                        None => panic!("{stop:?}: {who} unreadable"),
                    }
                }
                let mut missing = false;
                for name in &realms {
                    match staff(&back, name) {
                        Some(true) => assert!(!missing, "{stop:?}: realm {name} after a gap"),
                        Some(false) => missing = true,
                        None => panic!("{stop:?}: realm {name}'s account unreadable"),
                    }
                }
            }
            let _ = db.backup(&to).unwrap();
            let again = root.join("finished");
            let _ = restore(&to, &again, RestorePoint::Latest).unwrap();
            {
                let again = crate::Database::open(&again).unwrap();
                for who in &made {
                    assert_eq!(
                        signs_in(&again, who, STEP_PASSWORD),
                        Some(true),
                        "{stop:?} {who}"
                    );
                }
                for name in &realms {
                    assert_eq!(staff(&again, name), Some(true), "{stop:?} realm {name}");
                }
            }
            drop(db);
            let _ = fs::remove_dir_all(root);
        });
        assert_eq!(done.len(), 12);
    }

    /// A damaged slot found by a later backup that then fails is still
    /// told to observers, once, after the backup returned.
    #[cfg(feature = "auth")]
    #[test]
    fn test_a_failed_backup_still_tells_of_a_damaged_slot() {
        use std::sync::{Arc, Mutex};
        #[derive(Clone, Default)]
        struct Told(Arc<Mutex<Vec<u32>>>);
        impl crate::Observer for Told {
            fn on_storage_event(&self, event: &crate::observe::StorageEvent) {
                if let crate::observe::StorageEvent::DataKeySlotDamaged { slot, .. } = event {
                    self.0.lock().unwrap().push(*slot);
                }
            }
        }
        let root = temp_dir();
        let (dir, to) = (root.join("db"), root.join("backup"));
        let ann = {
            let db = crate::Database::open(&dir).unwrap();
            let ann = db.auth().sign_up("ann@example.com", STEP_PASSWORD).unwrap();
            let _ = db.auth().sign_up("bob@example.com", STEP_PASSWORD).unwrap();
            let _ = db.backup(&to).unwrap();
            ann
        };
        let live = dir.join("auth").join("account-keys");
        let mut bytes = fs::read(&live).unwrap();
        let n = slot_of(&bytes, ann).unwrap();
        bytes[16 + n * 96 + 40] ^= 1;
        fs::write(&live, &bytes).unwrap();
        let told = Told::default();
        let db = crate::Database::builder(&dir)
            .observer(told.clone())
            .open()
            .unwrap();
        for stop in [Step::AfterKeys(0), Step::AfterLog(1), Step::FrozenKeys] {
            told.0.lock().unwrap().clear();
            let result = backup_stepping(&db, &to, |_, _| {}, Some(stop));
            assert!(result.is_err(), "{stop:?}");
            assert_eq!(*told.0.lock().unwrap(), vec![n as u32], "{stop:?}");
        }
        drop(db);
        let _ = fs::remove_dir_all(root);
    }

    /// Every file under `dir` with its bytes, but the lock file (a held
    /// lock cannot be read on Windows).
    fn files_of(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut out = Vec::new();
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                out.extend(files_of(&path));
            } else if path.file_name().is_some_and(|name| name == nfs::LOCK_FILE) {
                out.push((path, Vec::new()));
            } else {
                let bytes = fs::read(&path).unwrap();
                out.push((path, bytes));
            }
        }
        out.sort();
        out
    }

    /// The archive segment of the backup in `to` that ends the log.
    fn last_segment(to: &Path) -> PathBuf {
        let mut segments: Vec<PathBuf> = fs::read_dir(to.join(ARCHIVE))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "wal"))
            .collect();
        segments.sort();
        segments.pop().unwrap()
    }

    fn add_page(db: &crate::Database, path: &str) {
        let body = "x".repeat(2_000);
        let rid = db
            .content()
            .create(
                crate::Entity::new("page")
                    .field("body", body.as_str())
                    .path(path),
            )
            .unwrap();
        let _ = db.content().publish(rid).unwrap();
    }

    fn resolves(db: &crate::Database, path: &str) -> bool {
        db.content()
            .resolve(crate::DEFAULT_SITE, path)
            .unwrap()
            .is_some()
    }

    /// A store dump is synced before the manifest names it, so a whole
    /// one never ends in an unfinished record. A restore or a read-back
    /// that finds its last record damaged or cut short at any byte refuses
    /// with `Corrupt` naming the store, writes nothing into the target, and
    /// leaves the dump as it was. Zeros past the end are refused too: no
    /// release writes them, so they stand where a record was lost. A whole
    /// dump is read and never written.
    #[test]
    fn test_a_damaged_store_dump_is_refused_and_left_as_it_is() {
        let root = temp_dir();
        let db = crate::Database::open(root.join("db")).unwrap();
        for i in 0..3 {
            let rid = db
                .content()
                .create(
                    crate::Entity::new("page")
                        .field("body", "short")
                        .path(format!("/p{i}")),
                )
                .unwrap();
            let _ = db.content().publish(rid).unwrap();
        }
        let to = root.join("backup");
        let info = db.backup(&to).unwrap();
        drop(db);
        let base = to.join(BASE);
        let dump = base.join("content").join("store.dump");
        let segment = fs::read_dir(&dump)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.extension().is_some_and(|ext| ext == "wal"))
            .unwrap();
        let whole = fs::read(&segment).unwrap();
        let mut last = 0;
        DumpLog::open(&dump, "test")
            .unwrap()
            .replay(|at, _| {
                last = at;
                Ok(())
            })
            .unwrap();
        let last = usize::try_from(last).unwrap();
        assert!(last > 0 && last < whole.len());

        // Whole: restored and read back, and not one byte of a dump (or a
        // new file among them) written.
        let dumps_before = files_of(&base);
        assert_eq!(
            restore(&to, root.join("whole"), RestorePoint::Latest).unwrap(),
            info.position()
        );
        verify(&to, &info).unwrap();
        assert_eq!(files_of(&base), dumps_before);

        let name = dump_name("content/store");
        let refused = |bytes: &[u8], case: &str| {
            fs::write(&segment, bytes).unwrap();
            let held = files_of(&base);
            let into = root.join(format!("r-{case}"));
            let err = restore(&to, &into, RestorePoint::Latest).unwrap_err();
            assert!(
                matches!(err, Error::Corrupt { what, .. } if what == name),
                "{case}: {err:?}"
            );
            assert!(!into.exists(), "{case}: the target was written");
            assert_eq!(files_of(&base), held, "{case}: the dump changed");
            // The read-back runs on an open database: `Unreadable` there.
            let err = verify(&to, &info).unwrap_err();
            assert!(
                matches!(err, Error::Unreadable { what, .. } if what == name),
                "{case}: {err:?}"
            );
            assert_eq!(
                files_of(&base),
                held,
                "{case}: the read-back changed the dump"
            );
        };
        // Cut at every byte of the last record.
        for len in last + 1..whole.len() {
            refused(&whole[..len], &format!("cut-{len}"));
        }
        // One bit flipped in the last record: its header, its payload.
        for at in [last, last + 4, whole.len() - 1] {
            let mut bytes = whole.clone();
            bytes[at] ^= 0x10;
            refused(&bytes, &format!("bit-{at}"));
        }
        // Zeros past the end.
        let mut zeros = whole.clone();
        zeros.extend_from_slice(&[0u8; 4096]);
        refused(&zeros, "zeros");

        fs::write(&segment, &whole).unwrap();
        let back = root.join("again");
        assert_eq!(
            restore(&to, &back, RestorePoint::Latest).unwrap(),
            info.position()
        );
        let db = crate::Database::open(&back).unwrap();
        assert!(resolves(&db, "/p2"));
        drop(db);
        let _ = fs::remove_dir_all(&root);
    }

    /// A restore that starts while a later backup is writing a record of
    /// the archive waits for the backup, and cuts nothing: the backup and
    /// the restore both come out whole. One that waits too long refuses
    /// with `Locked`, having opened nothing.
    #[test]
    fn test_a_restore_waits_for_a_backup_into_its_directory() {
        use std::sync::{Arc, Mutex};
        type Restoring = Arc<Mutex<Option<std::thread::JoinHandle<Result<Position>>>>>;
        let root = temp_dir();
        let db = crate::Database::open(root.join("db")).unwrap();
        add_page(&db, "/first");
        let to = root.join("backup");
        let _ = db.backup(&to).unwrap();
        add_page(&db, "/later");
        let restoring: Restoring = Arc::new(Mutex::new(None));
        let hook = {
            let (to, root, restoring) = (to.clone(), root.clone(), Arc::clone(&restoring));
            move |at: Step| -> Result<()> {
                if at != Step::AfterLog(0) {
                    return Ok(());
                }
                // A record in flight: the backup has written only part of
                // the archive's last record so far.
                let segment = last_segment(&to);
                let whole = fs::read(&segment).unwrap();
                let part = whole.len() - 100;
                let file = fs::OpenOptions::new().write(true).open(&segment).unwrap();
                file.set_len(part as u64).unwrap();
                let before = files_of(&to);

                // One that may wait only a moment refuses.
                let (from, into) = (to.clone(), root.join("hurried"));
                let hurried = std::thread::spawn(move || {
                    TEST_LOCK_WAIT.with(|cell| cell.set(Some(Duration::from_millis(200))));
                    restore(&from, &into, RestorePoint::Latest)
                })
                .join()
                .unwrap();
                assert!(matches!(hurried, Err(Error::Locked)), "{hurried:?}");
                assert!(!root.join("hurried").exists());

                let (from, into) = (to.clone(), root.join("restored"));
                let waiting =
                    std::thread::spawn(move || restore(&from, &into, RestorePoint::Latest));
                std::thread::sleep(Duration::from_millis(500));
                assert!(!waiting.is_finished(), "the restore did not wait");
                assert!(files_of(&to) == before, "the restore changed the backup");
                *restoring.lock().unwrap() = Some(waiting);

                // The rest of the record lands.
                use std::io::{Seek, Write};
                let mut file = file;
                let _ = file.seek(std::io::SeekFrom::Start(part as u64)).unwrap();
                file.write_all(&whole[part..]).unwrap();
                file.sync_all().unwrap();
                Ok(())
            }
        };
        TEST_STEP.with(|cell| *cell.borrow_mut() = Some(Box::new(hook)));
        let info = db.backup(&to);
        TEST_STEP.with(|cell| drop(cell.borrow_mut().take()));
        let info = info.unwrap();
        let waiting = restoring.lock().unwrap().take().unwrap();
        let at = waiting.join().unwrap().unwrap();
        assert_eq!(at, info.position());
        let restored = crate::Database::open(root.join("restored")).unwrap();
        assert!(resolves(&restored, "/first") && resolves(&restored, "/later"));
        drop(restored);

        // The backup took the whole record: it restores and goes on.
        add_page(&db, "/last");
        let next = db.backup(&to).unwrap();
        let at = restore(&to, root.join("again"), RestorePoint::Latest).unwrap();
        assert_eq!(at, next.position());
        let again = crate::Database::open(root.join("again")).unwrap();
        assert!(resolves(&again, "/later") && resolves(&again, "/last"));
        drop(again);
        drop(db);
        let _ = fs::remove_dir_all(root);
    }

    /// A backup into a directory a restore is reading fails with `Locked`
    /// and changes nothing; the next one works.
    #[test]
    fn test_a_backup_while_a_restore_reads_fails_busy_and_changes_nothing() {
        use std::sync::Arc;
        let root = temp_dir();
        let db = Arc::new(crate::Database::open(root.join("db")).unwrap());
        add_page(&db, "/first");
        let to = root.join("backup");
        let first = db.backup(&to).unwrap();
        add_page(&db, "/later");
        let hook = {
            let (db, to) = (Arc::clone(&db), to.clone());
            move || {
                let before = files_of(&to);
                let busy = db.backup(&to);
                assert!(matches!(busy, Err(Error::Locked)), "{busy:?}");
                assert!(
                    files_of(&to) == before,
                    "a refused backup changed the directory"
                );
            }
        };
        TEST_RESTORE_LOCKED.with(|cell| *cell.borrow_mut() = Some(Box::new(hook)));
        let at = restore(&to, root.join("restored"), RestorePoint::Latest);
        TEST_RESTORE_LOCKED.with(|cell| drop(cell.borrow_mut().take()));
        assert_eq!(at.unwrap(), first.position());
        let next = db.backup(&to).unwrap();
        assert!(next.incremental() && next.position() > first.position());
        let at = restore(&to, root.join("again"), RestorePoint::Latest).unwrap();
        assert_eq!(at, next.position());
        drop(db);
        let _ = fs::remove_dir_all(root);
    }

    /// Run in a child process by the test below: a restore that holds the
    /// backup directory's lock, until the process is killed. Does nothing
    /// otherwise.
    #[test]
    fn test_child_restore_holding_the_lock() {
        let (Some(from), Some(into)) = (
            std::env::var_os("NEX_LOCK_CHILD_FROM"),
            std::env::var_os("NEX_LOCK_CHILD_INTO"),
        ) else {
            return;
        };
        TEST_RESTORE_LOCKED.with(|cell| {
            *cell.borrow_mut() = Some(Box::new(|| {
                println!("lock held");
                loop {
                    std::thread::sleep(Duration::from_secs(1));
                }
            }));
        });
        let _ = restore(from, into, RestorePoint::Latest);
    }

    /// A restore killed while it holds the lock blocks neither the next
    /// restore nor the next backup: the system let go of the lock.
    #[test]
    fn test_a_killed_restore_leaves_no_lock_behind() {
        use std::io::BufRead;
        let root = temp_dir();
        let db = crate::Database::open(root.join("db")).unwrap();
        add_page(&db, "/first");
        let to = root.join("backup");
        let first = db.backup(&to).unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "backup::tests::test_child_restore_holding_the_lock",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("NEX_LOCK_CHILD_FROM", &to)
            .env("NEX_LOCK_CHILD_INTO", root.join("killed"))
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let out = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut held = false;
        for line in out.lines() {
            if line.unwrap().contains("lock held") {
                held = true;
                break;
            }
        }
        assert!(held, "the child never took the lock");
        // Held: a restore that may wait only a moment is refused.
        TEST_LOCK_WAIT.with(|cell| cell.set(Some(Duration::from_millis(200))));
        let refused = restore(&to, root.join("refused"), RestorePoint::Latest);
        TEST_LOCK_WAIT.with(|cell| cell.set(None));
        assert!(matches!(refused, Err(Error::Locked)), "{refused:?}");
        child.kill().unwrap();
        let _ = child.wait().unwrap();

        // The lock comes free within moments of the kill. Only the lock is
        // timed: the restore after it may be slow on a loaded machine.
        let started = Instant::now();
        let lock = loop {
            match nfs::DirLock::acquire(&to) {
                Err(Error::Locked) if started.elapsed() < Duration::from_secs(10) => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                other => break other,
            }
        };
        let freed = started.elapsed();
        assert!(lock.is_ok(), "still locked after {freed:?}");
        drop(lock);
        TEST_LOCK_WAIT.with(|cell| cell.set(Some(Duration::from_millis(200))));
        let at = restore(&to, root.join("restored"), RestorePoint::Latest);
        TEST_LOCK_WAIT.with(|cell| cell.set(None));
        assert_eq!(at.unwrap(), first.position());
        add_page(&db, "/later");
        let next = db.backup(&to).unwrap();
        assert!(next.incremental());
        drop(db);
        let _ = fs::remove_dir_all(root);
    }

    /// A first backup that runs when a re-key starts: the re-key waits for
    /// it, and the backup restores under the key it was taken with, never
    /// the new one. The next backup into the same directory, after the
    /// re-key, leaves a backup that restores under one key or the other.
    /// An unseal between a first backup's look for the sealed mark and its
    /// copy of it (an unseal does not wait for a backup) ends the backup as
    /// a seal's turn does, with `Invalid`, not as a failed read; with
    /// writes held for all of it or not. The next backup is taken.
    #[cfg(all(feature = "auth", feature = "content"))]
    #[test]
    fn test_an_unseal_while_a_first_backup_copies_the_mark_ends_it_as_a_turn() {
        for frozen in [false, true] {
            let root = temp_dir();
            let live = root.join("live");
            let db = crate::Database::builder(&live)
                .keys(crate::Keys::secret(&mut [63; 32]))
                .open()
                .unwrap();
            let _ = db
                .auth()
                .sign_up("ann@example.com", "the account's own password")
                .unwrap();
            db.seal().unwrap();
            let result = std::thread::scope(|scope| {
                let db = &db;
                let (ask, asked) = std::sync::mpsc::channel::<()>();
                let (done, unsealed) = std::sync::mpsc::channel::<()>();
                TEST_BEFORE_MARK.with(|cell| {
                    *cell.borrow_mut() = Some(Box::new(move || {
                        if ask.send(()).is_ok() {
                            let _ = unsealed.recv();
                        }
                    }));
                });
                let unseal = scope.spawn(move || {
                    asked.recv().unwrap();
                    db.unseal().unwrap();
                    done.send(()).unwrap();
                });
                TEST_FROZEN.with(|f| f.set(frozen));
                let result = db.backup(root.join("backup"));
                TEST_FROZEN.with(|f| f.set(false));
                TEST_BEFORE_MARK.with(|cell| drop(cell.borrow_mut().take()));
                unseal.join().unwrap();
                result
            });
            assert!(
                matches!(
                    result,
                    Err(crate::Error::Invalid {
                        field: "backup",
                        ..
                    })
                ),
                "{frozen}: {result:?}"
            );
            assert!(!db.is_sealed());
            let _ = db.backup(root.join("again")).unwrap();
            drop(db);
            let _ = std::fs::remove_dir_all(&root);
        }
    }

    #[cfg(all(feature = "auth", feature = "content"))]
    #[test]
    fn test_a_first_backup_running_when_a_rekey_starts_holds_it_until_it_ends() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let root = temp_dir();
        let (live, to) = (root.join("live"), root.join("backup"));
        let key = |k: u8| crate::Keys::secret(&mut [k; 32]);
        let db = crate::Database::builder(&live)
            .keys(key(61))
            .open()
            .unwrap();
        let _ = db
            .auth()
            .sign_up("ann@example.com", "the account's own password")
            .unwrap();
        let rekeyed = std::sync::Arc::new(AtomicBool::new(false));
        let waited = std::sync::Arc::new(AtomicBool::new(false));
        let (ask, asked) = std::sync::mpsc::channel::<()>();
        {
            let (rekeyed, waited) = (rekeyed.clone(), waited.clone());
            TEST_BEFORE_TAIL.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move || {
                    ask.send(()).unwrap();
                    std::thread::sleep(Duration::from_millis(300));
                    waited.store(!rekeyed.load(Ordering::Acquire), Ordering::Release);
                }));
            });
        }
        let backed_up = std::thread::scope(|scope| {
            let db = &db;
            let rekeyed = &rekeyed;
            let rekey = scope.spawn(move || {
                asked.recv().unwrap();
                db.rekey(key(62)).unwrap();
                rekeyed.store(true, Ordering::Release);
            });
            let result = db.backup(&to);
            TEST_BEFORE_TAIL.with(|cell| drop(cell.borrow_mut().take()));
            rekey.join().unwrap();
            result
        });
        assert!(backed_up.is_ok(), "{backed_up:?}");
        assert!(waited.load(Ordering::Acquire), "the re-key did not wait");
        assert_eq!(db.key_status().unwrap().generation(), 1);
        let opens = |name: &str, k: u8| {
            let into = root.join(name);
            crate::restore(&to, &into, crate::RestorePoint::Latest).unwrap();
            crate::Database::builder(&into).keys(key(k)).open().is_ok()
        };
        assert!(!opens("first-new", 62));
        assert!(opens("first-old", 61));
        let _ = db
            .auth()
            .sign_up("bob@example.com", "the account's own password")
            .unwrap();
        let again = db.backup(&to);
        let (old, new) = (opens("next-old", 61), opens("next-new", 62));
        assert!(old != new, "{again:?}: old {old}, new {new}");
        assert_eq!(new, again.is_ok(), "{again:?}");
        drop(db);
        let _ = fs::remove_dir_all(&root);
    }

    /// The ops a restore's pass visits in what it staged, for `accounts`
    /// accounts whose password changed `rounds` times after the point.
    #[cfg(feature = "auth")]
    fn pass_visits(accounts: usize, rounds: usize) -> u64 {
        let root = std::env::temp_dir().join(format!(
            "nex-db-pass-work-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        let (dir, backup, into) = (root.join("db"), root.join("backup"), root.join("into"));
        let point = {
            let db = crate::open(&dir).unwrap();
            let hash = db.auth().hash_password("a long password").unwrap();
            let ids: Vec<crate::AccountId> = db
                .commit(|tx| {
                    (0..accounts)
                        .map(|n| tx.auth().create_account(&format!("u{n}"), &hash))
                        .collect()
                })
                .unwrap();
            let point = db.backup(&backup).unwrap().position();
            let other = db.auth().hash_password("another long password").unwrap();
            for _ in 0..rounds {
                db.commit(|tx| {
                    for id in &ids {
                        tx.auth().set_password(*id, &other)?;
                    }
                    Ok(())
                })
                .unwrap();
            }
            let _ = db.backup(&backup).unwrap();
            point
        };
        let _ = crate::restore(&backup, &into, RestorePoint::Position(point)).unwrap();
        // The pass runs on the opening thread.
        crate::auth::STAGED_VISITS.with(|v| v.set(0));
        let db = crate::open(&into).unwrap();
        let visits = crate::auth::STAGED_VISITS.with(std::cell::Cell::get);
        assert!(!removals_waiting(&into).unwrap());
        drop(db);
        let _ = fs::remove_dir_all(&root);
        visits
    }

    /// A restore's pass stages one update and one epoch raise per account,
    /// each found without a scan of what it staged before: the ops its
    /// scans visit stay below the records it applies, however many
    /// accounts. Counted, not timed, so a slow machine cannot fail it. A
    /// scan per update visits about the square of the accounts (160,000
    /// here).
    #[cfg(feature = "auth")]
    #[test]
    fn test_a_pass_visits_what_it_staged_a_bounded_number_of_times() {
        let (accounts, rounds) = (400, 2);
        let visits = pass_visits(accounts, rounds);
        assert!(
            visits <= (accounts * rounds) as u64,
            "{visits} ops visited for {} records",
            accounts * rounds
        );
    }
}
