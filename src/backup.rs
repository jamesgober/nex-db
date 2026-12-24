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
    core::{
        codec::{Reader, Writer},
        fs as nfs,
        log::CommitLog,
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

/// Copy `from` to `to` and sync it; through a temporary file and a rename,
/// so `to` is the old file or the new one.
fn copy_synced(from: &Path, to: &Path) -> Result<()> {
    span!("bk.copy_file");
    if let Some(parent) = to.parent() {
        fs::create_dir_all(parent).map_err(io("creating a backup directory"))?;
    }
    // A new name, taken with `create_new`: the copy goes through no file
    // or link that was there before.
    let tmp = nfs::temp_name(to).map_err(io("copying a file"))?;
    drop(nfs::create_new(&tmp).map_err(io("copying a file"))?);
    if let Err(e) = fs::copy(from, &tmp) {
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
}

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
        }
    }

    /// What it wrote, for the application's manifest.
    pub(crate) fn into_items(self) -> Vec<(u8, String)> {
        self.items
    }
}

impl BackupSink for Sink<'_> {
    fn target(&self) -> (&Path, &Path, bool) {
        (self.root, &self.base, self.keys_only)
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
        copy_synced(path, &under(&self.base, &rel))?;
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
        let old = match fs::read(&to) {
            Ok(old) => Some(old),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(Error::storage("reading a backup's data key file", e)),
        };
        let bytes = read(old.as_deref())?;
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent).map_err(io("creating a backup directory"))?;
        }
        nfs::write_atomic(&to, &bytes)?;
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
        {
            span!("bk.dump.write");
            let mut pace = Pace::new(self.rate, self.kept.clone());
            for (key, value) in pairs {
                let pair = encode_pair(&key, &value)?;
                dump.append(&pair)?;
                pace.wrote(pair.len() as u64);
            }
            #[cfg(test)]
            let _ = TEST_DUMP_BYTES.fetch_add(pace.bytes, Ordering::Relaxed);
        }
        {
            span!("bk.dump.sync");
            dump.sync()?;
        }
        self.items.push((ITEM_STORE, rel));
        Ok(())
    }
}

/// The sequence number of a log record (it follows the two-byte format).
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
pub(crate) fn backup(
    core: &Core,
    engines: &dyn Registry,
    root: &Path,
    to: &Path,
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
    let Some(manifest) = existing else {
        let result = first_backup(core, engines, root, to, &key_check);
        if result.is_err() {
            remove_first_backup(to);
        }
        return result;
    };
    // A later backup does most of its work before writes wait: it opens
    // the archive (the open reads and checks every record, flushes what it
    // cannot vouch for, and leaves the names of its directories to the
    // first sync), reads its last record, and copies the commits durable by
    // then. Nothing else writes to the archive while the lock is held.
    let archive = CommitLog::open(&to.join(ARCHIVE))?;
    let (seq, bytes) = last_record(&archive)?.ok_or_else(|| Error::corrupt("the backup log", 0))?;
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
    let durable = core.visible();
    // Read after `durable`: a re-key writes the new key check before
    // anything commits under the new keys, so while it still matches,
    // every commit up to `durable` is under this backup's.
    same_keys(to, &key_check)?;
    // A log that no longer holds the archive's last record fails here,
    // before writes wait.
    let sealed = sealed_base(&manifest.items);
    copy_durable(core, &archive, &mut tail, durable, sealed)?;
    // Catch up: each pass reads only the records since the last, so writes
    // wait below only for the few committed during the last pass.
    for _ in 0..2 {
        let durable = core.visible();
        same_keys(to, &key_check)?;
        copy_durable(core, &archive, &mut tail, durable, sealed)?;
    }
    archive.sync()?;
    // A crash here leaves a backup that restores up to the commits copied.
    crash_point!();
    before_tail();
    let held = Instant::now();
    let mut lap = Lap(held);
    let mut steps = HoldSteps::default();
    let frozen = core.freeze()?;
    steps.freeze = lap.take();
    let last = frozen.last();
    same_keys(to, &key_check)?;
    steps.checks = lap.take();
    // The live log must still hold the archive's last record, the same
    // bytes, so nothing between them is missing. Only the commits made
    // since it was copied are left to append.
    append_tail(&frozen, &archive, &tail, sealed)?;
    steps.log_tail = lap.take();
    archive.sync()?;
    steps.sync = lap.take();
    let mut sink = Sink {
        root,
        base: to.join(BASE),
        items: manifest.items,
        keys_only: true,
        rate: None,
        kept: None,
    };
    let mut failed = None;
    engines.each(&mut |engine| {
        if failed.is_none() {
            failed = engine.backup(&mut sink).err();
        }
    });
    if let Some(err) = failed {
        return Err(err);
    }
    steps.keys = lap.take();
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
    nfs::write_atomic(&to.join(MANIFEST), &next.encode()?)?;
    Ok(BackupInfo {
        position: Position(last.max(tail.seq)),
        base: Position(manifest.base),
        incremental: true,
        holds_key: manifest.holds_key,
        held,
        steps,
    })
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
) -> Result<BackupInfo> {
    #[cfg(test)]
    if TEST_FROZEN.with(std::cell::Cell::get) {
        return frozen_first(core, engines, root, to, key_check);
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
    let (base, mut held) = {
        span!("bk.2.base");
        let started = Instant::now();
        let frozen = core.freeze()?;
        engines.each(&mut |engine| {
            if !(engine.dumps_live() && engine.begin_dump(token, &kept)) {
                whole.push(identity(engine));
            }
        });
        let base = frozen.last();
        drop(frozen);
        (base, started.elapsed())
    };
    let mut steps = HoldSteps {
        base: held,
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
        return frozen_first(core, engines, root, to, key_check);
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
            failed = engine
                .checkpoint(last)
                .and_then(|_| engine.backup(&mut sink))
                .err();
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
    nfs::write_atomic(&to.join(MANIFEST), &manifest.encode()?)?;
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
    };
    // As in `first_backup`: a checkpoint while sealed leaves the session
    // checkpoint as the seal wrote it.
    if let Some(mark) = &sealed {
        sink.file(mark)?;
    }
    sink.file(&root.join("core").join(crate::core::catalog::CHECKPOINT))?;
    sink.file(key_check)?;
    sink.file(&root.join("auth").join(crate::core::keys::RING_FILE))?;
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
    nfs::write_atomic(&to.join(MANIFEST), &manifest.encode()?)?;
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
/// [`Error::LogDamaged`] for a damaged record (of a dump or the archive),
/// [`Error::Corrupt`] or [`Error::Storage`] naming what failed, or
/// [`Error::Invalid`] when the backup is not the one `info` describes.
#[cfg_attr(not(feature = "content"), allow(dead_code))]
pub(crate) fn verify(dir: &Path, info: &BackupInfo) -> Result<()> {
    let _lock = nfs::DirLock::acquire(dir)?;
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
            let dump = CommitLog::open(&under(&base, &format!("{rel}.dump")))?;
            dump.replay(|at, bytes| {
                let mut r = Reader::new(bytes, "a store dump record", at);
                let _key = r.bytes32()?;
                let _value = r.bytes32()?;
                r.finish()
            })?;
        } else {
            let _ = fs::read(under(&base, rel)).map_err(io("reading a backed-up file"))?;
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
    if theirs != ours {
        return Err(Error::invalid(
            "backup directory",
            "a backup of another database, or from before a re-key: back up into a new directory",
        ));
    }
    Ok(())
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
fn sealed_changed() -> Error {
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
///   ends in a dot or a space, or a device name such as `NUL`.
/// - [`Error::Storage`] when a file cannot be read or written.
pub fn restore(
    backup: impl AsRef<Path>,
    into: impl AsRef<Path>,
    point: RestorePoint,
) -> Result<Position> {
    let (backup, into) = (backup.as_ref(), into.as_ref());
    let manifest =
        Manifest::read(backup)?.ok_or_else(|| Error::invalid("backup", "no backup here"))?;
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
            _ => refuse_links(backup, &format!("{BASE}/{rel}"))?,
        }
    }
    refuse_links(backup, ARCHIVE)?;
    // Every archived record: its sequence number, time, and class.
    let archive = CommitLog::open(&backup.join(ARCHIVE))?;
    let mut records: Vec<(Seq, u64, Class)> = Vec::new();
    archive.replay(|at, bytes| {
        let view = record::decode(bytes, at)?;
        if let Some((seq, _, _)) = records.last() {
            if view.seq != seq + 1 {
                return Err(Error::corrupt("the backup log sequence", view.seq));
            }
        } else if view.seq != manifest.from {
            return Err(Error::corrupt("the backup log start", view.seq));
        }
        records.push((view.seq, view.time_ms, view.class));
        Ok(())
    })?;
    let last = records
        .last()
        .map(|(s, _, _)| *s)
        .ok_or_else(|| Error::corrupt("the backup log", 0))?;
    let target = match point {
        RestorePoint::Latest => last,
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
    nfs::create_dir(into)?;
    let base = backup.join(BASE);
    for (kind, rel) in &manifest.items {
        match *kind {
            ITEM_STORE => restore_store(&under(&base, &format!("{rel}.dump")), &under(into, rel))?,
            _ => copy_synced(&under(&base, rel), &under(into, rel))?,
        }
    }
    let log = CommitLog::open(&into.join("core").join("log"))?;
    let reapply_dir = into.join("core").join(REAPPLY);
    let mut reapply: Option<CommitLog> = None;
    archive.replay(|at, bytes| {
        let seq = seq_of(bytes, at)?;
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
    nfs::sync_names(&into.join("core"))?;
    nfs::sync_names(into)?;
    Ok(Position(target))
}

/// Apply again the revocations a restore kept aside, in one commit, then
/// drop them. Called when a database opens, after recovery.
pub(crate) fn reapply(db: &crate::Database) -> Result<()> {
    let core_dir = db.path().join("core");
    let dir = core_dir.join(REAPPLY);
    if !dir.exists() {
        return Ok(());
    }
    let mut records = Vec::new();
    {
        let log = CommitLog::open(&dir)?;
        log.replay(|_, bytes| {
            records.push(bytes.to_vec());
            Ok(())
        })?;
    }
    reapply_records(db, &records)?;
    fs::remove_dir_all(&dir).map_err(io("removing the revocations applied again"))?;
    nfs::sync_names(&core_dir)
}

#[cfg(feature = "auth")]
fn reapply_records(db: &crate::Database, records: &[Vec<u8>]) -> Result<()> {
    use crate::engine::EngineId;
    db.commit(|tx| {
        for (at, bytes) in records.iter().enumerate() {
            let view = record::decode(bytes, at as u64)?;
            for section in &view.sections {
                // A realm defined after the restore point is not there.
                if section.engine == EngineId::AUTH
                    && db.catalog_binds(section.collection, EngineId::AUTH)
                {
                    tx.auth_of(section.collection).reapply(view.seq, section)?;
                }
            }
        }
        Ok(())
    })
}

#[cfg(not(feature = "auth"))]
fn reapply_records(_db: &crate::Database, records: &[Vec<u8>]) -> Result<()> {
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
fn restore_store(dump: &Path, dir: &Path) -> Result<()> {
    nfs::create_dir(dir)?;
    let store = nfs::open_store(dir, lsm_db::LsmConfig::new().secure_delete(true))?;
    let log = CommitLog::open(dump)?;
    let mut batch = lsm_db::Batch::new();
    let mut failed = None;
    log.replay(|at, bytes| {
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
    Ok(())
}

#[cfg(not(any(feature = "auth", feature = "content")))]
fn restore_store(_dump: &Path, _dir: &Path) -> Result<()> {
    Err(Error::invalid(
        "backup",
        "holds a store, and this build has no engine to read it",
    ))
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
            Err(Error::LogDamaged { .. } | Error::Corrupt { .. } | Error::Storage { .. })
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
            let (ask, asked) = mpsc::channel::<()>();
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
            let (ask, asked) = mpsc::channel::<()>();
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
        let (ask, asked) = mpsc::channel::<()>();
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
}
