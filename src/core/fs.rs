//! File helpers: atomic replacement and the directory lock.

use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
};

#[cfg(not(outage))]
use std::fs as disk;

#[cfg(outage)]
use outage::fs as disk;

use crate::error::{Error, Result};

/// Name of the lock file in the database directory.
pub(crate) const LOCK_FILE: &str = "LOCK";

/// Create `dir` and its parents, durably: each directory this creates is
/// synced into its parent, and `dir`'s own name is synced on every call, so
/// a directory an earlier open made and a power cut could still take
/// (before 0.9.35 none was synced) is made durable now. Costs one directory
/// sync per call, and one more per directory created (none on Windows,
/// where NTFS journals names).
pub(crate) fn create_dir(dir: &Path) -> Result<()> {
    let err = |e| Error::storage("creating a database directory", e);
    // The directories missing, deepest first.
    let mut missing = Vec::new();
    let mut at = dir;
    while !disk::exists(at).map_err(err)? {
        missing.push(at);
        match at.parent() {
            Some(up) if !up.as_os_str().is_empty() => at = up,
            _ => break,
        }
    }
    disk::create_dir_all(dir).map_err(err)?;
    // Shallowest first: each name lands in a parent already durable.
    for created in missing.iter().rev() {
        narrow(created, 0o700);
        sync_dir(parent(created)).map_err(err)?;
    }
    if missing.is_empty() {
        sync_dir(parent(dir)).map_err(err)?;
    }
    Ok(())
}

/// Read a whole file, or `None` when it does not exist. A file
/// [`write_atomic`] left whole under its `.next` name alone (a crash in the
/// middle of a rename over a file, which FAT and exFAT do in two steps) is
/// given the file's name first and read.
pub(crate) fn read_optional(path: &Path) -> Result<Option<Vec<u8>>> {
    let err = |e| Error::storage("reading a database file", e);
    match disk::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            #[cfg(test)]
            run_hook(&AFTER_READ_MISS);
            let next = next_of(path);
            match disk::rename(&next, path) {
                Ok(()) => {
                    sync_dir(parent(path)).map_err(err)?;
                    disk::read(path).map(Some).map_err(err)
                }
                // No `.next` either, or a write under way took it to the
                // file's name since the first read: read once more.
                Err(e) if e.kind() == io::ErrorKind::NotFound => match disk::read(path) {
                    Ok(bytes) => Ok(Some(bytes)),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(err(e)),
                },
                Err(e) => Err(err(e)),
            }
        }
        Err(e) => Err(err(e)),
    }
}

/// The name [`write_atomic`] gives a new file once it is whole, before it
/// takes the file's own name. Removing such a file removes this name first.
pub(crate) fn next_of(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".next");
    PathBuf::from(name)
}

/// On Unix, the permission bits of `path` when they give group or others
/// any access; `None` when they give none, when it cannot be read, and on
/// other systems.
pub(crate) fn open_to_others(path: &Path) -> Option<u32> {
    #[cfg(all(unix, not(outage)))]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path).ok()?.permissions().mode() & 0o7777;
        (mode & 0o077 != 0).then_some(mode)
    }
    #[cfg(not(all(unix, not(outage))))]
    {
        let _ = path;
        None
    }
}

/// On Unix, set the directory `dir`'s permission bits to `mode` (0o700,
/// owner-only) when they give group or others any access and the user this
/// process runs as owns it. Best effort: a directory another user owns, as
/// one made for a backup job running as that user, or one whose bits
/// cannot be set, is left as it is, and the open reports it
/// ([`StorageEvent::OpenToOthers`](crate::StorageEvent::OpenToOthers)).
/// Nothing on other systems.
pub(crate) fn narrow(dir: &Path, mode: u32) {
    #[cfg(all(unix, not(outage)))]
    if open_to_others(dir).is_some() && owned_here(dir) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(all(unix, not(outage))))]
    let _ = (dir, mode);
}

/// Whether the user this process runs as owns the directory `dir`: the
/// standard library gives no user id of the process, so a file made in
/// `dir` for the purpose tells it, and is removed. Only for a directory
/// open to others, so at most once per open; a crash leaves a temporary
/// file that the next open removes.
#[cfg(all(unix, not(outage)))]
fn owned_here(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(owner) = std::fs::metadata(dir).map(|m| m.uid()) else {
        return false;
    };
    let Ok(probe) = temp_name(&dir.join(OWNER_PROBE)) else {
        return false;
    };
    let mine = create_new(&probe)
        .and_then(|file| file.metadata())
        .map(|m| m.uid());
    let _ = std::fs::remove_file(&probe);
    mine.is_ok_and(|uid| uid == owner)
}

/// A new name for a temporary file beside `path`: `path`, `.nex-`, 32
/// random hex digits, and `.tmp`. Nobody can place a file or link under it
/// ahead of time, and [`create_new`] refuses one that is there anyway.
pub(crate) fn temp_name(path: &Path) -> io::Result<PathBuf> {
    let random = crypt_io::generate_key().map_err(io::Error::other)?;
    let mut name = path.as_os_str().to_owned();
    name.push(TEMP_TAG);
    for byte in &random[..16] {
        name.push(format!("{byte:02x}"));
    }
    name.push(".tmp");
    Ok(PathBuf::from(name))
}

/// Open a new file at `path` for writing, owner-only on Unix: fails when
/// anything is there already, a file or a link, so nothing else is written
/// through it.
pub(crate) fn create_new(path: &Path) -> io::Result<disk::File> {
    let mut options = disk::OpenOptions::new();
    let _ = options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let _ = options.mode(0o600);
    }
    options.open(path)
}

/// The files nex-db replaces through [`write_atomic`] in one of its
/// directories, and the fixed names releases before 0.9.56 gave their
/// temporary files there (the file's name with its extension made `tmp`:
/// `key.check` gave `key.tmp`). A leftover temporary file in that
/// directory is one of these and nothing else.
pub(crate) struct OwnFiles {
    own: &'static [&'static str],
    old: &'static [&'static str],
}

/// `core`: the catalog checkpoint and the failed-sync mark.
pub(crate) const CORE_FILES: OwnFiles = OwnFiles {
    own: &[crate::core::catalog::CHECKPOINT, SYNC_FAILED],
    old: &["catalog.tmp"],
};

/// `auth`: the key files, the sealed mark, the default realm's session
/// checkpoint, and the file that tells whether this process's user owns
/// the directory.
pub(crate) const AUTH_FILES: OwnFiles = OwnFiles {
    own: &[
        crate::core::keys::KEY_FILE,
        crate::core::keys::CHECK_FILE,
        crate::core::keys::RING_FILE,
        OWNER_PROBE,
        "sealed",
        "sessions.ckpt",
        "sessions.ckpt.rekeyed",
        crate::core::state::STATE_FILE,
        crate::core::state::STATE_REKEYED,
    ],
    old: &[
        "keys.tmp",
        "key.tmp",
        "keyring.tmp",
        "sealed.tmp",
        "sessions.tmp",
    ],
};

/// A named realm's directory: its session checkpoint.
pub(crate) const REALM_FILES: OwnFiles = OwnFiles {
    own: &["sessions.ckpt", "sessions.ckpt.rekeyed"],
    old: &["sessions.tmp"],
};

/// Remove what a crash left of a temporary file in `dir`, one of the
/// database's own directories: names [`temp_name`] makes for `files`, and
/// their fixed names before 0.9.56. Called once at open, when the commit
/// log has shown the directory holds a database and before anything is
/// written; never in the database's own directory, which may hold the
/// application's files. Never fails the open: a file that cannot be
/// removed, or a directory that cannot be listed, is kept and reported
/// ([`StorageEvent::LeftoverKept`]), since a leftover is only space.
///
/// [`StorageEvent::LeftoverKept`]: crate::StorageEvent::LeftoverKept
pub(crate) fn remove_leftovers(
    dir: &Path,
    files: &OwnFiles,
    report: &mut dyn FnMut(crate::observe::StorageEvent),
) {
    let mut kept = |path: PathBuf, error: Error| {
        report(crate::observe::StorageEvent::LeftoverKept { path, error });
    };
    let entries = match disk::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            kept(
                dir.to_path_buf(),
                Error::storage("listing a database directory", e),
            );
            return;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                kept(
                    dir.to_path_buf(),
                    Error::storage("listing a database directory", e),
                );
                return;
            }
        };
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| is_leftover(name, files))
        {
            if let Err(e) = disk::remove_file(entry.path()) {
                kept(entry.path(), Error::storage("removing a temporary file", e));
            }
        }
    }
}

/// What [`temp_name`] puts between a file's name and its random part.
const TEMP_TAG: &str = ".nex-";

/// The name [`owned_here`] makes its file under.
const OWNER_PROBE: &str = "owner";

/// Whether `name` is a temporary file nex-db left in a directory whose
/// files are `files`: exactly one of its names, [`TEMP_TAG`], 32 lowercase
/// hex digits, and `.tmp`, or one of its names before 0.9.56. Anything else
/// in the directory is kept.
fn is_leftover(name: &str, files: &OwnFiles) -> bool {
    if files.old.contains(&name) {
        return true;
    }
    let Some(rest) = name.strip_suffix(".tmp") else {
        return false;
    };
    let Some((stem, random)) = rest.rsplit_once(TEMP_TAG) else {
        return false;
    };
    files.own.contains(&stem)
        && random.len() == 32
        && random
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The directory holding `path`: `.` for a bare name.
fn parent(path: &Path) -> &Path {
    match path.parent() {
        Some(up) if !up.as_os_str().is_empty() => up,
        _ => Path::new("."),
    }
}

/// Replace `path` with `bytes` so that a crash leaves either the old file or
/// the new one, never a mix: write a new file under a [`temp_name`] (made
/// with [`create_new`], so it follows no link), sync it, rename it to
/// `path` with `.next` added, rename that over `path`, then sync the
/// directory. A file under the `.next` name is always whole, so where the
/// rename over `path` is not one step (FAT and exFAT remove the old file
/// first) and a crash leaves the new file alone, [`read_optional`] takes it.
/// Read these files only through [`read_optional`].
///
/// A `.next` left alone that way is given the file's name first, as
/// [`read_optional`] does: the rename to `.next` replaces what is there, and
/// where that too is two steps, a crash between them would otherwise take
/// the only copy and leave the new one under its temporary name. Cost: one
/// look-up of the name per write.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let next = next_of(path);
    let mut tmp = None;
    let mut changed = false;
    let mut write = || -> io::Result<()> {
        // Must stay before the rename to `.next`.
        put_next_in_place(path)?;
        let name = tmp.insert(temp_name(path)?);
        let mut file = create_new(name)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        crash_point!();
        #[cfg(test)]
        cut_rename_if_asked(&next)?;
        disk::rename(&*name, &next)?;
        crash_point!();
        #[cfg(test)]
        run_hook(&BETWEEN_RENAMES);
        match disk::rename(&next, path) {
            Ok(()) => {}
            // A read that found no file took the `.next` to the file's
            // name itself (`read_optional`): done, when it holds these
            // bytes, once the name is flushed as below. The writers of one
            // file take turns, so other bytes there were written from
            // outside the database.
            Err(e) if e.kind() == io::ErrorKind::NotFound => match disk::read(path) {
                Ok(held) if held == bytes => {}
                Ok(_) => {
                    changed = true;
                    return Err(e);
                }
                Err(_) => return Err(e),
            },
            Err(e) => return Err(e),
        }
        sync_dir(parent(path))
    };
    let result = write();
    if changed {
        return Err(Error::corrupt(
            "a database file (written from outside the database while it was replaced)",
            0,
        ));
    }
    result.map_err(|e| {
        // Never past the rename to `.next`: then the name is gone.
        if let Some(tmp) = &tmp {
            let _ = disk::remove_file(tmp);
        }
        Error::storage("replacing a database file", e)
    })
}

/// Give a `.next` that has no file beside it under `path` the file's name
/// (see [`write_atomic`]); nothing when the file is there or no `.next` is.
fn put_next_in_place(path: &Path) -> io::Result<()> {
    if disk::exists(path)? {
        return Ok(());
    }
    match disk::rename(next_of(path), path) {
        Ok(()) => sync_dir(parent(path)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Tests only: a hook run once by a file operation on this thread.
#[cfg(test)]
type Hook = std::cell::RefCell<Option<Box<dyn FnMut()>>>;

#[cfg(test)]
thread_local! {
    /// Tests only: called by `write_atomic` on this thread between its
    /// rename to the `.next` name and its rename to the file's own name.
    static BETWEEN_RENAMES: Hook = const { std::cell::RefCell::new(None) };
    /// Tests only: called by `read_optional` on this thread once it found
    /// no file, before it looks for a `.next`.
    static AFTER_READ_MISS: Hook = const { std::cell::RefCell::new(None) };
    /// Whether the next rename to a `.next` name on this thread stops
    /// halfway, as a two-step rename cut by a crash: the file it replaces
    /// removed, the new one not renamed.
    static CUT_RENAME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Tests only: run the hook in `cell` once, if set (taken while it runs,
/// so a hook that reads or writes does not call itself).
#[cfg(test)]
fn run_hook(cell: &'static std::thread::LocalKey<Hook>) {
    let hook = cell.with(std::cell::RefCell::take);
    if let Some(mut hook) = hook {
        hook();
    }
}

#[cfg(test)]
fn cut_rename_if_asked(next: &Path) -> io::Result<()> {
    if CUT_RENAME.with(|cut| cut.replace(false)) {
        let _ = disk::remove_file(next);
        return Err(io::Error::other("the rename stopped halfway"));
    }
    Ok(())
}

/// Make a rename in `dir` durable. Windows offers no way to open a directory
/// through the standard library; NTFS journals the rename itself.
fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        disk::File::open(dir)?.sync_all()
    }
    // The crash tests' simulated disk syncs directories on every host; a
    // real Windows path cannot be opened as a directory, as without them.
    #[cfg(all(outage, not(unix)))]
    {
        disk::File::open(dir).map_or(Ok(()), |dir| dir.sync_all())
    }
    #[cfg(all(not(outage), not(unix)))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Give the file at `from` the name `to`, replacing what is there, and make
/// the rename durable: for a copy written whole (with [`write_atomic`])
/// under a name of its own, which takes the file's place in one step.
#[cfg_attr(not(feature = "auth"), allow(dead_code))]
pub(crate) fn rename_over(from: &Path, to: &Path) -> Result<()> {
    disk::rename(from, to)
        .and_then(|()| sync_dir(parent(to)))
        .map_err(|e| Error::storage("replacing a database file", e))
}

/// Remove the file at `path`, if there is one, and make that durable.
#[cfg_attr(not(feature = "auth"), allow(dead_code))]
pub(crate) fn remove_durably(path: &Path) -> Result<()> {
    match disk::remove_file(path) {
        Ok(()) => sync_dir(parent(path)).map_err(|e| Error::storage("removing a file", e)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::storage("removing a file", e)),
    }
}

/// Make `dir`'s own name durable in the directory holding it: for a store
/// directory another crate created, which syncs what is inside it only.
#[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
pub(crate) fn sync_parent(dir: &Path) -> Result<()> {
    sync_dir(parent(dir)).map_err(|e| Error::storage("syncing a directory", e))
}

/// Make the names in `dir` (files created, renamed, or removed) durable,
/// as [`sync_dir`] does, for a directory another crate wrote.
#[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
pub(crate) fn sync_names(dir: &Path) -> Result<()> {
    sync_dir(dir).map_err(|e| Error::storage("syncing a directory", e))
}

/// Make an existing lsm-db store's names durable before the store opens.
///
/// lsm-db installs a new manifest by a rename it makes durable with a
/// directory sync after it. If the process stops (or the sync fails) between
/// the two, the next open reads the new manifest and, with `secure_delete`,
/// wipes the runs only the old one names; a power cut before the rename
/// reached the disk then brings back the old manifest naming wiped runs, and
/// the store no longer opens. Syncing the directory first makes the rename
/// durable before anything is wiped. Where the standard library cannot sync
/// a directory (Windows) this does nothing. A store not created yet has
/// nothing to make durable.
///
/// Cost: one directory sync per store open; nothing on the write path.
///
/// # Errors
///
/// [`Error::SyncFailed`] when the sync fails: the store is not opened, and
/// the database is marked so that no open takes it until it is copied
/// ([`mark_sync_failed`]). [`Error::Storage`] when the directory cannot be
/// read.
#[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
pub(crate) fn settle_store(dir: &Path) -> Result<()> {
    match disk::metadata(dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(Error::storage("reading a store directory", e)),
    }
    if sync_dir(dir).is_err() {
        if let Some(database) = database_of(dir) {
            mark_sync_failed(database);
        }
        return Err(Error::SyncFailed);
    }
    Ok(())
}

/// The file in `<database>/core` that a failed write or sync leaves: no
/// open takes the database while it is there.
pub(crate) const SYNC_FAILED: &str = "SYNC_FAILED";

/// Mark the database in `database` as one a write or sync failed in, so
/// that no later open takes it until someone has copied the directory and
/// removed the mark. A sync that failed once can pass the next time without
/// the data it was to make durable (Linux reports a failed write-back once
/// and clears it), so a store that failed to sync must not be trusted or
/// written again before it is copied. Best effort: on a disk that refuses
/// this write too, the running process still refuses every write.
pub(crate) fn mark_sync_failed(database: &Path) {
    let _ = write_atomic(
        &database.join("core").join(SYNC_FAILED),
        b"A write or sync to disk failed while this database was open.\n\
          Copy the whole directory before anything else, then follow\n\
          docs/RECOVERY.md. Remove this file to open the database again.\n",
    );
}

/// True when [`mark_sync_failed`] marked the database in `database`: the
/// mark under its own name, or under its `.next` name alone, where a stop
/// between the two renames of [`write_atomic`] leaves it.
///
/// # Errors
///
/// [`Error::Storage`] when the mark cannot be looked for.
pub(crate) fn sync_failed_marked(database: &Path) -> Result<bool> {
    let mark = database.join("core").join(SYNC_FAILED);
    for path in [next_of(&mark), mark] {
        match disk::metadata(&path) {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::storage("looking for a failed sync's mark", e)),
        }
    }
    Ok(false)
}

/// The database directory a store directory is in: the nearest directory
/// above it with the lock file and a `core` directory.
#[cfg_attr(not(any(feature = "auth", feature = "content")), allow(dead_code))]
fn database_of(store: &Path) -> Option<&Path> {
    store.ancestors().skip(1).find(|above| {
        disk::metadata(above.join(LOCK_FILE)).is_ok()
            && disk::metadata(above.join("core")).is_ok_and(|m| m.is_dir())
    })
}

/// Open the lsm-db store in `dir`: [`settle_store`] first, then the open,
/// then the store directory's own name made durable in its parent (lsm-db
/// syncs what is inside the store only).
#[cfg(any(feature = "auth", feature = "content"))]
pub(crate) fn open_store(dir: &Path, config: lsm_db::LsmConfig) -> Result<lsm_db::Lsm> {
    settle_store(dir)?;
    remove_bloom_sidecars(dir)?;
    let store = lsm_db::Lsm::open_with(dir, config).map_err(|err| match err {
        // Every check an open fails (a run or the manifest missing or
        // damaged) is damage on disk: the open removed nothing, and the
        // store is copied before anything else. Matched on the kind, not
        // the text, so a reworded message keeps the mapping.
        lsm_db::Error::Corruption { reason } => Error::StoreDamaged {
            store: dir.to_path_buf(),
            reason,
        },
        other => Error::from(other),
    })?;
    sync_parent(dir)?;
    Ok(store)
}

/// Remove every bloom filter sidecar (`<run>.bloom`, and its `.tmp`) from
/// the store directory `dir`. lsm-db reads them only when some crate of the
/// application turns on its `bloom` feature (this crate never does); its
/// checksum is not keyed, so the account store's set hash cannot vouch for
/// what a point read through one answers. Without them lsm-db reads every
/// run: slower point reads with
/// that feature on, the same answers. Cost: one directory listing per store
/// at open.
#[cfg(any(feature = "auth", feature = "content"))]
fn remove_bloom_sidecars(dir: &Path) -> Result<()> {
    let entries = match disk::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(Error::storage("reading a store directory", e)),
    };
    let mut removed = false;
    for entry in entries {
        let entry = entry.map_err(|e| Error::storage("reading a store directory", e))?;
        let name = entry.file_name();
        // Without regard to case: a file system that ignores case opens
        // `run.sst.BLOOM` as `run.sst.bloom`.
        let name = name.to_string_lossy().to_ascii_lowercase();
        if name.ends_with(".bloom") || name.ends_with(".bloom.tmp") {
            disk::remove_file(entry.path())
                .map_err(|e| Error::storage("removing a bloom filter file", e))?;
            removed = true;
        }
    }
    if removed {
        sync_dir(dir).map_err(|e| Error::storage("syncing a store directory", e))?;
    }
    Ok(())
}

/// Ownership of a database directory. Held for the life of the database;
/// released by the operating system when the process ends, however it ends.
#[derive(Debug)]
pub(crate) struct DirLock {
    _file: File,
    #[cfg_attr(any(nex_file_lock, not(unix)), allow(dead_code))]
    path: PathBuf,
}

impl DirLock {
    /// Take the lock on `dir`, or fail with [`Error::Locked`] when another
    /// owner holds it.
    pub(crate) fn acquire(dir: &Path) -> Result<DirLock> {
        let path = dir.join(LOCK_FILE);
        let file = lock_file(&path)?;
        Ok(DirLock { _file: file, path })
    }
}

/// Rust 1.89 and later: an advisory lock through the standard library
/// (`flock` on Unix, `LockFileEx` on Windows).
#[cfg(nex_file_lock)]
#[allow(clippy::incompatible_msrv)]
fn lock_file(path: &Path) -> Result<File> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|e| Error::storage("opening the lock file", e))?;
    match file.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => return Err(Error::Locked),
        Err(std::fs::TryLockError::Error(e)) => {
            return Err(Error::storage("locking the database directory", e));
        }
    }
    write_pid(&mut file).map_err(|e| Error::storage("writing the lock file", e))?;
    Ok(file)
}

/// Windows before Rust 1.89: open the lock file with no sharing, which the
/// system refuses to every other open until this handle closes.
#[cfg(all(not(nex_file_lock), windows))]
fn lock_file(path: &Path) -> Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    /// `ERROR_SHARING_VIOLATION`.
    const SHARING_VIOLATION: i32 = 32;
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(SHARING_VIOLATION) {
                Error::Locked
            } else {
                Error::storage("opening the lock file", e)
            }
        })?;
    write_pid(&mut file).map_err(|e| Error::storage("writing the lock file", e))?;
    Ok(file)
}

/// Unix before Rust 1.89: the standard library has no file lock, so the lock
/// file holds the owner's process id. A file naming a live process is held;
/// a process that has ended is detected (through `/proc` on Linux, through
/// `ps` elsewhere) and its lock is taken over. Two processes taking over the
/// same stale lock at the same moment is not excluded; builds with Rust 1.89
/// or later use a real lock instead.
#[cfg(all(not(nex_file_lock), unix))]
fn lock_file(path: &Path) -> Result<File> {
    if let Some(bytes) = read_optional(path)? {
        let pid = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| text.trim().parse::<u32>().ok());
        if let Some(pid) = pid {
            if process_is_alive(pid) {
                return Err(Error::Locked);
            }
        }
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|e| Error::storage("opening the lock file", e))?;
    write_pid(&mut file).map_err(|e| Error::storage("writing the lock file", e))?;
    Ok(file)
}

#[cfg(all(not(nex_file_lock), unix))]
fn process_is_alive(pid: u32) -> bool {
    if cfg!(target_os = "linux") {
        Path::new("/proc").join(pid.to_string()).exists()
    } else {
        ps_finds(pid)
    }
}

/// True when `ps` lists `pid`, or when `ps` cannot be run: not knowing leaves
/// the directory locked. One process spawn, only at open, and only when a
/// lock file is already there.
#[cfg(all(not(nex_file_lock), unix))]
fn ps_finds(pid: u32) -> bool {
    std::process::Command::new("/bin/ps")
        .arg("-p")
        .arg(pid.to_string())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_or(true, |status| status.success())
}

#[cfg(nex_file_lock)]
impl Drop for DirLock {
    #[allow(clippy::incompatible_msrv)]
    fn drop(&mut self) {
        // Closing the file is not enough. On Unix the lock belongs to the
        // open file, and a child process the program starts holds a copy of
        // every open file from its start until it runs its program, so a
        // reopen right after this one closed could find the directory still
        // held (`Error::Locked`). Unlocking lets go for every copy at once.
        // If it fails, the close that follows still lets go once the copies
        // are gone.
        let _ = self._file.unlock();
    }
}

#[cfg(all(not(nex_file_lock), unix))]
impl Drop for DirLock {
    fn drop(&mut self) {
        // Only the pid-file fallback removes its file, and only when it still
        // names this process.
        if let Ok(Some(bytes)) = read_optional(&self.path) {
            let own = std::process::id().to_string();
            if std::str::from_utf8(&bytes).map(str::trim) == Ok(own.as_str()) {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }
}

/// Record the owner's process id in the lock file, for diagnostics.
fn write_pid(file: &mut File) -> io::Result<()> {
    use std::io::Seek;
    file.set_len(0)?;
    let _ = file.seek(io::SeekFrom::Start(0))?;
    write!(file, "{}", std::process::id())?;
    file.sync_all()
}

/// Power cuts on the simulated disk of the crash-test kit, built with
/// `RUSTFLAGS="--cfg outage"`: what a database's open acknowledged must
/// survive every state a power cut could leave.
#[cfg(all(test, outage))]
mod power_cut {
    use super::*;

    /// A new database's directories, created as an open creates them
    /// (`<root>/data/site`, then `core` in it), and a file written in the
    /// deepest: once acknowledged, it is there after a power cut.
    #[test]
    fn test_a_new_database_directory_survives_a_power_cut() {
        let report = outage::check(
            |root, acks| {
                let site = root.join("data").join("site");
                create_dir(&site)?;
                let core = site.join("core");
                create_dir(&core)?;
                write_atomic(&core.join("catalog"), b"catalog")?;
                acks.push(());
                Ok::<(), Error>(())
            },
            |root, acked: &[()]| {
                let path = root.join("data").join("site").join("core").join("catalog");
                match read_optional(&path) {
                    Ok(Some(bytes)) if bytes == b"catalog" => Ok(()),
                    _ if acked.is_empty() => Ok(()),
                    other => Err(format!(
                        "the catalog is {other:?} after it was acknowledged"
                    )),
                }
            },
        )
        .unwrap();
        assert!(report.states_checked > 0);
    }

    /// lsm-db's steps around a manifest change, with its file calls made
    /// on the simulated disk: a run flushed long ago (acknowledged), then a
    /// compaction that installs a manifest naming only its output by a
    /// rename, and stops before the directory sync after it; then the next
    /// open, which reads the manifest and wipes (zeroes, flushes, removes)
    /// every run it does not name. `settle` runs [`settle_store`] before
    /// that open, as [`open_store`] does.
    fn store_steps(settle: bool) -> impl Fn(&Path, &mut outage::Acks<()>) -> io::Result<()> {
        fn put(path: &Path, bytes: &[u8]) -> io::Result<()> {
            let mut file = disk::File::create(path)?;
            file.write_all(bytes)?;
            file.sync_all()
        }
        fn install(store: &Path, runs: &str) -> io::Result<()> {
            put(&store.join("MANIFEST.tmp"), runs.as_bytes())?;
            disk::rename(store.join("MANIFEST.tmp"), store.join("MANIFEST"))
        }
        move |root, acks| {
            let store = root.join("store");
            create_dir(&store).map_err(|e| io::Error::other(e.to_string()))?;
            put(&store.join("1.run"), b"flushed long ago")?;
            install(&store, "1.run")?;
            sync_dir(&store)?;
            acks.push(());

            // The compaction: its output, then the manifest naming it alone.
            put(&store.join("2.run"), b"flushed long ago")?;
            install(&store, "2.run")?;
            // Stopped here: the directory sync that makes the rename
            // durable never ran.

            // The next open.
            if settle {
                settle_store(&store).map_err(|e| io::Error::other(e.to_string()))?;
            }
            let named =
                String::from_utf8(disk::read(store.join("MANIFEST"))?).map_err(io::Error::other)?;
            for run in ["1.run", "2.run"] {
                if run != named {
                    let mut file = disk::OpenOptions::new().write(true).open(store.join(run))?;
                    let len = file.metadata()?.len();
                    file.write_all(&vec![0; usize::try_from(len).unwrap_or(0)])?;
                    file.sync_data()?;
                    drop(file);
                    disk::remove_file(store.join(run))?;
                }
            }
            sync_dir(&store)?;
            acks.push(());
            Ok(())
        }
    }

    /// After every power cut, the manifest names a run that holds what was
    /// flushed.
    fn store_check(root: &Path, acked: &[()]) -> std::result::Result<(), String> {
        if acked.is_empty() {
            return Ok(());
        }
        let store = root.join("store");
        let named = disk::read(store.join("MANIFEST")).map_err(|e| format!("no manifest: {e}"))?;
        let named = String::from_utf8(named).map_err(|e| e.to_string())?;
        match disk::read(store.join(&named)) {
            Ok(bytes) if bytes == b"flushed long ago" => Ok(()),
            other => Err(format!("the manifest names {named}, which holds {other:?}")),
        }
    }

    /// A store directory synced before the open: no power cut leaves the
    /// old manifest naming a wiped run.
    #[test]
    fn test_a_store_directory_is_synced_before_the_store_opens() {
        let report = outage::check(store_steps(true), store_check).unwrap();
        assert!(report.states_checked > 0);
    }

    /// Without the sync, a power cut after the open's wipe can bring back
    /// the old manifest naming the wiped run: the case the sync closes.
    #[test]
    fn test_without_the_sync_a_wiped_run_can_come_back_named() {
        let failure = outage::check(store_steps(false), store_check)
            .unwrap_err()
            .to_string();
        assert!(
            failure.contains("the manifest names 1.run, which holds"),
            "{failure}"
        );
    }

    /// A database directory an earlier version created and never synced:
    /// the next open makes its name durable before anything in it is
    /// acknowledged.
    #[test]
    fn test_an_unsynced_directory_from_before_is_made_durable_at_open() {
        let report = outage::check(
            |root, acks| {
                let site = root.join("site");
                // As before 0.9.35: created, never synced.
                disk::create_dir_all(&site)?;
                create_dir(&site).map_err(|e| io::Error::other(e.to_string()))?;
                let core = site.join("core");
                create_dir(&core).map_err(|e| io::Error::other(e.to_string()))?;
                write_atomic(&core.join("catalog"), b"catalog")
                    .map_err(|e| io::Error::other(e.to_string()))?;
                acks.push(());
                io::Result::Ok(())
            },
            |root, acked: &[()]| {
                let path = root.join("site").join("core").join("catalog");
                match read_optional(&path) {
                    Ok(Some(bytes)) if bytes == b"catalog" => Ok(()),
                    _ if acked.is_empty() => Ok(()),
                    other => Err(format!(
                        "the catalog is {other:?} after it was acknowledged"
                    )),
                }
            },
        )
        .unwrap();
        assert!(report.states_checked > 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-fs-{name}-{}-{}",
            std::process::id(),
            id_forge::ulid::Ulid::new()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A read that finds no file while a write is between its two renames
    /// takes the `.next` to the file's name; the write still succeeds, and
    /// both see the new file. (The sealed mark is written while backups
    /// look for it.)
    #[test]
    fn test_a_read_between_a_writes_renames_leaves_the_write_done() {
        let dir = temp_dir("read-between");
        let path = dir.join("mark");
        let seen = std::rc::Rc::new(std::cell::RefCell::new(None));
        {
            let (seen, path) = (seen.clone(), path.clone());
            BETWEEN_RENAMES.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move || {
                    *seen.borrow_mut() = Some(read_optional(&path).unwrap());
                }));
            });
        }
        write_atomic(&path, b"sealed\n").unwrap();
        assert_eq!(seen.take(), Some(Some(b"sealed\n".to_vec())));
        assert_eq!(read_optional(&path).unwrap(), Some(b"sealed\n".to_vec()));
        assert!(!next_of(&path).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    /// A `.next` taken away and other bytes put under the file's name
    /// between a write's two renames (from outside the database, as the
    /// writers of one file take turns) fail the write as a file that failed
    /// a check, not as a failed disk.
    #[test]
    fn test_a_write_whose_file_was_replaced_from_outside_midway_says_so() {
        let dir = temp_dir("replaced-midway");
        let path = dir.join("mark");
        {
            let path = path.clone();
            BETWEEN_RENAMES.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move || {
                    let _ = disk::remove_file(next_of(&path));
                    disk::write(&path, b"other").unwrap();
                }));
            });
        }
        let err = write_atomic(&path, b"sealed\n").unwrap_err();
        assert!(matches!(err, Error::Unreadable { .. }), "{err:?}");
        assert!(!err.to_string().contains("Check the disk"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// A read that found no file, and then no `.next` because a write put
    /// it in place meanwhile, reads the file rather than answer none.
    #[test]
    fn test_a_read_that_missed_a_file_written_meanwhile_reads_it() {
        let dir = temp_dir("read-missed");
        let path = dir.join("mark");
        {
            let path = path.clone();
            AFTER_READ_MISS.with(|cell| {
                *cell.borrow_mut() = Some(Box::new(move || {
                    write_atomic(&path, b"sealed\n").unwrap();
                }));
            });
        }
        assert_eq!(read_optional(&path).unwrap(), Some(b"sealed\n".to_vec()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_write_atomic_replaces_contents() {
        let dir = temp_dir("atomic");
        let path = dir.join("file");
        write_atomic(&path, b"one").unwrap();
        write_atomic(&path, b"two").unwrap();
        assert_eq!(read_optional(&path).unwrap().unwrap(), b"two");
        assert!(!path.with_extension("tmp").exists());
        assert!(!next_of(&path).exists());
        fs::remove_dir_all(dir).unwrap();
    }

    /// The temporary file is new each time and taken only when nothing is
    /// there: a file placed beforehand under `<name>.tmp`, or a link there,
    /// is neither written through nor moved, and none is left behind.
    #[test]
    fn test_a_write_goes_through_no_file_that_was_there() {
        let dir = temp_dir("planted");
        let path = dir.join("catalog.ckpt");
        let planted = dir.join("catalog.tmp");
        fs::write(&planted, b"not the database's").unwrap();
        #[cfg(unix)]
        let outside = {
            let outside = dir.join("outside");
            fs::write(&outside, b"outside").unwrap();
            std::os::unix::fs::symlink(&outside, dir.join("keys.tmp")).unwrap();
            outside
        };
        write_atomic(&path, b"one").unwrap();
        #[cfg(unix)]
        write_atomic(&dir.join("keys"), b"key").unwrap();
        assert_eq!(fs::read(&planted).unwrap(), b"not the database's");
        #[cfg(unix)]
        assert_eq!(fs::read(&outside).unwrap(), b"outside");
        let first = temp_name(&path).unwrap();
        assert_ne!(first, temp_name(&path).unwrap());
        assert!(is_leftover(
            first.file_name().unwrap().to_str().unwrap(),
            &CORE_FILES
        ));
        fs::write(&first, b"there").unwrap();
        assert!(create_new(&first).is_err());
        fs::remove_file(&first).unwrap();
        let mut names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| !n.starts_with("keys") && n != "outside")
            .collect();
        names.sort();
        assert_eq!(names, ["catalog.ckpt", "catalog.tmp"]);
        fs::remove_dir_all(dir).unwrap();
    }

    /// What a crash leaves of temporary files goes at open, and nothing
    /// else does: each directory has its own names, and the database's own
    /// directory, which may hold the application's files, is left alone.
    #[test]
    fn test_leftover_temporary_files_go_at_open() {
        let dir = temp_dir("leftovers");
        drop(crate::open(&dir).unwrap());
        let random = "0123456789abcdef0123456789abcdef";
        let core = dir.join("core");
        let auth = dir.join("auth");
        let left = [
            core.join(format!("catalog.ckpt.nex-{random}.tmp")),
            core.join("catalog.tmp"),
            auth.join(format!("keyring.nex-{random}.tmp")),
            auth.join(format!("owner.nex-{random}.tmp")),
            auth.join("key.tmp"),
        ];
        // Files of others named like ours: none is removed.
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut kept = vec![
            dir.join("SWITCH.tmp"),
            dir.join("keys.tmp"),
            dir.join("sessions.tmp"),
            dir.join(format!("catalog.ckpt.nex-{random}.tmp")),
            core.join("key.tmp"),
            core.join(format!("keyring.nex-{random}.tmp")),
            auth.join("catalog.tmp"),
            core.join("notes.tmp"),
            core.join(format!("notes.nex-{random}.tmp")),
            core.join(format!("catalog.ckpt.{random}.tmp")),
            core.join(format!("catalog.ckpt.nex-{}.tmp", &random[1..])),
            core.join(format!("catalog.ckpt.nex-{}0.tmp", random)),
            core.join(format!("catalog.ckpt-nex-{random}.tmp")),
            core.join(format!("my.catalog.ckpt.nex-{random}.tmp")),
            auth.join(format!("keyring.nex-{random}.tmp.old")),
        ];
        // Names that differ from a leftover's only in case: the same file
        // where names ignore case (Windows, macOS).
        #[cfg(target_os = "linux")]
        kept.extend([
            core.join(format!(
                "catalog.ckpt.nex-{}.tmp",
                random.to_ascii_uppercase()
            )),
            auth.join(format!("keyring.nex-{random}.TMP")),
        ]);
        for file in left.iter().chain(&kept) {
            fs::write(file, b"left").unwrap();
        }
        drop(crate::open(&dir).unwrap());
        for file in &left {
            assert!(!file.exists(), "{}", file.display());
        }
        for file in &kept {
            assert!(file.exists(), "{}", file.display());
        }
        fs::remove_dir_all(dir).unwrap();
    }

    /// A directory is narrowed only when this process's user owns it: one
    /// another user owns (here `/tmp`, owned by root, open to all) keeps
    /// its mode, and the probe file leaves nothing behind. Run as root,
    /// a directory given to another user is left as well.
    #[cfg(all(unix, not(outage)))]
    #[test]
    fn test_only_a_directory_this_user_owns_is_narrowed() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        let dir = temp_dir("owned");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(owned_here(&dir));
        narrow(&dir, 0o700);
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
        let me = {
            let probe = dir.join("me");
            fs::write(&probe, b"").unwrap();
            fs::metadata(&probe).unwrap().uid()
        };
        let tmp = Path::new("/tmp");
        if fs::metadata(tmp).unwrap().uid() != me {
            let before = mode(tmp);
            assert!(!owned_here(tmp));
            narrow(tmp, 0o700);
            assert_eq!(mode(tmp), before);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    /// Nothing is removed from a directory before it holds a database:
    /// opened over another program's folder, its files named like ours
    /// stay.
    #[test]
    fn test_nothing_goes_before_the_directory_holds_a_database() {
        let dir = temp_dir("not-yet");
        let core = dir.join("core");
        let auth = dir.join("auth");
        fs::create_dir_all(&core).unwrap();
        fs::create_dir_all(&auth).unwrap();
        let theirs = [core.join("catalog.tmp"), auth.join("keys.tmp")];
        for file in &theirs {
            fs::write(file, b"theirs").unwrap();
        }
        drop(crate::open(&dir).unwrap());
        for file in &theirs {
            assert!(file.exists(), "{}", file.display());
        }
        fs::remove_dir_all(dir).unwrap();
    }

    /// A leftover that cannot be removed (here a directory under the name)
    /// is kept and reported, and the database opens.
    #[test]
    fn test_a_leftover_that_cannot_go_is_reported_and_the_open_goes_on() {
        #[derive(Clone, Default)]
        struct Kept(std::sync::Arc<std::sync::Mutex<Vec<PathBuf>>>);
        impl crate::Observer for Kept {
            fn on_storage_event(&self, event: &crate::StorageEvent) {
                if let crate::StorageEvent::LeftoverKept { path, error } = event {
                    assert!(matches!(error, Error::Storage { .. }), "{error:?}");
                    self.0.lock().unwrap().push(path.clone());
                }
            }
        }
        let dir = temp_dir("kept");
        drop(crate::open(&dir).unwrap());
        let stuck = dir.join("core").join("catalog.tmp");
        fs::create_dir(&stuck).unwrap();
        let kept = Kept::default();
        let db = crate::Database::builder(&dir)
            .observer(kept.clone())
            .open()
            .unwrap();
        assert_eq!(*kept.0.lock().unwrap(), std::slice::from_ref(&stuck));
        drop(db);
        assert!(stuck.is_dir());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_a_file_left_only_under_its_next_name_is_read() {
        let dir = temp_dir("only-next");
        let path = dir.join("catalog.ckpt");
        write_atomic(&path, b"one").unwrap();
        write_atomic(&path, b"two").unwrap();
        // A crash in the middle of the rename over the file, where it takes
        // two steps: the old file removed, the new one not yet renamed.
        fs::rename(&path, next_of(&path)).unwrap();
        assert!(!path.exists());
        assert_eq!(read_optional(&path).unwrap().unwrap(), b"two");
        assert!(path.exists());
        assert!(!next_of(&path).exists());
        // Written again from there as usual.
        write_atomic(&path, b"three").unwrap();
        assert_eq!(read_optional(&path).unwrap().unwrap(), b"three");
        fs::remove_dir_all(dir).unwrap();
    }

    /// A write to a file whose name a crash took, leaving its copy under
    /// `.next` alone, never takes that copy, even when its own rename to
    /// `.next` stops halfway.
    #[test]
    fn test_a_write_after_a_lost_name_keeps_the_copy_under_next() {
        let dir = temp_dir("lost-name-write");
        let path = dir.join("catalog.ckpt");
        write_atomic(&path, b"one").unwrap();
        write_atomic(&path, b"two").unwrap();
        fs::rename(&path, next_of(&path)).unwrap();
        CUT_RENAME.with(|cut| cut.set(true));
        assert!(write_atomic(&path, b"three").is_err());
        assert_eq!(read_optional(&path).unwrap().unwrap(), b"two");
        // And written from there as usual.
        fs::rename(&path, next_of(&path)).unwrap();
        write_atomic(&path, b"three").unwrap();
        assert_eq!(read_optional(&path).unwrap().unwrap(), b"three");
        assert!(!next_of(&path).exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_a_crash_between_the_renames_leaves_the_old_file() {
        let dir = temp_dir("between");
        let path = dir.join("keyring");
        write_atomic(&path, b"old").unwrap();
        // The new file named `.next` and the old one still in place: the
        // write never returned, and the old file is read.
        fs::write(next_of(&path), b"new").unwrap();
        assert_eq!(read_optional(&path).unwrap().unwrap(), b"old");
        // The next write replaces the leftover.
        write_atomic(&path, b"newer").unwrap();
        assert_eq!(read_optional(&path).unwrap().unwrap(), b"newer");
        assert!(!next_of(&path).exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_a_partial_temporary_file_is_never_read() {
        let dir = temp_dir("partial-tmp");
        let path = dir.join("sessions.ckpt");
        // A crash while the first copy was written: only the temporary file.
        fs::write(path.with_extension("tmp"), b"cut sho").unwrap();
        assert!(read_optional(&path).unwrap().is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_read_optional_missing_is_none() {
        let dir = temp_dir("missing");
        assert!(read_optional(&dir.join("nope")).unwrap().is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(all(not(nex_file_lock), unix))]
    #[test]
    fn test_ps_finds_live_process_and_not_ended_one() {
        assert!(ps_finds(std::process::id()));
        let mut child = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("exit 0")
            .spawn()
            .unwrap();
        let pid = child.id();
        let _ = child.wait().unwrap();
        assert!(!ps_finds(pid));
    }

    /// A copy of the lock file still open, as a child process holds one
    /// from its start until it runs its program, does not keep the
    /// directory held once its owner has let go: a reopen at once succeeds.
    #[cfg(all(nex_file_lock, unix))]
    #[test]
    fn test_a_copy_of_the_lock_file_does_not_hold_the_directory() {
        let dir = temp_dir("lock-copy");
        let first = DirLock::acquire(&dir).unwrap();
        let copy = first._file.try_clone().unwrap();
        drop(first);
        let again = DirLock::acquire(&dir);
        assert!(again.is_ok(), "{again:?}");
        drop(copy);
        drop(again);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn test_acquire_second_owner_is_locked() {
        let dir = temp_dir("lock");
        let first = DirLock::acquire(&dir).unwrap();
        assert!(matches!(DirLock::acquire(&dir), Err(Error::Locked)));
        drop(first);
        let again = DirLock::acquire(&dir).unwrap();
        drop(again);
        fs::remove_dir_all(dir).unwrap();
    }
}
