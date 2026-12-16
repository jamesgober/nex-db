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
            let next = next_of(path);
            match disk::rename(&next, path) {
                Ok(()) => {
                    sync_dir(parent(path)).map_err(err)?;
                    disk::read(path).map(Some).map_err(err)
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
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

/// The directory holding `path`: `.` for a bare name.
fn parent(path: &Path) -> &Path {
    match path.parent() {
        Some(up) if !up.as_os_str().is_empty() => up,
        _ => Path::new("."),
    }
}

/// Replace `path` with `bytes` so that a crash leaves either the old file or
/// the new one, never a mix: write a temporary file, sync it, rename it to
/// `path` with `.next` added, rename that over `path`, then sync the
/// directory. A file under the `.next` name is always whole, so where the
/// rename over `path` is not one step (FAT and exFAT remove the old file
/// first) and a crash leaves the new file alone, [`read_optional`] takes it.
/// Read these files only through [`read_optional`].
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    let next = next_of(path);
    let write = || -> io::Result<()> {
        let mut options = disk::OpenOptions::new();
        let _ = options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        crash_point!();
        disk::rename(&tmp, &next)?;
        crash_point!();
        disk::rename(&next, path)?;
        sync_dir(parent(path))
    };
    write().map_err(|e| Error::storage("replacing a database file", e))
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

/// True when [`mark_sync_failed`] marked the database in `database`.
///
/// # Errors
///
/// [`Error::Storage`] when the mark cannot be looked for.
pub(crate) fn sync_failed_marked(database: &Path) -> Result<bool> {
    match disk::metadata(database.join("core").join(SYNC_FAILED)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(Error::storage("looking for a failed sync's mark", e)),
    }
}

/// Open the lsm-db store in `dir`, then make the store directory's own name
/// durable in its parent (lsm-db syncs what is inside the store only).
#[cfg(any(feature = "auth", feature = "content"))]
pub(crate) fn open_store(dir: &Path, config: lsm_db::LsmConfig) -> Result<lsm_db::Lsm> {
    let store = lsm_db::Lsm::open_with(dir, config)?;
    sync_parent(dir)?;
    Ok(store)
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
