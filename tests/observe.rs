//! Health and observers.

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

use nex_db::{CommitInfo, Database, Entity, Error, Health, Observer, SecurityEvent, SessionSpec};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-observe-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Default)]
struct Seen {
    commits: Vec<CommitInfo>,
    errors: Vec<String>,
    events: Vec<SecurityEvent>,
}

#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Seen>>);

impl Observer for Recorder {
    fn on_commit(&self, commit: &CommitInfo) {
        self.0.lock().unwrap().commits.push(*commit);
    }

    fn on_error(&self, error: &Error) {
        self.0.lock().unwrap().errors.push(error.code().to_owned());
    }

    fn on_security_event(&self, event: &SecurityEvent) {
        self.0.lock().unwrap().events.push(*event);
    }
}

#[test]
fn test_observer_hears_commits_errors_and_security_events() {
    let dir = TempDir::new("observer");
    let seen = Recorder::default();
    let db = Database::builder(&dir.0)
        .observer(seen.clone())
        .open()
        .unwrap();
    assert_eq!(db.health(), Health::Ready);

    let password = db.auth().hash_password("a long password").unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let rid = db.content().create(Entity::new("page").path("/x")).unwrap();
    let _ = db.content().publish(rid).unwrap();
    assert!(db.content().create(Entity::new("page").path("/x")).is_err());

    let _ = db
        .auth()
        .verify_password("ann@example.com", "wrong password")
        .unwrap();
    let _ = db
        .auth()
        .verify_password("nobody@example.com", "wrong password")
        .unwrap();
    let token = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
    assert!(db.auth().revoke(&token).unwrap());
    let _ = db.auth().validate(&token).unwrap();

    let seen = seen.0.lock().unwrap();
    // create account, create, publish, issue, revoke.
    assert_eq!(seen.commits.len(), 5);
    assert!(
        seen.commits
            .windows(2)
            .all(|w| w[0].position() < w[1].position())
    );
    assert!(seen.commits.iter().all(|c| c.attempts() == 1));
    assert_eq!(seen.errors, ["NEX-1001"]);
    assert_eq!(
        seen.events,
        [
            SecurityEvent::SignInFailed { account: Some(ann) },
            SecurityEvent::SignInFailed { account: None },
            SecurityEvent::RevokedSessionPresented,
        ]
    );
}

#[test]
fn test_repeated_failures_report_the_lock_out() {
    let dir = TempDir::new("lockout");
    let seen = Recorder::default();
    let db = Database::builder(&dir.0)
        .observer(seen.clone())
        .open()
        .unwrap();
    let password = db.auth().hash_password("a long password").unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    for _ in 0..10 {
        let _ = db
            .auth()
            .verify_password("ann@example.com", "wrong password")
            .unwrap();
    }
    let _ = db
        .auth()
        .verify_password("ann@example.com", "a long password")
        .unwrap();
    let events = seen.0.lock().unwrap().events.clone();
    assert!(events.contains(&SecurityEvent::LockedOut { account: ann }));
    assert_eq!(events.last(), Some(&SecurityEvent::SignInBlocked));
}

/// On Unix the database makes its directories owner-only, narrows a wider
/// `auth` it owns, and reports a database directory others can read
/// without changing it.
#[cfg(unix)]
#[test]
fn test_directories_others_can_read_are_narrowed_or_reported() {
    use std::os::unix::fs::PermissionsExt;
    #[derive(Clone, Default)]
    struct Wide(Arc<Mutex<Vec<(PathBuf, u32)>>>);
    impl Observer for Wide {
        fn on_storage_event(&self, event: &nex_db::StorageEvent) {
            if let nex_db::StorageEvent::OpenToOthers { path, mode } = event {
                self.0.lock().unwrap().push((path.clone(), *mode));
            }
        }
    }
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let dir = TempDir::new("modes");
    let made = dir.0.join("db");
    let wide = Wide::default();
    drop(
        Database::builder(&made)
            .observer(wide.clone())
            .open()
            .unwrap(),
    );
    assert_eq!(mode(&dir.0), 0o700);
    assert_eq!(mode(&made), 0o700);
    assert_eq!(mode(&made.join("auth")), 0o700);
    assert_eq!(mode(&made.join("auth").join("keys")), 0o600);
    assert!(wide.0.lock().unwrap().is_empty());

    let set = |path: &std::path::Path, bits| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap();
    };
    set(&made, 0o755);
    set(&made.join("auth"), 0o755);
    drop(
        Database::builder(&made)
            .observer(wide.clone())
            .open()
            .unwrap(),
    );
    assert_eq!(mode(&made), 0o755);
    assert_eq!(mode(&made.join("auth")), 0o700);
    assert_eq!(*wide.0.lock().unwrap(), [(made.clone(), 0o755)]);
}

/// On Unix a new backup directory, and the parents made for it, are
/// owner-only; a backup into a directory that exists keeps its mode.
#[cfg(unix)]
#[test]
fn test_new_backup_directories_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let dir = TempDir::new("backup-modes");
    let db = Database::open(dir.0.join("db")).unwrap();
    let nightly = dir.0.join("backups").join("nightly");
    let _ = db.backup(&nightly).unwrap();
    assert_eq!(mode(&dir.0.join("backups")), 0o700);
    assert_eq!(mode(&nightly), 0o700);
    let shared = dir.0.join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o750)).unwrap();
    let _ = db.backup(&shared).unwrap();
    assert_eq!(mode(&shared), 0o750);
}

const PASSWORD: &str = "correct horse battery staple";

/// The event an [`Alarm`] seals the database on.
#[derive(Clone, Copy)]
enum SealOn {
    Unreadable,
    Rekeyed,
    Unsealed,
    Sealed,
    Commit,
}

/// An observer that seals the database on one kind of event, and says
/// whether the seal returned well; the database is set once open.
struct Alarm {
    db: Arc<std::sync::OnceLock<Database>>,
    on: SealOn,
    sealed: Mutex<std::sync::mpsc::Sender<bool>>,
}

impl Alarm {
    fn seal(&self) {
        // A commit made while the database opens comes before it is set.
        let Some(db) = self.db.get() else { return };
        let ok = db.seal().is_ok();
        let _ = self.sealed.lock().unwrap().send(ok);
    }
}

impl Observer for Alarm {
    fn on_storage_event(&self, event: &nex_db::StorageEvent) {
        if matches!(
            (self.on, event),
            (
                SealOn::Unreadable,
                nex_db::StorageEvent::UnreadableRecord { .. }
            )
        ) {
            self.seal();
        }
    }

    fn on_security_event(&self, event: &SecurityEvent) {
        if matches!(
            (self.on, event),
            (SealOn::Rekeyed, SecurityEvent::Rekeyed)
                | (SealOn::Unsealed, SecurityEvent::Unsealed)
                | (SealOn::Sealed, SecurityEvent::Sealed)
        ) {
            self.seal();
        }
    }

    fn on_commit(&self, _commit: &CommitInfo) {
        if matches!(self.on, SealOn::Commit) {
            self.seal();
        }
    }
}

/// Open `dir` with an [`Alarm`] that seals on `on`.
fn alarmed(
    dir: &std::path::Path,
    on: SealOn,
) -> (
    Arc<std::sync::OnceLock<Database>>,
    std::sync::mpsc::Receiver<bool>,
) {
    let (sealed, wait) = std::sync::mpsc::channel();
    let slot = Arc::new(std::sync::OnceLock::new());
    let db = Database::builder(dir)
        .observer(Alarm {
            db: Arc::clone(&slot),
            on,
            sealed: Mutex::new(sealed),
        })
        .open()
        .unwrap();
    let _ = slot.set(db);
    (slot, wait)
}

/// An observer that seals when a listing left out a record that fails its
/// check (which can mean tampering): the event is raised once the
/// checkpoint has let go of its lock, so the seal, which checkpoints too,
/// returns.
#[test]
fn test_an_observer_may_seal_on_an_unreadable_record() {
    let t = TempDir::new("seal-on-unreadable");
    let bob = {
        let db = Database::open(&t.0).unwrap();
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let bob = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
        let _ = db.auth().create_api_key(ann, &["read"], None).unwrap();
        db.compact().unwrap();
        bob
    };
    {
        let store = lsm_db::Lsm::open(t.0.join("auth").join("accounts")).unwrap();
        let rows: Vec<(Vec<u8>, Vec<u8>)> = store.scan(vec![0u8]..vec![0xffu8]).unwrap().collect();
        let (key, mut value) = rows
            .into_iter()
            .find(|(k, v)| k.get(4) == Some(&b'k') && v.len() > 40)
            .unwrap();
        value[20] ^= 1;
        store.put(key, value).unwrap();
        store.flush().unwrap();
    }
    // Kept closed by the store's state row (0.9.57) until accepted as it
    // is; the record is then still read as unreadable.
    let _ = nex_db::reauthenticate(&t.0, nex_db::Keys::default()).unwrap();
    let (slot, wait) = alarmed(&t.0, SealOn::Unreadable);
    let held = Arc::clone(&slot);
    let work = std::thread::spawn(move || {
        let db = held.get().unwrap();
        let _ = db.auth().api_keys(bob);
        db.compact()
    });
    assert_eq!(
        wait.recv_timeout(std::time::Duration::from_secs(20)),
        Ok(true)
    );
    work.join().unwrap().unwrap();
    assert!(slot.get().unwrap().is_sealed());
}

/// An observer that seals on a re-key, which is told once the re-key has
/// let go of its locks: the seal returns.
#[test]
fn test_an_observer_may_seal_on_a_rekey() {
    let t = TempDir::new("seal-on-rekey");
    let (slot, wait) = alarmed(&t.0, SealOn::Rekeyed);
    let held = Arc::clone(&slot);
    let work = std::thread::spawn(move || {
        let mut key = [7u8; 32];
        held.get().unwrap().rekey(nex_db::Keys::secret(&mut key))
    });
    assert_eq!(
        wait.recv_timeout(std::time::Duration::from_secs(20)),
        Ok(true)
    );
    work.join().unwrap().unwrap();
    assert!(slot.get().unwrap().is_sealed());
}

/// An observer that seals again on `Unsealed` (a policy that keeps a
/// database sealed until an operator acts, say): the event is raised with
/// the seal lock let go, so the seal returns.
#[test]
fn test_an_observer_may_seal_on_an_unseal() {
    let t = TempDir::new("seal-on-unseal");
    let (slot, wait) = alarmed(&t.0, SealOn::Unsealed);
    slot.get().unwrap().seal().unwrap();
    let held = Arc::clone(&slot);
    let work = std::thread::spawn(move || held.get().unwrap().unseal());
    assert_eq!(
        wait.recv_timeout(std::time::Duration::from_secs(20)),
        Ok(true)
    );
    work.join().unwrap().unwrap();
    assert!(slot.get().unwrap().is_sealed());
}

/// An observer that seals again on `Sealed` (one that also seals a
/// replica, say, and calls the same code for both): the event is raised
/// with the seal lock let go, so the second seal returns at once.
#[test]
fn test_an_observer_may_seal_on_a_seal() {
    let t = TempDir::new("seal-on-seal");
    let (slot, wait) = alarmed(&t.0, SealOn::Sealed);
    let held = Arc::clone(&slot);
    let work = std::thread::spawn(move || held.get().unwrap().seal());
    assert_eq!(
        wait.recv_timeout(std::time::Duration::from_secs(20)),
        Ok(true)
    );
    work.join().unwrap().unwrap();
    assert!(slot.get().unwrap().is_sealed());
}

/// An observer that seals on a commit, the one a re-key makes included:
/// what that commit tells is raised once the re-key has let go of its
/// locks, so the seal returns, and the re-key finishes first.
#[test]
fn test_an_observer_may_seal_on_the_commit_of_a_rekey() {
    let t = TempDir::new("seal-on-rekey-commit");
    let (slot, wait) = alarmed(&t.0, SealOn::Commit);
    let held = Arc::clone(&slot);
    let work = std::thread::spawn(move || {
        let mut key = [7u8; 32];
        held.get().unwrap().rekey(nex_db::Keys::secret(&mut key))
    });
    assert_eq!(
        wait.recv_timeout(std::time::Duration::from_secs(20)),
        Ok(true)
    );
    work.join().unwrap().unwrap();
    assert!(slot.get().unwrap().is_sealed());
}
