//! Sealed mode: auth keys out of memory until an operator unseals.

use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use nex_db::{
    Database, Entity, Error, Keys, Observer, RealmPolicy, RestorePoint, SecurityEvent, SessionSpec,
    SignIn, Standing, Validation,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-sealed-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )))
    }

    fn at(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const PASSWORD: &str = "correct horse battery staple";

fn sealed<T: std::fmt::Debug>(result: nex_db::Result<T>) -> bool {
    matches!(result, Err(Error::Sealed))
}

fn sign_in(db: &Database, identifier: &str) -> String {
    let SignIn::Success { token, .. } = db
        .auth()
        .sign_in(identifier, PASSWORD, SessionSpec::web())
        .unwrap()
    else {
        panic!("sign-in");
    };
    token.as_str().to_owned()
}

fn valid(db: &Database, token: &str) -> bool {
    matches!(db.auth().validate(token).unwrap(), Validation::Valid(_))
}

#[derive(Clone, Default)]
struct Events(Arc<Mutex<Vec<SecurityEvent>>>);

impl Observer for Events {
    fn on_security_event(&self, event: &SecurityEvent) {
        self.0.lock().unwrap().push(*event);
    }
}

#[test]
fn test_a_sealed_database_refuses_auth_calls_and_serves_content() {
    let dir = TempDir::new("refuses");
    let events = Events::default();
    let db = Database::builder(&dir.0)
        .observer(events.clone())
        .open()
        .unwrap();
    let account = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let token = sign_in(&db, "ann@example.com");
    let hashed = db.auth().hash_password(PASSWORD).unwrap();
    let api_key = db
        .auth()
        .create_api_key(account, &["posts:read"], None)
        .unwrap();
    assert!(!db.is_sealed());

    db.seal().unwrap();
    assert!(db.is_sealed());
    // Every auth call that needs a key is refused.
    assert!(sealed(db.auth().validate(&token)));
    assert!(sealed(db.auth().sign_in(
        "ann@example.com",
        PASSWORD,
        SessionSpec::web()
    )));
    assert!(sealed(db.auth().hash_password(PASSWORD)));
    assert!(sealed(db.auth().create_account("bo@example.com", &hashed)));
    assert!(sealed(db.auth().sign_up("bo@example.com", PASSWORD)));
    assert!(sealed(db.auth().issue_session(account, SessionSpec::web())));
    assert!(sealed(db.auth().account(account)));
    assert!(sealed(db.auth().standing(account)));
    assert!(sealed(db.auth().sessions(account)));
    assert!(sealed(db.auth().revoke_all(account)));
    assert!(sealed(db.auth().revoke(&token)));
    assert!(sealed(
        db.auth().verify_password("ann@example.com", PASSWORD)
    ));
    assert!(sealed(db.auth().validate_api_key(api_key.as_str())));
    assert!(sealed(db.auth().plant_decoy()));
    assert!(sealed(db.auth().erase_account(account)));
    assert!(sealed(db.read(|r| r.auth().validate(&token))));
    assert!(sealed(db.commit(|tx| tx.auth().revoke_all(account))));
    // A sign-up as one commit (account, roles, standing, profile) is
    // refused whole: nothing of it lands.
    assert!(sealed(db.commit(|tx| {
        let cy = tx.auth().create_account("cy@example.com", &hashed)?;
        tx.auth().assign_roles(cy, &[])?;
        tx.auth()
            .set_standing(cy, Standing::PendingVerification, None)?;
        tx.content()
            .create(Entity::new("profile").field("account", cy).path("/u/cy"))
    })));
    assert!(
        db.content()
            .resolve(nex_db::DEFAULT_SITE, "/u/cy")
            .unwrap()
            .is_none()
    );
    assert!(sealed(db.define_realm("staff", RealmPolicy::new())));
    // Content goes on, in its own commits and in shared ones.
    let page = db.content().create(Entity::new("page").path("/a")).unwrap();
    db.commit(|tx| tx.content().create(Entity::new("page").path("/b")))
        .unwrap();
    assert!(db.content().draft(page).unwrap().is_some());
    // A second seal changes nothing.
    db.seal().unwrap();

    db.unseal().unwrap();
    assert!(!db.is_sealed());
    // The session issued before the seal is valid again.
    assert!(valid(&db, &token));
    let _ = sign_in(&db, "ann@example.com");
    db.define_realm("staff", RealmPolicy::new()).unwrap();
    // The refused sign-up left its identifier free.
    let _ = db.auth().create_account("cy@example.com", &hashed).unwrap();
    // A second unseal changes nothing.
    db.unseal().unwrap();
    assert_eq!(
        *events.0.lock().unwrap(),
        [SecurityEvent::Sealed, SecurityEvent::Unsealed]
    );
}

/// A backup taken while sealed, once checkpoints have cut the log past the
/// session checkpoint the seal wrote, restores and opens sealed, and an
/// unseal brings its sessions back. A later backup into the directory
/// works while no auth change follows the base, and is refused, before it
/// copies anything, once one does: the restored database opens sealed and
/// could not apply it. The directory still restores as it was.
#[test]
fn test_a_backup_taken_sealed_restores_and_opens_sealed() {
    let dir = TempDir::new("backup");
    let live = dir.at("live");
    let backup = dir.at("backup");
    let db = Database::builder(&live)
        .checkpoint_every(16 * 1024)
        .open()
        .unwrap();
    let _ = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let token = sign_in(&db, "ann@example.com");
    db.seal().unwrap();
    // Ordinary checkpoints cut the log past the seal's session checkpoint.
    let body = "x".repeat(1000);
    for i in 0..200 {
        let _ = db
            .content()
            .put(
                Entity::new("page")
                    .field("body", body.as_str())
                    .path(format!("/p{i}")),
            )
            .unwrap();
    }
    // Let the checkpoints catch up first: one still running on the puts
    // could cut the log past the first backup before the second one, which
    // then has to go into a new directory (as documented).
    db.compact().unwrap();
    let first = db.backup(&backup).unwrap();
    let _ = db
        .content()
        .put(Entity::new("page").path("/later"))
        .unwrap();
    let later = db.backup(&backup).unwrap();
    assert!(later.incremental());
    // Unsealed, an auth change: the next backup into the directory is
    // refused, and leaves it as it was.
    db.unseal().unwrap();
    let _ = db.auth().sign_up("bo@example.com", PASSWORD).unwrap();
    assert!(matches!(
        db.backup(&backup),
        Err(Error::Invalid {
            field: "backup directory",
            ..
        })
    ));
    // A backup into a new directory is not sealed.
    let fresh = db.backup(dir.at("fresh")).unwrap();
    drop(db);

    for (name, point) in [
        ("base", RestorePoint::Position(first.base())),
        ("latest", RestorePoint::Latest),
    ] {
        let into = dir.at(&format!("restored-{name}"));
        let at = nex_db::restore(&backup, &into, point).unwrap();
        assert!(at <= later.position());
        let db = Database::open(&into).unwrap();
        assert!(db.is_sealed(), "{name}");
        assert!(sealed(db.auth().validate(&token)));
        assert!(
            db.content()
                .resolve(nex_db::DEFAULT_SITE, "/p199")
                .unwrap()
                .is_some(),
            "{name}"
        );
        db.unseal().unwrap();
        assert!(valid(&db, &token), "{name}");
        drop(db);
        // Unsealed for good.
        let db = Database::open(&into).unwrap();
        assert!(!db.is_sealed());
        assert!(valid(&db, &token));
    }
    let into = dir.at("restored-fresh");
    assert_eq!(
        nex_db::restore(dir.at("fresh"), &into, RestorePoint::Latest).unwrap(),
        fresh.position()
    );
    let db = Database::open(&into).unwrap();
    assert!(!db.is_sealed());
    assert!(valid(&db, &token));
    assert!(matches!(
        db.auth()
            .verify_password("bo@example.com", PASSWORD)
            .unwrap(),
        nex_db::PasswordCheck::Verified(_)
    ));
}

#[test]
fn test_a_seal_outlives_reopens_checkpoints_and_log_truncation() {
    let dir = TempDir::new("reopen");
    let (token, staff_token) = {
        let db = Database::builder(&dir.0)
            .checkpoint_every(64 * 1024)
            .open()
            .unwrap();
        db.define_realm("staff", RealmPolicy::new()).unwrap();
        let _ = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let staff = db.auth_realm("staff").unwrap();
        let _ = staff.sign_up("ann@example.com", PASSWORD).unwrap();
        let SignIn::Success {
            token: staff_token, ..
        } = staff
            .sign_in("ann@example.com", PASSWORD, SessionSpec::web())
            .unwrap()
        else {
            panic!("staff sign-in");
        };
        let token = sign_in(&db, "ann@example.com");
        db.seal().unwrap();
        (token, staff_token.as_str().to_owned())
    };
    let body = "x".repeat(2000);
    let mut pages = Vec::new();
    for round in 0..2 {
        let db = Database::builder(&dir.0)
            .checkpoint_every(64 * 1024)
            .open()
            .unwrap();
        assert!(db.is_sealed(), "opened unsealed after round {round}");
        assert!(sealed(db.auth().validate(&token)));
        assert!(sealed(
            db.auth_realm("staff").unwrap().validate(&staff_token)
        ));
        // Enough content for several checkpoints, each truncating the log.
        for i in 0..200 {
            pages.push(
                db.content()
                    .create(
                        Entity::new("page")
                            .field("body", body.as_str())
                            .path(format!("/r{round}/{i}")),
                    )
                    .unwrap(),
            );
        }
    }
    let db = Database::open(&dir.0).unwrap();
    db.unseal().unwrap();
    assert!(valid(&db, &token));
    assert!(matches!(
        db.auth_realm("staff")
            .unwrap()
            .validate(&staff_token)
            .unwrap(),
        Validation::Valid(_)
    ));
    // Unsealed for good, even with no checkpoint after the unseal (as
    // after a kill): the next open holds the keys, and the sessions.
    std::mem::forget(db);
    let copy = TempDir::new("reopen-copy");
    copy_dir(&dir.0, &copy.0);
    let db = Database::open(&copy.0).unwrap();
    assert!(!db.is_sealed());
    assert!(valid(&db, &token));
    let _ = sign_in(&db, "ann@example.com");
    for page in pages {
        assert!(db.content().draft(page).unwrap().is_some());
    }
}

#[test]
fn test_a_crash_after_a_seal_reopens_sealed() {
    let dir = TempDir::new("crash");
    let db = Database::open(&dir.0).unwrap();
    let _ = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let token = sign_in(&db, "ann@example.com");
    db.seal().unwrap();
    let page = db.content().create(Entity::new("page").path("/a")).unwrap();
    // As after a kill: no checkpoint on the way out.
    std::mem::forget(db);
    // The forgotten handle still holds the directory's lock in this
    // process; a copy of the directory stands in for the next start.
    let copy = TempDir::new("crash-copy");
    copy_dir(&dir.0, &copy.0);
    let db = Database::open(&copy.0).unwrap();
    assert!(db.is_sealed());
    assert!(db.content().draft(page).unwrap().is_some());
    db.unseal().unwrap();
    assert!(valid(&db, &token));
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else if entry.file_name() != "LOCK" {
            // A lock file names this process, which is still running: the
            // copy must not hold one.
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

#[test]
fn test_a_seal_waits_for_an_auth_commit_under_way() {
    let dir = TempDir::new("waits");
    let db = Arc::new(Database::open(&dir.0).unwrap());
    let account = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let staged = Arc::new(AtomicBool::new(false));
    let committer = {
        let db = Arc::clone(&db);
        let staged = Arc::clone(&staged);
        std::thread::spawn(move || {
            let result = db.commit(|tx| {
                let _ = tx.auth().revoke_all(account)?;
                staged.store(true, Ordering::Release);
                std::thread::sleep(Duration::from_millis(300));
                Ok(())
            });
            (result, Instant::now())
        })
    };
    while !staged.load(Ordering::Acquire) {
        std::thread::yield_now();
    }
    db.seal().unwrap();
    let sealed_at = Instant::now();
    let (result, committed_at) = committer.join().unwrap();
    // The seal waited for the commit, which the seal refused.
    assert!(committed_at <= sealed_at);
    assert!(matches!(result, Err(Error::Sealed)), "{result:?}");
    db.unseal().unwrap();
    assert_eq!(db.auth().revoke_all(account).unwrap(), 0);
}

#[test]
fn test_a_seal_inside_a_commit_is_refused() {
    let dir = TempDir::new("inside");
    let db = Database::open(&dir.0).unwrap();
    let result = db.commit(|tx| {
        let _ = tx.content().create(Entity::new("page"))?;
        db.seal()
    });
    assert!(matches!(result, Err(Error::Invalid { .. })), "{result:?}");
    assert!(!db.is_sealed());
}

#[test]
fn test_an_unseal_needs_the_key_source() {
    let dir = TempDir::new("source");
    let keys = TempDir::new("source-key");
    std::fs::create_dir_all(&keys.0).unwrap();
    let key = keys.at("root.key");
    let open = || Database::builder(&dir.0).keys(Keys::file(&key)).open();
    let db = open().unwrap();
    let _ = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let token = sign_in(&db, "ann@example.com");
    db.seal().unwrap();
    // The key moved away: the unseal fails and the database stays sealed.
    let away = keys.at("away.key");
    std::fs::rename(&key, &away).unwrap();
    assert!(matches!(db.unseal(), Err(Error::KeyUnavailable)));
    assert!(db.is_sealed());
    assert!(sealed(db.auth().validate(&token)));
    // Another key: refused as well.
    std::fs::write(&key, [7u8; 32]).unwrap();
    assert!(db.unseal().is_err());
    assert!(db.is_sealed());
    std::fs::rename(&away, &key).unwrap();
    db.unseal().unwrap();
    assert!(valid(&db, &token));
    drop(db);
    // A sealed database still checks its key when it opens.
    let db = open().unwrap();
    db.seal().unwrap();
    drop(db);
    std::fs::write(&key, [7u8; 32]).unwrap();
    assert!(open().is_err());
}

#[test]
fn test_a_sealed_primary_ships_to_its_replica() {
    let t = TempDir::new("replica");
    let primary = Database::open(t.at("primary")).unwrap();
    let _ = primary.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let _ = primary.backup(t.at("backup")).unwrap();
    let _ = nex_db::restore(t.at("backup"), t.at("replica"), RestorePoint::Latest).unwrap();
    let replica = nex_db::open_replica(t.at("replica")).unwrap();
    primary.seal().unwrap();
    let page = primary
        .content()
        .create(Entity::new("page").path("/a"))
        .unwrap();
    let mut shipment = Vec::new();
    let shipped = primary.ship(replica.position(), &mut shipment).unwrap();
    assert_eq!(replica.receive(&mut shipment.as_slice()).unwrap(), shipped);
    assert!(replica.content().draft(page).unwrap().is_some());
}

/// Where a rename over a file takes two steps (FAT and exFAT), a crash can
/// leave the sealed mark only under its `.next` name: the database opens
/// sealed, and an unseal removes both names.
#[test]
fn test_a_sealed_mark_left_under_its_next_name_keeps_the_database_sealed() {
    let dir = TempDir::new("next-name");
    let mark = dir.at("auth").join("sealed");
    let mut next = mark.clone().into_os_string();
    next.push(".next");
    let next = PathBuf::from(next);
    {
        let db = Database::open(&dir.0).unwrap();
        let _ = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        db.seal().unwrap();
    }
    std::fs::rename(&mark, &next).unwrap();
    let db = Database::open(&dir.0).unwrap();
    assert!(db.is_sealed());
    assert!(sealed(db.auth().sign_up("bo@example.com", PASSWORD)));
    // A copy under the `.next` name beside the mark, as a crash in a
    // second seal could leave: the unseal removes it too.
    std::fs::copy(&mark, &next).unwrap();
    db.unseal().unwrap();
    assert!(!mark.exists());
    assert!(!next.exists());
    drop(db);
    let db = Database::open(&dir.0).unwrap();
    assert!(!db.is_sealed());
    let _ = sign_in(&db, "ann@example.com");
}
