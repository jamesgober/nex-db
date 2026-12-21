//! Backups taken while the database runs, and point-in-time restores.

use std::path::{Path, PathBuf};

use nex_db::{
    Database, Entity, Error, PasswordCheck, Position, RestorePoint, RevokeReason, SessionSpec,
    Standing, Validation,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-backup-{name}-{}-{}",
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

fn sign_up(db: &Database, who: &str) -> nex_db::AccountId {
    let hash = db.auth().hash_password(PASSWORD).unwrap();
    db.auth().create_account(who, &hash).unwrap()
}

fn page(db: &Database, path: &str) -> nex_db::EntityId {
    let rid = db
        .content()
        .create(Entity::new("page").field("title", path).path(path))
        .unwrap();
    let _ = db.content().publish(rid).unwrap();
    rid
}

fn resolves(db: &Database, path: &str) -> bool {
    db.content()
        .resolve(nex_db::DEFAULT_SITE, path)
        .unwrap()
        .is_some()
}

fn open(dir: &Path) -> Database {
    Database::open(dir).unwrap()
}

#[test]
fn test_a_full_backup_restores_every_engine() {
    let t = TempDir::new("full");
    let (live, backup, restored) = (t.at("live"), t.at("backup"), t.at("restored"));
    let (ann, token, info) = {
        let db = open(&live);
        let ann = sign_up(&db, "ann@example.com");
        let token = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
        let _ = page(&db, "/home");
        db.define_realm("staff", nex_db::RealmPolicy::new())
            .unwrap();
        let staff = db.auth_realm("staff").unwrap();
        let hash = staff.hash_password(PASSWORD).unwrap();
        let _ = staff.create_account("sam@example.com", &hash).unwrap();
        let info = db.backup(&backup).unwrap();
        assert!(!info.incremental() && info.holds_key());
        assert_eq!(info.base(), info.position());
        // Writes after the backup are not in it.
        let _ = page(&db, "/later");
        (ann, token, info)
    };
    let at = nex_db::restore(&backup, &restored, RestorePoint::Latest).unwrap();
    assert_eq!(at, info.position());
    let db = open(&restored);
    assert!(db.auth().account(ann).unwrap().is_some());
    assert!(matches!(
        db.auth().validate(&token).unwrap(),
        Validation::Valid(_)
    ));
    assert!(resolves(&db, "/home") && !resolves(&db, "/later"));
    assert!(matches!(
        db.auth_realm("staff")
            .unwrap()
            .verify_password("sam@example.com", PASSWORD)
            .unwrap(),
        PasswordCheck::Verified(_)
    ));
    assert!(matches!(
        db.auth()
            .verify_password("ann@example.com", PASSWORD)
            .unwrap(),
        PasswordCheck::Verified(_)
    ));
    // The restored database takes new commits.
    let _ = page(&db, "/after");
    drop(db);
    assert!(resolves(&open(&restored), "/after"));
}

#[test]
fn test_later_backups_add_commits_and_restores_pick_a_point() {
    let t = TempDir::new("points");
    let backup = t.at("backup");
    let (first, middle, last) = {
        let db = open(&t.at("live"));
        let _ = page(&db, "/one");
        let first = db.backup(&backup).unwrap();
        let _ = page(&db, "/two");
        let middle = db.backup(&backup).unwrap();
        assert!(middle.incremental() && middle.base() == first.base());
        let _ = page(&db, "/three");
        let last = db.backup(&backup).unwrap();
        // Nothing new: the same position.
        assert_eq!(db.backup(&backup).unwrap().position(), last.position());
        (first, middle, last)
    };
    // Times that do not depend on the clock's steps: after every commit,
    // and before the backup.
    let later = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
    let cases = [
        (
            "base",
            RestorePoint::Position(first.position()),
            [true, false, false],
        ),
        (
            "middle",
            RestorePoint::Position(middle.position()),
            [true, true, false],
        ),
        ("time", RestorePoint::At(later), [true, true, true]),
        ("latest", RestorePoint::Latest, [true, true, true]),
    ];
    for (name, point, want) in cases {
        let into = t.at(name);
        let _ = nex_db::restore(&backup, &into, point).unwrap();
        let db = open(&into);
        let got = ["/one", "/two", "/three"].map(|p| resolves(&db, p));
        assert_eq!(got, want, "{name}");
    }
    // Points outside the backup, a used directory, and no backup.
    assert!(matches!(
        nex_db::restore(
            &backup,
            t.at("early"),
            RestorePoint::At(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1))
        ),
        Err(Error::Invalid { .. })
    ));
    let outside = Position::from_u64(last.position().get() + 1);
    assert!(matches!(
        nex_db::restore(&backup, t.at("x"), RestorePoint::Position(outside)),
        Err(Error::Invalid { .. })
    ));
    assert!(matches!(
        nex_db::restore(&backup, t.at("latest"), RestorePoint::Latest),
        Err(Error::Invalid { .. })
    ));
    assert!(matches!(
        nex_db::restore(t.at("latest"), t.at("y"), RestorePoint::Latest),
        Err(Error::Invalid { .. })
    ));
    // Another database cannot add to this backup.
    let other = open(&t.at("other"));
    assert!(matches!(other.backup(&backup), Err(Error::Invalid { .. })));
}

#[test]
fn test_revocations_after_the_restore_point_stay() {
    let t = TempDir::new("revocations");
    let backup = t.at("backup");
    let (point, ann, bob, cy, ann_token, bob_token, cy_token) = {
        let db = open(&t.at("live"));
        let ann = sign_up(&db, "ann@example.com");
        let bob = sign_up(&db, "bob@example.com");
        let cy = sign_up(&db, "cy@example.com");
        let ann_token = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
        let bob_token = db.auth().issue_session(bob, SessionSpec::web()).unwrap();
        let cy_token = db.auth().issue_session(cy, SessionSpec::web()).unwrap();
        let point = db.backup(&backup).unwrap().position();
        // After the point: a sign-out, a ban, a password change, an
        // erasure, and an ordinary write.
        assert!(db.auth().revoke(&ann_token).unwrap());
        db.auth()
            .set_standing(bob, Standing::Banned { reason: 7 }, None)
            .unwrap();
        let new = db.auth().hash_password("a new password").unwrap();
        db.auth().set_password(cy, &new).unwrap();
        let _ = page(&db, "/later");
        let dan = sign_up(&db, "dan@example.com");
        db.auth().erase_account(dan).unwrap();
        let _ = db.backup(&backup).unwrap();
        (point, ann, bob, cy, ann_token, bob_token, cy_token)
    };
    let into = t.at("restored");
    assert_eq!(
        nex_db::restore(&backup, &into, RestorePoint::Position(point)).unwrap(),
        point
    );
    for _ in 0..2 {
        // Applied once; a second open finds nothing more to apply.
        let db = open(&into);
        assert!(!resolves(&db, "/later"));
        assert_eq!(
            db.auth().validate(&ann_token).unwrap(),
            Validation::Revoked {
                reason: RevokeReason::Revoked
            }
        );
        assert!(!matches!(
            db.auth().validate(&bob_token).unwrap(),
            Validation::Valid(_)
        ));
        assert_eq!(
            db.auth().standing(bob).unwrap(),
            Some(Standing::Banned { reason: 7 })
        );
        // The old password no longer works, and its sessions ended.
        assert_eq!(
            db.auth()
                .verify_password("cy@example.com", PASSWORD)
                .unwrap(),
            PasswordCheck::Failed
        );
        assert!(matches!(
            db.auth()
                .verify_password("cy@example.com", "a new password")
                .unwrap(),
            PasswordCheck::Verified(a) if a == cy
        ));
        assert!(!matches!(
            db.auth().validate(&cy_token).unwrap(),
            Validation::Valid(_)
        ));
        assert!(db.auth().account(ann).unwrap().is_some());
    }
}

/// Whether any file under `dir` holds `key`'s bytes.
fn holds(dir: &Path, key: &[u8; 32]) -> bool {
    std::fs::read_dir(dir).unwrap().any(|entry| {
        let path = entry.unwrap().path();
        if path.is_dir() {
            holds(&path, key)
        } else {
            std::fs::read(&path).unwrap().windows(32).any(|w| w == key)
        }
    })
}

fn signs_in(db: &Database, who: &str) -> bool {
    matches!(
        db.auth()
            .sign_in(who, PASSWORD, SessionSpec::web())
            .unwrap(),
        nex_db::SignIn::Success { .. }
    )
}

/// A key the application derived; never written by nex-db.
const SECRET: [u8; 32] = [
    0x3a, 0x91, 0x0c, 0x5e, 0xd2, 0x47, 0x88, 0x1f, 0x6b, 0xe0, 0x24, 0x7d, 0xb3, 0x59, 0x0a, 0xc6,
    0x12, 0x9f, 0x4e, 0x73, 0xa8, 0x2d, 0xf1, 0x66, 0x05, 0xbc, 0x38, 0xd9, 0x7a, 0x41, 0xe5, 0x93,
];

fn secret() -> nex_db::Keys {
    nex_db::Keys::secret(&mut SECRET.clone())
}

#[test]
fn test_a_database_under_a_secret_key_keeps_no_key_on_disk_or_in_backups() {
    let t = TempDir::new("secret");
    let db = Database::builder(t.at("db")).keys(secret()).open().unwrap();
    let _ = sign_up(&db, "ann@example.com");
    let _ = page(&db, "/a");
    let _ = db.backup(t.at("backup")).unwrap();
    drop(db);
    assert!(!t.at("db").join("auth").join("keys").exists());
    assert!(!holds(&t.at("db"), &SECRET));
    assert!(!holds(&t.at("backup"), &SECRET));

    let _ = nex_db::restore(t.at("backup"), t.at("restored"), RestorePoint::Latest).unwrap();
    // Only the same bytes open it.
    for keys in [
        nex_db::Keys::in_directory(),
        nex_db::Keys::secret(&mut [9; 32]),
        nex_db::Keys::secret(&mut [0; 32]),
    ] {
        assert!(matches!(
            Database::builder(t.at("restored")).keys(keys).open(),
            Err(Error::KeyUnavailable)
        ));
    }
    let db = Database::builder(t.at("restored"))
        .keys(secret())
        .open()
        .unwrap();
    assert!(signs_in(&db, "ann@example.com"));
    assert!(resolves(&db, "/a"));
}

#[test]
fn test_moving_to_a_secret_key_leaves_later_backups_without_key_material() {
    let t = TempDir::new("to-secret");
    let db = open(&t.at("db"));
    let _ = sign_up(&db, "ann@example.com");
    let _ = page(&db, "/a");
    let file = std::fs::read(t.at("db").join("auth").join("keys")).unwrap();
    let mut old = [0u8; 32];
    old.copy_from_slice(&file[2..34]);
    // A backup with the key in the directory holds it.
    let _ = db.backup(t.at("before")).unwrap();
    assert!(holds(&t.at("before"), &old));

    db.rekey(secret()).unwrap();
    assert!(!t.at("db").join("auth").join("keys").exists());
    let _ = db.backup(t.at("after")).unwrap();
    drop(db);
    for dir in ["db", "after"] {
        assert!(!holds(&t.at(dir), &old));
        assert!(!holds(&t.at(dir), &SECRET));
    }
    let _ = nex_db::restore(t.at("after"), t.at("restored"), RestorePoint::Latest).unwrap();
    assert!(matches!(
        Database::builder(t.at("restored")).open(),
        Err(Error::KeyUnavailable)
    ));
    let db = Database::builder(t.at("restored"))
        .keys(secret())
        .open()
        .unwrap();
    assert!(signs_in(&db, "ann@example.com"));
    assert!(resolves(&db, "/a"));
}

/// A later backup holds writes only while it appends the new records: the
/// archive is opened and read before writes wait, however large it is.
/// Prints the longest commit wait during the backup and outside it.
#[test]
#[allow(clippy::print_stdout)]
fn test_a_later_backup_holds_writes_only_for_the_new_records() {
    use std::{
        sync::atomic::{AtomicBool, Ordering},
        time::{Duration, Instant},
    };

    let t = TempDir::new("wait");
    let backup = t.at("backup");
    let db = open(&t.at("live"));
    let _ = page(&db, "/base");
    let _ = db.backup(&backup).unwrap();
    // About 20 MiB of archive to read again at the next backup.
    let body = "x".repeat(64 * 1024);
    for i in 0..320 {
        let _ = db
            .content()
            .create(
                Entity::new("page")
                    .field("body", body.as_str())
                    .path(format!("/big/{i}")),
            )
            .unwrap();
    }
    let _ = db.backup(&backup).unwrap();
    let _ = page(&db, "/new");

    let stop = AtomicBool::new(false);
    let (took, during, outside) = std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            let mut waits = Vec::new();
            let mut n = 0;
            while !stop.load(Ordering::Acquire) {
                let started = Instant::now();
                let _ = db
                    .content()
                    .create(Entity::new("page").path(format!("/w/{n}")))
                    .unwrap();
                waits.push((started, started.elapsed()));
                n += 1;
            }
            waits
        });
        std::thread::sleep(Duration::from_millis(200));
        let from = Instant::now();
        let info = db.backup(&backup).unwrap();
        let to = Instant::now();
        std::thread::sleep(Duration::from_millis(200));
        stop.store(true, Ordering::Release);
        let waits = writer.join().unwrap();
        assert!(info.incremental());
        let overlaps = |started: Instant, wait: Duration| started <= to && started + wait >= from;
        let longest = |keep: bool| {
            waits
                .iter()
                .filter(|(s, w)| overlaps(*s, *w) == keep)
                .map(|(_, w)| *w)
                .max()
                .unwrap_or_default()
        };
        (to - from, longest(true), longest(false))
    });
    println!(
        "later backup over a 20 MiB archive: took {took:?}; longest commit wait during it \
         {during:?}, outside it {outside:?}"
    );
    // The archive is read before writes wait: a commit never waits for the
    // whole backup.
    assert!(during < took, "{during:?} {took:?}");
    let at = nex_db::restore(&backup, t.at("restored"), RestorePoint::Latest).unwrap();
    let restored = open(&t.at("restored"));
    assert!(resolves(&restored, "/base") && resolves(&restored, "/new"));
    assert!(at.get() >= 323);
}

/// A first backup takes a directory that holds only the lock file a
/// failed attempt left, and refuses one whose lock another owner holds.
#[test]
fn test_a_first_backup_takes_a_directory_holding_only_its_lock() {
    let t = TempDir::new("lockonly");
    let backup = t.at("backup");
    std::fs::create_dir_all(&backup).unwrap();
    std::fs::write(backup.join("LOCK"), b"").unwrap();
    let db = open(&t.at("live"));
    let _ = page(&db, "/one");
    let info = db.backup(&backup).unwrap();
    assert!(!info.incremental());
    // Anything else still refuses it.
    let other = t.at("used");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("notes.txt"), b"x").unwrap();
    assert!(matches!(db.backup(&other), Err(Error::Invalid { .. })));
    // A directory whose lock is held, here by an open database, is refused
    // before anything is read or written in it.
    let held = t.at("held");
    let holder = open(&held);
    assert!(matches!(db.backup(&held), Err(Error::Locked)));
    drop(holder);
}

/// Seed `db` with `pages` published pages of 16 KiB each.
fn seed_pages(db: &Database, from: usize, pages: usize) {
    let body = "s".repeat(16 * 1024);
    for chunk in (from..from + pages).step_by(100) {
        let to = (chunk + 100).min(from + pages);
        db.commit(|tx| {
            for i in chunk..to {
                let _ = tx.content().put(
                    Entity::new("page")
                        .field("body", body.as_str())
                        .path(format!("/seed/{i}")),
                )?;
            }
            Ok(())
        })
        .unwrap();
    }
}

/// A first backup of `db` into `to` while a writer creates pages: how
/// long the backup took, how long it says writes waited, and the longest
/// wait of a commit made while it ran.
fn first_backup_under_writes(
    db: &Database,
    to: &Path,
) -> (
    std::time::Duration,
    std::time::Duration,
    std::time::Duration,
) {
    use std::{
        sync::atomic::{AtomicBool, Ordering},
        time::{Duration, Instant},
    };
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            let mut waits = Vec::new();
            let mut n = 0;
            while !stop.load(Ordering::Acquire) {
                let started = Instant::now();
                let _ = db
                    .content()
                    .create(Entity::new("page").path(format!("/during/{n}")))
                    .unwrap();
                waits.push((started, started.elapsed()));
                n += 1;
            }
            waits
        });
        std::thread::sleep(Duration::from_millis(100));
        let from = Instant::now();
        let info = db.backup(to).unwrap();
        let until = Instant::now();
        std::thread::sleep(Duration::from_millis(100));
        stop.store(true, Ordering::Release);
        let waits = writer.join().unwrap();
        assert!(!info.incremental());
        let during = waits
            .iter()
            .filter(|(s, w)| *s <= until && *s + *w >= from)
            .map(|(_, w)| *w)
            .max()
            .unwrap_or_default();
        (until - from, info.held(), during)
    })
}

/// The first backup holds writes only for a moment at its base and while
/// it adds the last log records, not while it copies the stores: the hold
/// stays flat when the database grows tenfold.
#[test]
fn test_a_first_backup_holds_writes_the_same_at_ten_times_the_size() {
    let t = TempDir::new("flat");
    let db = open(&t.at("live"));
    seed_pages(&db, 0, 300);
    let (took_1, held_1, during_1) = first_backup_under_writes(&db, &t.at("one"));
    seed_pages(&db, 300, 2700);
    let (took_10, held_10, during_10) = first_backup_under_writes(&db, &t.at("ten"));
    println!(
        "first backup at 1x (4.8 MiB of pages): took {took_1:?}, held {held_1:?}, longest \
         commit wait {during_1:?}; at 10x: took {took_10:?}, held {held_10:?}, longest commit \
         wait {during_10:?}"
    );
    let slack = std::time::Duration::from_millis(150);
    assert!(held_10 <= held_1 * 3 + slack, "{held_1:?} {held_10:?}");
    assert!(held_10 < took_10 / 2, "{held_10:?} {took_10:?}");
    // No commit waits for the copy: with writes held for the whole copy
    // the longest wait is close to the copy's whole time.
    assert!(during_10 < took_10 / 2, "{during_10:?} {took_10:?}");
    drop(db);
    for (dir, pages) in [("one", 300), ("ten", 3000)] {
        let restored = t.at(&format!("restored-{dir}"));
        let _ = nex_db::restore(t.at(dir), &restored, RestorePoint::Latest).unwrap();
        let db = open(&restored);
        assert!(resolves(&db, "/seed/0") && resolves(&db, &format!("/seed/{}", pages - 1)));
    }
}
