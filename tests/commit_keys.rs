//! Idempotency keys: `Database::commit_with` and `enable_commit_keys`.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, Barrier},
    time::{Duration, Instant},
};

use nex_db::{
    CollectionKind, CommitOptions, Committed, Database, Entity, Error, RestorePoint, Transaction,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-commit-keys-{name}-{}-{}",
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

fn keyed(key: &str) -> CommitOptions {
    CommitOptions::new().idempotency_key(key.as_bytes())
}

/// Create a page at `path` under `key`.
fn create(db: &Database, key: &str, path: &str) -> nex_db::Result<Committed<nex_db::EntityId>> {
    db.commit_with(keyed(key), |tx| page(tx, path))
}

/// Create and publish a page at `path`.
fn page(tx: &mut Transaction<'_>, path: impl Into<String>) -> nex_db::Result<nex_db::EntityId> {
    let mut content = tx.content();
    let rid = content.create(Entity::new("page").path(path.into()))?;
    let _ = content.publish(rid)?;
    Ok(rid)
}

fn resolves(db: &Database, path: &str) -> bool {
    db.content()
        .resolve(nex_db::DEFAULT_SITE, path)
        .unwrap()
        .is_some()
}

/// The format of the catalog checkpoint, its first two bytes.
fn catalog_format(db: &Path) -> u16 {
    let bytes = std::fs::read(db.join("core").join("catalog.ckpt")).unwrap();
    u16::from_le_bytes([bytes[0], bytes[1]])
}

/// Files under `dir` that hold `needle`.
fn holders(dir: &Path, needle: &[u8]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            found.extend(holders(&path, needle));
        } else if path.file_name().is_some_and(|n| n != "LOCK")
            && std::fs::read(&path)
                .is_ok_and(|bytes| bytes.windows(needle.len()).any(|w| w == needle))
        {
            found.push(path);
        }
    }
    found
}

/// Before `enable_commit_keys` a keyed commit is refused, with nothing run
/// or written, and a commit without a key works; the database holds
/// nothing of the commit keys engine, across a reopen.
#[test]
fn test_keys_are_refused_until_enabled() {
    let dir = TempDir::new("off");
    let path = dir.at("db");
    {
        let db = Database::open(&path).unwrap();
        assert!(!db.commit_keys_enabled());
        let mut ran = false;
        let refused = db.commit_with(keyed("r-1"), |tx| {
            ran = true;
            page(tx, "/a")
        });
        assert!(
            matches!(
                &refused,
                Err(Error::Invalid {
                    field: "commit keys",
                    ..
                })
            ),
            "{refused:?}"
        );
        assert!(!ran && !resolves(&db, "/a"));
        let plain = db
            .commit_with(CommitOptions::new(), |tx| page(tx, "/b"))
            .unwrap();
        assert!(matches!(plain, Committed::New(_)));
        assert!(resolves(&db, "/b"));
    }
    let db = Database::open(&path).unwrap();
    assert!(!db.commit_keys_enabled());
    assert!(!path.join("keys").exists());
    // The catalog is still in the format 0.9.28 reads (2); enabling moves
    // it to 3, which versions before 0.9.29 refuse.
    assert_eq!(catalog_format(&path), 2);
    db.enable_commit_keys().unwrap();
    assert_eq!(catalog_format(&path), 3);
    assert!(
        db.collections()
            .iter()
            .all(|c| c.kind() != CollectionKind::Other)
    );
}

/// Once enabled: the first commit with a key is new, a second with it is
/// a duplicate naming the first one's position, across a reopen and a
/// compaction; another key is new. Enabling again does nothing, and the
/// collection is not listed.
#[test]
fn test_a_key_commits_once() {
    let dir = TempDir::new("once");
    let path = dir.at("db");
    let first = {
        let db = Database::open(&path).unwrap();
        db.enable_commit_keys().unwrap();
        db.enable_commit_keys().unwrap();
        assert!(db.commit_keys_enabled());
        assert!(matches!(
            create(&db, "r-1", "/a").unwrap(),
            Committed::New(_)
        ));
        let first = db.position();
        let mut ran = false;
        let again = db
            .commit_with(keyed("r-1"), |tx| {
                ran = true;
                page(tx, "/a-again")
            })
            .unwrap();
        assert_eq!(again, Committed::Duplicate { position: first });
        assert!(!ran && !resolves(&db, "/a-again"));
        assert!(matches!(
            create(&db, "r-2", "/b").unwrap(),
            Committed::New(_)
        ));
        first
    };
    let db = Database::open(&path).unwrap();
    assert!(db.commit_keys_enabled());
    assert_eq!(
        create(&db, "r-1", "/c").unwrap(),
        Committed::Duplicate { position: first }
    );
    db.compact().unwrap();
    drop(db);
    let db = Database::open(&path).unwrap();
    assert_eq!(
        create(&db, "r-1", "/c").unwrap(),
        Committed::Duplicate { position: first }
    );
    assert!(!resolves(&db, "/c"));
    assert!(
        db.collections()
            .iter()
            .all(|c| c.kind() != CollectionKind::Other)
    );
}

/// A closure that fails or stages nothing records no key: the key is still
/// new afterwards.
#[test]
fn test_no_key_without_a_commit() {
    let dir = TempDir::new("nothing");
    let db = Database::open(dir.at("db")).unwrap();
    db.enable_commit_keys().unwrap();
    let failed: nex_db::Result<Committed<()>> = db.commit_with(keyed("r-1"), |tx| {
        let _ = page(tx, "/a")?;
        Err(Error::Conflict)
    });
    assert!(failed.is_err());
    let empty = db.commit_with(keyed("r-1"), |_| Ok(7)).unwrap();
    assert_eq!(empty, Committed::New(7));
    assert!(matches!(
        create(&db, "r-1", "/a").unwrap(),
        Committed::New(_)
    ));
    assert!(resolves(&db, "/a"));
}

/// Keys outside 1 to 128 bytes are refused; 128 bytes is taken.
#[test]
fn test_key_lengths() {
    let dir = TempDir::new("lengths");
    let db = Database::open(dir.at("db")).unwrap();
    db.enable_commit_keys().unwrap();
    for key in [Vec::new(), vec![b'k'; 129]] {
        let result = db.commit_with(CommitOptions::new().idempotency_key(&key), |_| Ok(()));
        assert!(
            matches!(
                &result,
                Err(Error::Invalid {
                    field: "idempotency key",
                    ..
                })
            ),
            "{result:?}"
        );
    }
    let longest = vec![b'k'; 128];
    let commit = |path: &'static str| {
        db.commit_with(CommitOptions::new().idempotency_key(&longest), |tx| {
            page(tx, path)
        })
        .unwrap()
    };
    assert!(matches!(commit("/a"), Committed::New(_)));
    assert!(matches!(commit("/b"), Committed::Duplicate { .. }));
}

/// After the window a key is new again; a checkpoint drops the expired
/// keys, and a key used again then records afresh.
///
/// The checks inside the window hold only while the window has not passed,
/// which a slow machine cannot promise: each is asserted only when the time
/// since before the keyed commit, measured after the check, is still under
/// the window (with a margin for the clock's millisecond steps). The checks
/// after the window are strict. The exact boundary is tested in the
/// engine's unit tests, with the time given. A slow run can also make a
/// check inside the window commit anew, so each wait past the window is
/// measured from after the last keyed commit returned.
#[test]
fn test_keys_expire_after_the_window() {
    const WINDOW: Duration = Duration::from_secs(2);
    let inside = |since: Instant| since.elapsed() + Duration::from_millis(20) < WINDOW;
    let dir = TempDir::new("window");
    let path = dir.at("db");
    let open = || {
        Database::builder(&path)
            .idempotency_window(WINDOW)
            .checkpoint_every(1)
            .open()
            .unwrap()
    };
    let db = open();
    db.enable_commit_keys().unwrap();
    let first = Instant::now();
    assert!(matches!(
        create(&db, "r-1", "/a").unwrap(),
        Committed::New(_)
    ));
    let again = create(&db, "r-1", "/b").unwrap();
    if inside(first) {
        assert!(matches!(again, Committed::Duplicate { .. }), "{again:?}");
    }
    // Strict: past the window the key is new.
    std::thread::sleep(WINDOW + Duration::from_millis(100));
    let second = Instant::now();
    assert!(matches!(
        create(&db, "r-1", "/c").unwrap(),
        Committed::New(_)
    ));
    let position = db.position();
    let again = create(&db, "r-1", "/d").unwrap();
    if inside(second) {
        assert_eq!(again, Committed::Duplicate { position });
    }
    drop(db);
    let db = open();
    // Its own path: on a slow run the write before may have landed past
    // the window and taken `/d`; a duplicate is answered by its key alone.
    let again = create(&db, "r-1", "/d-reopened").unwrap();
    if inside(second) {
        assert_eq!(again, Committed::Duplicate { position });
    }
    assert!(resolves(&db, "/c"));
    // Strict again after a reopen: past the window the key is new.
    std::thread::sleep(WINDOW + Duration::from_millis(100));
    assert!(matches!(
        create(&db, "r-1", "/e").unwrap(),
        Committed::New(_)
    ));
    assert!(resolves(&db, "/e"));
}

/// Commits racing with one key: exactly one commits, the others find it
/// and get its position.
#[test]
fn test_racing_commits_with_one_key_commit_once() {
    let dir = TempDir::new("race");
    let db = Arc::new(Database::open(dir.at("db")).unwrap());
    db.enable_commit_keys().unwrap();
    for round in 0..20 {
        let threads = 6;
        let barrier = Arc::new(Barrier::new(threads));
        let key = format!("race-{round}");
        let handles: Vec<_> = (0..threads)
            .map(|n| {
                let (db, barrier, key) = (Arc::clone(&db), Arc::clone(&barrier), key.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    db.commit_with(keyed(&key).attempts(16), |tx| {
                        page(tx, format!("/r{round}/{n}"))
                    })
                    .unwrap()
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let new = results
            .iter()
            .filter(|r| matches!(r, Committed::New(_)))
            .count();
        assert_eq!(new, 1, "round {round}: {results:?}");
        let created = (0..threads)
            .filter(|n| resolves(&db, &format!("/r{round}/{n}")))
            .count();
        assert_eq!(created, 1, "round {round}");
        let positions: std::collections::HashSet<_> = results
            .iter()
            .filter_map(|r| match r {
                Committed::Duplicate { position } => Some(*position),
                Committed::New(_) => None,
            })
            .collect();
        assert!(positions.len() <= 1, "round {round}: {positions:?}");
    }
}

/// No file holds a key as the application sent it.
#[test]
fn test_no_file_holds_a_key() {
    const KEY: &str = "request-5b0e2c9d7a41f3e8";
    let dir = TempDir::new("raw");
    let path = dir.at("db");
    let db = Database::open(&path).unwrap();
    db.enable_commit_keys().unwrap();
    assert!(matches!(create(&db, KEY, "/a").unwrap(), Committed::New(_)));
    db.compact().unwrap();
    assert!(holders(&path, KEY.as_bytes()).is_empty());
    drop(db);
    let held = holders(&path, KEY.as_bytes());
    assert!(held.is_empty(), "{held:?}");
    // The control: the scan finds a planted copy.
    std::fs::write(path.join("control"), KEY).unwrap();
    assert_eq!(holders(&path, KEY.as_bytes()).len(), 1);
}

/// A backup holds the keys: the restored database still knows them.
#[test]
fn test_a_restore_keeps_the_keys() {
    let dir = TempDir::new("backup");
    let (live, backup, restored) = (dir.at("live"), dir.at("backup"), dir.at("restored"));
    let first = {
        let db = Database::open(&live).unwrap();
        db.enable_commit_keys().unwrap();
        assert!(matches!(
            create(&db, "r-1", "/a").unwrap(),
            Committed::New(_)
        ));
        let first = db.position();
        let _ = db.backup(&backup).unwrap();
        first
    };
    let _ = nex_db::restore(&backup, &restored, RestorePoint::Latest).unwrap();
    let db = Database::open(&restored).unwrap();
    assert!(db.commit_keys_enabled());
    assert_eq!(
        create(&db, "r-1", "/b").unwrap(),
        Committed::Duplicate { position: first }
    );
}
