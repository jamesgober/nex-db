//! Content at rest: log records, store values, and backups hold content
//! sealed; a re-key seals it again; content stored in plaintext converts in
//! place while it is read and written.

use std::path::{Path, PathBuf};

use nex_db::{DEFAULT_SITE, Database, Entity, Keys, Value};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-encryption-{name}-{}-{}",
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

/// True when a file under `dir` (or `dir` itself) holds `needle`. Lock
/// files hold nothing and an open database keeps them from being read. A
/// file or directory a background merge removes during the scan holds
/// nothing any more.
fn holds(dir: &Path, needle: &[u8]) -> bool {
    let gone = |e: &std::io::Error| e.kind() == std::io::ErrorKind::NotFound;
    if dir.is_file() {
        if dir.file_name().is_some_and(|name| name == "LOCK") {
            return false;
        }
        return match std::fs::read(dir) {
            Ok(bytes) => bytes.windows(needle.len()).any(|w| w == needle),
            Err(e) if gone(&e) => false,
            Err(e) => panic!("{}: {e}", dir.display()),
        };
    }
    match std::fs::read_dir(dir) {
        Ok(entries) => entries
            .filter_map(|entry| entry.ok())
            .any(|entry| holds(&entry.path(), needle)),
        Err(e) if gone(&e) => false,
        Err(e) => panic!("{}: {e}", dir.display()),
    }
}

/// A body no other test writes, so a scan finds only this one.
const BODY: &str = "a sentence only this test stores, 5f3c9e";

/// Publish a page at `path` whose body holds [`BODY`] and `n`.
fn page(db: &Database, path: &str, n: usize) -> nex_db::EntityId {
    let rid = db
        .content()
        .create(
            Entity::new("page")
                .field("body", format!("{BODY} {n}"))
                .path(path),
        )
        .unwrap();
    let _ = db.content().publish(rid).unwrap();
    rid
}

fn body(db: &Database, path: &str) -> Option<String> {
    let route = db.content().resolve(DEFAULT_SITE, path).unwrap()?;
    db.content()
        .get(route.entity())
        .unwrap()?
        .field("body")
        .and_then(Value::as_text)
        .map(str::to_owned)
}

fn sealing(db: &Database) -> bool {
    db.key_status().unwrap().content_sealing()
}

#[test]
fn test_content_is_sealed_in_the_log_the_store_and_backups() {
    let dir = TempDir::new("at-rest");
    let db = Database::open(dir.at("db")).unwrap();
    for n in 0..20 {
        let _ = page(&db, &format!("/page-{n}"), n);
    }
    // In the log only (no checkpoint yet).
    assert!(!holds(&dir.at("db"), BODY.as_bytes()));
    db.encrypt_content().unwrap();
    assert!(!sealing(&db));
    assert!(!holds(&dir.at("db"), BODY.as_bytes()));
    let _ = db.backup(dir.at("backup")).unwrap();
    assert!(!holds(&dir.at("backup"), BODY.as_bytes()));
    // Store keys stay readable: the backup's copy of the store holds the
    // paths, which shows the scan reads what the files hold.
    assert!(holds(&dir.at("backup"), b"/page-7"));
    drop(db);
    assert!(!holds(&dir.at("db"), BODY.as_bytes()));
    let db = Database::open(dir.at("db")).unwrap();
    assert_eq!(body(&db, "/page-7").unwrap(), format!("{BODY} 7"));
    // Another key opens nothing.
    drop(db);
    let other = dir.at("other.key");
    std::fs::write(&other, [9u8; 32]).unwrap();
    assert!(
        Database::builder(dir.at("db"))
            .keys(Keys::file(&other))
            .open()
            .is_err()
    );
}

#[test]
fn test_a_new_space_and_content_while_sealed_are_sealed() {
    let dir = TempDir::new("spaces");
    let db = Database::open(dir.at("db")).unwrap();
    db.seal().unwrap();
    db.define_space(
        "docs",
        nex_db::SpaceSpec::new(nex_db::Locale::new("en").unwrap()),
    )
    .unwrap();
    let docs = db.content_space("docs").unwrap();
    let rid = docs
        .create(Entity::new("page").field("body", BODY).path("/doc"))
        .unwrap();
    let _ = docs.publish(rid).unwrap();
    let _ = page(&db, "/while-sealed", 1);
    db.unseal().unwrap();
    db.encrypt_content().unwrap();
    drop(db);
    assert!(!holds(&dir.at("db"), BODY.as_bytes()));
    let db = Database::open(dir.at("db")).unwrap();
    let docs = db.content_space("docs").unwrap();
    assert!(docs.resolve(DEFAULT_SITE, "/doc").unwrap().is_some());
    assert_eq!(body(&db, "/while-sealed").unwrap(), format!("{BODY} 1"));
}

#[test]
fn test_a_rekey_seals_content_again_under_the_new_keys() {
    let dir = TempDir::new("rekey");
    let db = Database::open(dir.at("db")).unwrap();
    for n in 0..300 {
        let _ = page(&db, &format!("/r-{n}"), n);
    }
    db.encrypt_content().unwrap();
    let before = db.key_status().unwrap();
    db.rekey(Keys::file(dir.at("next.key"))).unwrap();
    let after = db.key_status().unwrap();
    assert_eq!((after.generation(), after.finishing()), (1, false));
    assert!(!after.content_sealing());
    // Heads, revisions, and routes: three values a page, at least.
    assert!(after.content_resealed() >= before.content_resealed() + 900);
    let _ = page(&db, "/after", 300);
    drop(db);
    assert!(Database::open(dir.at("db")).is_err());
    let db = Database::builder(dir.at("db"))
        .keys(Keys::file(dir.at("next.key")))
        .open()
        .unwrap();
    assert_eq!(body(&db, "/r-123").unwrap(), format!("{BODY} 123"));
    assert_eq!(body(&db, "/after").unwrap(), format!("{BODY} 300"));
    assert!(!holds(&dir.at("db"), BODY.as_bytes()));
}

/// A copy of a database written by 0.9.17 (`tests/fixtures/content-0.9.17`):
/// 300 pages in the default space and 40 in `docs` in its stores, in
/// plaintext, and 20 more pages in its log only (it was killed).
fn fixture(dir: &TempDir) -> PathBuf {
    fn copy(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let path = entry.unwrap().path();
            let target = to.join(path.file_name().unwrap());
            if path.is_dir() {
                copy(&path, &target);
            } else {
                let _ = std::fs::copy(&path, &target).unwrap();
            }
        }
    }
    let at = dir.at("db");
    copy(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/content-0.9.17"),
        &at,
    );
    at
}

fn docs_body(db: &Database, path: &str) -> Option<String> {
    let docs = db.content_space("docs").unwrap();
    let route = docs.resolve(DEFAULT_SITE, path).unwrap()?;
    docs.get(route.entity())
        .unwrap()?
        .field("body")
        .and_then(Value::as_text)
        .map(str::to_owned)
}

#[test]
fn test_content_from_0_9_17_converts_in_place_while_in_use() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    let dir = TempDir::new("convert");
    let path = fixture(&dir);
    // The control: stored in plaintext.
    assert!(holds(&path, BODY.as_bytes()));

    let db = Arc::new(Database::open(&path).unwrap());
    assert!(sealing(&db));
    assert_eq!(body(&db, "/p-319").unwrap(), format!("{BODY} 319"));
    // Readers and writers go on while the stores convert.
    let stop = Arc::new(AtomicBool::new(false));
    let worker = {
        let (db, stop) = (Arc::clone(&db), Arc::clone(&stop));
        std::thread::spawn(move || {
            let mut n = 0;
            while !stop.load(Ordering::Acquire) || n == 0 {
                let _ = page(&db, &format!("/during-{n}"), n);
                assert_eq!(body(&db, "/p-5").unwrap(), format!("{BODY} 5"));
                n += 1;
            }
            n
        })
    };
    db.encrypt_content().unwrap();
    stop.store(true, Ordering::Release);
    let written = worker.join().unwrap();
    let status = db.key_status().unwrap();
    assert!(!status.content_sealing());
    // Heads, revisions, and routes of 340 pages, and each space's settings.
    assert!(status.content_resealed() >= 3 * 340);
    for n in [0, 177, 299, 300, 319] {
        assert_eq!(
            body(&db, &format!("/p-{n}")).unwrap(),
            format!("{BODY} {n}")
        );
    }
    assert_eq!(docs_body(&db, "/d-39").unwrap(), format!("{BODY} 39"));
    assert!(body(&db, &format!("/during-{}", written - 1)).is_some());
    // A backup holds no content in plaintext. The stores' older files may
    // until compaction rewrites them, and the log's current segment file
    // until a checkpoint drops the records in it.
    let _ = db.backup(dir.at("backup")).unwrap();
    assert!(!holds(&dir.at("backup"), BODY.as_bytes()));
    // The control: older store files and the log still hold plaintext.
    assert!(holds(&path, BODY.as_bytes()));
    // `compact` merges the stores and drops the log below its last record,
    // wiping what it replaces: no file holds the plaintext 0.9.17 wrote.
    db.compact().unwrap();
    assert!(!holds(&path, BODY.as_bytes()));
    assert_eq!(body(&db, "/p-77").unwrap(), format!("{BODY} 77"));
    drop(db);
    let db = Database::open(&path).unwrap();
    assert!(!sealing(&db));
    assert_eq!(body(&db, "/p-123").unwrap(), format!("{BODY} 123"));
}

/// A conversion left to checkpoints finishes there, a few thousand values
/// at a time, and survives a restart half way.
#[test]
fn test_checkpoints_finish_a_conversion() {
    let dir = TempDir::new("checkpoints");
    let path = fixture(&dir);
    {
        let db = Database::open(&path).unwrap();
        for n in 0..3_000 {
            let _ = page(&db, &format!("/c-{n}"), n);
        }
    }
    let db = Database::builder(&path).checkpoint_every(1).open().unwrap();
    let mut commits = 0;
    while sealing(&db) {
        let _ = page(&db, &format!("/new-{commits}"), commits);
        commits += 1;
        assert!(commits < 1_000, "the conversion did not finish");
    }
    assert_eq!(body(&db, "/p-0").unwrap(), format!("{BODY} 0"));
    assert_eq!(docs_body(&db, "/d-0").unwrap(), format!("{BODY} 0"));
    let _ = db.backup(dir.at("backup")).unwrap();
    assert!(!holds(&dir.at("backup"), BODY.as_bytes()));
}

/// Give every store run and log segment under `dir` a second name in
/// `links`: what removing the first name leaves in its blocks stays
/// readable there.
fn link_all(dir: &Path, links: &Path) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            link_all(&path, links);
        } else if path
            .extension()
            .is_some_and(|ext| ext == "sst" || ext == "wal")
        {
            let n = std::fs::read_dir(links).unwrap().count();
            std::fs::hard_link(&path, links.join(n.to_string())).unwrap();
        }
    }
}

/// The background merge is a compaction too: once it has merged a store
/// after a conversion, with no call to `compact`, the files it replaced are
/// overwritten before they are removed, and with checkpoints dropping the
/// log no file, live or removed, holds the plaintext 0.9.17 wrote.
#[test]
fn test_a_background_merge_leaves_no_plaintext() {
    let dir = TempDir::new("background");
    let path = fixture(&dir);
    let db = Database::builder(&path).checkpoint_every(1).open().unwrap();
    db.encrypt_content().unwrap();
    // The control: the stores' older files still hold plaintext. A second
    // name for each shows what their removal leaves on disk.
    assert!(holds(&path, BODY.as_bytes()));
    let links = dir.at("links");
    std::fs::create_dir_all(&links).unwrap();
    link_all(&path, &links);
    assert!(holds(&links, BODY.as_bytes()));
    // Commits to both spaces: each checkpoint flushes a run per store, and
    // the fourth starts a background merge of every run.
    let docs = db.content_space("docs").unwrap();
    let mut commits = 0;
    while holds(&path, BODY.as_bytes()) {
        let _ = page(&db, &format!("/bg-{commits}"), commits);
        let rid = docs
            .create(
                Entity::new("page")
                    .field("body", format!("{BODY} {commits}"))
                    .path(format!("/bg-{commits}")),
            )
            .unwrap();
        let _ = docs.publish(rid).unwrap();
        commits += 1;
        assert!(commits < 200, "a background merge left plaintext");
    }
    // The files the merges and checkpoints removed were overwritten first.
    assert!(!holds(&links, BODY.as_bytes()));
    assert_eq!(body(&db, "/p-42").unwrap(), format!("{BODY} 42"));
    assert_eq!(docs_body(&db, "/d-7").unwrap(), format!("{BODY} 7"));
}
