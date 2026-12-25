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
    !holders(dir, needle).is_empty()
}

/// True when `path`, which refused to be read with `e`, is being removed:
/// it is not found, or (on Windows, where a file whose removal waits for
/// another open handle refuses reads with Access denied) it is gone within
/// a few seconds. nex-db overwrites a store file before it removes it, so a
/// file on its way out holds nothing.
fn removed(path: &Path, e: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::NotFound => true,
        ErrorKind::PermissionDenied => (0..100).any(|_| {
            let gone =
                std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == ErrorKind::NotFound);
            if !gone {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            gone
        }),
        _ => false,
    }
}

/// The files under `dir` (or `dir` itself) that hold `needle`, as
/// [`holds`] finds them.
fn holders(dir: &Path, needle: &[u8]) -> Vec<PathBuf> {
    let gone = |e: &std::io::Error| removed(dir, e);
    if dir.is_file() {
        if dir.file_name().is_some_and(|name| name == "LOCK") {
            return Vec::new();
        }
        return match std::fs::read(dir) {
            Ok(bytes) if bytes.windows(needle.len()).any(|w| w == needle) => {
                vec![dir.to_path_buf()]
            }
            Ok(_) => Vec::new(),
            Err(e) if gone(&e) => Vec::new(),
            Err(e) => panic!("{}: {e}", dir.display()),
        };
    }
    match std::fs::read_dir(dir) {
        Ok(entries) => entries
            .filter_map(|entry| entry.ok())
            .flat_map(|entry| holders(&entry.path(), needle))
            .collect(),
        Err(e) if gone(&e) => Vec::new(),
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
    // Store keys hold keyed digests of paths: no path is in the backup,
    // while the store's own marks, whose keys are plaintext, are (which
    // shows the scan reads what the files hold).
    assert!(!holds(&dir.at("backup"), b"/page-7"));
    assert!(holds(&dir.at("backup"), b"\0meta/keyed"));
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
            } else if path.file_name().is_some_and(|name| name == "LOCK") {
                // The lock file of the process that made the fixture, which
                // ended long ago. It names that process's id, which a thread
                // of a runner can have now, and the open in a build without
                // file locks takes such a file for one in use. A stopped
                // database opens the same without it.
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
    // Heads and revisions of 340 pages, and each space's settings. Routes
    // are sealed as they move to keyed digests at the open, before the
    // pass.
    assert!(status.content_resealed() >= 2 * 340);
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
    let left = holders(&path, BODY.as_bytes());
    assert!(left.is_empty(), "plaintext after compact in {left:?}");
    assert_eq!(body(&db, "/p-77").unwrap(), format!("{BODY} 77"));
    drop(db);
    let db = Database::open(&path).unwrap();
    assert!(!sealing(&db));
    assert_eq!(body(&db, "/p-123").unwrap(), format!("{BODY} 123"));
}

/// The log segment files under `path`.
fn segments(path: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(path.join("core").join("log"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "wal"))
        .collect();
    found.sort();
    found
}

/// A conversion with no commit after it, while the log is still in the
/// segment the plaintext was written to: the newest record in the log was
/// written before the seal, and the conversion must not keep it.
#[test]
fn test_a_conversion_with_no_commit_after_leaves_no_plaintext_in_the_log() {
    let dir = TempDir::new("quiet");
    let path = fixture(&dir);
    let log = path.join("core").join("log");
    // The control: the log holds plaintext, all in its first segment.
    assert!(holds(&log, BODY.as_bytes()));
    let db = Database::open(&path).unwrap();
    db.encrypt_content().unwrap();
    // The log has not moved past its first segment, and holds no record
    // written before the seal.
    assert_eq!(segments(&path).len(), 1);
    let left = holders(&log, BODY.as_bytes());
    assert!(
        left.is_empty(),
        "plaintext in the log after the conversion in {left:?}"
    );
    // The control: older store files still do.
    assert!(holds(&path, BODY.as_bytes()));
    db.compact().unwrap();
    assert_eq!(segments(&path).len(), 1);
    let left = holders(&path, BODY.as_bytes());
    assert!(left.is_empty(), "plaintext after compact in {left:?}");
    drop(db);
    // Nor after a restart, and the content reads.
    let db = Database::open(&path).unwrap();
    assert!(!sealing(&db));
    assert_eq!(body(&db, "/p-200").unwrap(), format!("{BODY} 200"));
    assert_eq!(docs_body(&db, "/d-7").unwrap(), format!("{BODY} 7"));
    drop(db);
    let left = holders(&path, BODY.as_bytes());
    assert!(left.is_empty(), "plaintext after a restart in {left:?}");
}

/// Reads in other threads during `compact` may hold the store files it
/// replaces; each is overwritten once its last read is done, with no other
/// call.
#[test]
fn test_reads_during_compact_leave_no_plaintext_once_done() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    let dir = TempDir::new("readers");
    let path = fixture(&dir);
    let db = Arc::new(Database::open(&path).unwrap());
    db.encrypt_content().unwrap();
    assert!(holds(&path, BODY.as_bytes()));
    let stop = Arc::new(AtomicBool::new(false));
    let readers: Vec<_> = (0..4)
        .map(|r| {
            let (db, stop) = (Arc::clone(&db), Arc::clone(&stop));
            std::thread::spawn(move || {
                // Pages the fixture holds.
                let pages = [0, 5, 77, 123, 177, 200, 299, 300, 319];
                let mut n = r;
                while !stop.load(Ordering::Acquire) {
                    let at = pages[n % pages.len()];
                    assert_eq!(
                        body(&db, &format!("/p-{at}")).unwrap(),
                        format!("{BODY} {at}")
                    );
                    n += 1;
                }
            })
        })
        .collect();
    db.compact().unwrap();
    stop.store(true, Ordering::Release);
    for reader in readers {
        reader.join().unwrap();
    }
    // A file a read still held when the merge ended is overwritten by the
    // store's own thread once the read lets go: give it time to run.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut left = holders(&path, BODY.as_bytes());
    while !left.is_empty() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
        left = holders(&path, BODY.as_bytes());
    }
    assert!(
        left.is_empty(),
        "plaintext after the reads ended in {left:?}"
    );
    assert_eq!(body(&db, "/p-319").unwrap(), format!("{BODY} 319"));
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

/// Names no other test stores, so a scan finds only this test's.
const ROUTE: &str = "route-7c41e9";
const SLUG: &str = "slug-7c41e9";
const KIND: &str = "kind7c41e9";

/// Lookups by path, by unique value, and by type, each checked against the
/// pages `ids` names.
fn keyed_lookups_work(db: &Database, ids: &[nex_db::EntityId]) {
    use nex_db::Listing;
    for n in [0, 17, 49] {
        let route = db
            .content()
            .resolve(DEFAULT_SITE, &format!("/{ROUTE}-{n}"))
            .unwrap()
            .unwrap();
        assert_eq!(route.entity(), ids[n]);
    }
    assert!(
        db.content()
            .resolve(DEFAULT_SITE, &format!("/{ROUTE}-50"))
            .unwrap()
            .is_none()
    );
    let dup = db
        .content()
        .create(Entity::new(KIND).field("slug", format!("{SLUG}-3")))
        .unwrap();
    assert!(db.content().publish(dup).is_err(), "a taken value is free");
    db.content().delete(dup).unwrap();
    let listed = db
        .content()
        .list(&Listing::latest(KIND).limit(100))
        .unwrap()
        .items()
        .len();
    assert_eq!(listed, ids.len());
}

/// Store keys hold keyed digests of routes, unique values, and listing
/// groups: once compacted, no file holds a path, a unique value, or a type
/// name, and lookups by each work, after a reopen and after a re-key (the
/// index key stays the same).
#[test]
fn test_store_keys_hold_no_paths_unique_values_or_type_names() {
    use nex_db::{FieldType, Type};
    let dir = TempDir::new("keyed");
    let path = dir.at("db");
    let db = Database::open(&path).unwrap();
    db.content()
        .define(Type::new(KIND).field("slug", FieldType::Text).unique())
        .unwrap();
    let ids: Vec<nex_db::EntityId> = (0..50)
        .map(|n| {
            let rid = db
                .content()
                .create(
                    Entity::new(KIND)
                        .field("slug", format!("{SLUG}-{n}"))
                        .path(format!("/{ROUTE}-{n}")),
                )
                .unwrap();
            let _ = db.content().publish(rid).unwrap();
            rid
        })
        .collect();
    keyed_lookups_work(&db, &ids);
    db.compact().unwrap();
    for needle in [ROUTE, SLUG, KIND] {
        let left = holders(&path, needle.as_bytes());
        assert!(left.is_empty(), "{needle} in {left:?}");
    }
    drop(db);

    let db = Database::open(&path).unwrap();
    keyed_lookups_work(&db, &ids);
    db.rekey(Keys::file(dir.at("next.key"))).unwrap();
    keyed_lookups_work(&db, &ids);
    drop(db);
    let db = Database::builder(&path)
        .keys(Keys::file(dir.at("next.key")))
        .open()
        .unwrap();
    keyed_lookups_work(&db, &ids);
    db.compact().unwrap();
    for needle in [ROUTE, SLUG, KIND] {
        let left = holders(&path, needle.as_bytes());
        assert!(left.is_empty(), "{needle} in {left:?} after a re-key");
    }
}

/// A store 0.9.17 wrote holds its routes under their paths: they move to
/// keyed digests at the first open, and once compacted no file holds a
/// path, while every page still resolves.
#[test]
fn test_routes_from_0_9_17_move_to_keyed_digests() {
    let dir = TempDir::new("keyed-convert");
    let path = fixture(&dir);
    // The control: the paths are in the store files.
    for needle in ["/p-123", "/d-17"] {
        assert!(holds(&path, needle.as_bytes()), "{needle}");
    }
    let db = Database::open(&path).unwrap();
    db.encrypt_content().unwrap();
    db.compact().unwrap();
    for needle in ["/p-123", "/p-319", "/d-17"] {
        let left = holders(&path, needle.as_bytes());
        assert!(left.is_empty(), "{needle} in {left:?}");
    }
    for n in [0, 123, 299, 319] {
        assert_eq!(
            body(&db, &format!("/p-{n}")).unwrap(),
            format!("{BODY} {n}")
        );
    }
    assert_eq!(docs_body(&db, "/d-17").unwrap(), format!("{BODY} 17"));
    let listed = db
        .content()
        .list(&nex_db::Listing::latest("page").limit(1000))
        .unwrap()
        .items()
        .len();
    assert!(listed >= 320, "{listed} pages listed");
    drop(db);
    let db = Database::open(&path).unwrap();
    assert_eq!(body(&db, "/p-77").unwrap(), format!("{BODY} 77"));
    assert_eq!(docs_body(&db, "/d-39").unwrap(), format!("{BODY} 39"));
}

/// Copy the database at `from` to `to` as a crash would leave it: what is
/// in its files, without the lock files. A file a background merge removes
/// during the copy is left out.
fn crash_copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let path = entry.unwrap().path();
        let target = to.join(path.file_name().unwrap());
        if path.is_dir() {
            crash_copy(&path, &target);
        } else if path.file_name().is_some_and(|name| name != "LOCK") {
            match std::fs::copy(&path, &target) {
                Ok(_) => {}
                Err(e) if removed(&path, &e) => {}
                Err(e) => panic!("{}: {e}", path.display()),
            }
        }
    }
}

/// A database 0.9.17 wrote is due for a compaction for both reasons from
/// its first open on, after a crash right after that open, and in a backup
/// taken before the compaction; sealing alone does not clear it, a
/// compaction after it does, and a reopen keeps it cleared.
#[test]
fn test_compact_due_from_0_9_17_until_compact() {
    let dir = TempDir::new("due");
    let path = fixture(&dir);
    let db = Database::open(&path).unwrap();
    let due = db.compact_due();
    assert!(due.sealed() && due.keyed() && due.any(), "{due:?}");
    // Its draft routes are built at that open: a published page's draft is
    // at its path.
    let route = db
        .content()
        .resolve_draft(nex_db::DEFAULT_SITE, "/p-5")
        .unwrap()
        .unwrap();
    let public = db.content().resolve(nex_db::DEFAULT_SITE, "/p-5").unwrap();
    assert_eq!(Some(route.entity()), public.map(|r| r.entity()));
    // A crash right after the open: what the files hold says the same.
    crash_copy(&path, &dir.at("crashed"));
    let crashed = Database::open(dir.at("crashed")).unwrap();
    let due = crashed.compact_due();
    assert!(due.sealed() && due.keyed(), "after a crash: {due:?}");
    drop(crashed);
    let _ = db.backup(dir.at("backup")).unwrap();
    db.encrypt_content().unwrap();
    let due = db.compact_due();
    assert!(due.sealed() && due.keyed(), "after sealing: {due:?}");
    db.compact().unwrap();
    assert!(!db.compact_due().any(), "{:?}", db.compact_due());
    drop(db);
    let db = Database::open(&path).unwrap();
    assert!(!db.compact_due().any(), "{:?}", db.compact_due());
    assert_eq!(body(&db, "/p-5").unwrap(), format!("{BODY} 5"));
    drop(db);
    // The backup was taken before the compaction: restored, it is due.
    let restored = dir.at("restored");
    let _ = nex_db::restore(dir.at("backup"), &restored, nex_db::RestorePoint::Latest).unwrap();
    let db = Database::open(&restored).unwrap();
    let due = db.compact_due();
    assert!(due.sealed() && due.keyed(), "restored: {due:?}");
    db.encrypt_content().unwrap();
    db.compact().unwrap();
    assert!(!db.compact_due().any());
    assert_eq!(body(&db, "/p-319").unwrap(), format!("{BODY} 319"));
}

/// A database that has stored content sealed under keyed digests from the
/// start has nothing to compact for, before and after a reopen, a seal
/// that finds nothing, and a compaction.
#[test]
fn test_a_new_database_is_never_due() {
    let dir = TempDir::new("due-new");
    let path = dir.at("db");
    let db = Database::open(&path).unwrap();
    assert!(!db.compact_due().any());
    for n in 0..20 {
        let _ = page(&db, &format!("/n-{n}"), n);
    }
    assert!(!db.compact_due().any());
    drop(db);
    let db = Database::open(&path).unwrap();
    assert!(!db.compact_due().any(), "{:?}", db.compact_due());
    db.encrypt_content().unwrap();
    assert!(!db.compact_due().any());
    db.compact().unwrap();
    assert!(!db.compact_due().any());
    drop(db);
    let db = Database::open(&path).unwrap();
    assert!(!db.compact_due().any());
    assert_eq!(body(&db, "/n-7").unwrap(), format!("{BODY} 7"));
}
