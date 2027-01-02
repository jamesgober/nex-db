//! Content at rest: log records, store values, and backups hold content
//! sealed; a re-key seals it again; content stored in plaintext keeps the
//! database closed until 0.9.56's `encrypt_content` seals it.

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

/// A copy of the fixture `name`. `content-0.9.17` was written by 0.9.17:
/// 300 pages in the default space and 40 in `docs` in its stores, in
/// plaintext, and 20 more pages in its log only (it was killed).
/// `content-0.9.17-then-0.9.56` is that database after 0.9.56 opened it,
/// ran `encrypt_content` and `compact`, and closed.
fn fixture(dir: &TempDir, name: &str) -> PathBuf {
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
        &Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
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

/// Every file under `dir` but the lock files, with its bytes.
fn files(dir: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut found = std::collections::BTreeMap::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path));
        } else if path.file_name().is_some_and(|name| name != "LOCK") {
            let _ = found.insert(path.clone(), std::fs::read(&path).unwrap());
        }
    }
    found
}

/// Content 0.9.17 stored in plaintext keeps the database closed, also
/// after `reauthenticate`, and no file of its content stores changes.
#[test]
fn test_content_from_0_9_17_keeps_the_database_closed() {
    let dir = TempDir::new("plaintext");
    let path = fixture(&dir, "content-0.9.17");
    let content = path.join("content");
    let before = files(&content);
    let plaintext = |result: Result<(), nex_db::Error>| {
        assert!(
            matches!(&result, Err(nex_db::Error::Corrupt { what, .. }) if what.contains("plaintext")),
            "{result:?}"
        );
    };
    plaintext(Database::open(&path).map(|_| ()));
    plaintext(nex_db::reauthenticate(&path, Keys::default()).map(|_| ()));
    plaintext(Database::open(&path).map(|_| ()));
    assert!(files(&content) == before, "a content file changed");
}

/// The same database once 0.9.56 sealed its content opens after
/// `reauthenticate`: no file holds a body or a path, every page reads and
/// resolves, nothing is due for a compaction, and it writes.
#[test]
fn test_content_from_0_9_17_sealed_by_0_9_56_opens_once_accepted() {
    let dir = TempDir::new("sealed-by-0.9.56");
    let path = fixture(&dir, "content-0.9.17-then-0.9.56");
    assert!(matches!(
        Database::open(&path),
        Err(nex_db::Error::Unauthenticated { .. })
    ));
    let _ = nex_db::reauthenticate(&path, Keys::default()).unwrap();
    for needle in [BODY, "/p-123", "/p-319", "/d-17"] {
        let left = holders(&path, needle.as_bytes());
        assert!(left.is_empty(), "{needle} in {left:?}");
    }
    for round in 0..2 {
        let db = Database::open(&path).unwrap();
        assert!(!sealing(&db));
        assert!(!db.compact_due().any(), "{:?}", db.compact_due());
        for n in [0, 123, 299, 319] {
            assert_eq!(
                body(&db, &format!("/p-{n}")).unwrap(),
                format!("{BODY} {n}")
            );
        }
        assert_eq!(docs_body(&db, "/d-17").unwrap(), format!("{BODY} 17"));
        assert_eq!(docs_body(&db, "/d-39").unwrap(), format!("{BODY} 39"));
        let listed = db
            .content()
            .list(&nex_db::Listing::latest("page").limit(1000))
            .unwrap()
            .items()
            .len();
        assert!(listed >= 320, "{listed} pages listed");
        if round == 0 {
            let _ = page(&db, "/after", 400);
        }
        assert_eq!(body(&db, "/after").unwrap(), format!("{BODY} 400"));
    }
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
