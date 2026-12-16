//! Value files: `Database::enable_value_files`. Content stores keep values
//! of 8 KiB and more in value files of their own, from the open after the
//! switch; the switch backs the database up first, into an empty directory.

#![cfg(feature = "content")]

use std::path::{Path, PathBuf};

use nex_db::{Database, Entity, EntityId, Error, Feature, Patch, RestorePoint, SpaceSpec};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-value-files-{name}-{}-{}",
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

/// `len` bytes of text that do not repeat in short cycles, by `seed`.
fn body(seed: u64, len: usize) -> String {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            char::from(b'a' + u8::try_from(x % 26).unwrap())
        })
        .collect()
}

/// The value files in a store directory.
fn value_files(store: &Path) -> usize {
    std::fs::read_dir(store)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    name.starts_with("val-") && name.ends_with(".vlog")
                })
                .count()
        })
        .unwrap_or(0)
}

fn default_store(db: &Path) -> PathBuf {
    db.join("content").join("store")
}

/// A published page with a large body, then a draft change and a revision.
fn large_page(db: &Database, path: &str, seed: u64) -> EntityId {
    let rid = db
        .content()
        .create(
            Entity::new("page")
                .field("title", path)
                .field("body", body(seed, 40 * 1024))
                .path(path),
        )
        .unwrap();
    let _ = db.content().publish(rid).unwrap();
    db.content()
        .save_draft(rid, Patch::new().set("body", body(seed + 1, 30 * 1024)))
        .unwrap();
    let _ = db.content().save_revision(rid, "").unwrap();
    rid
}

fn field(entry: &nex_db::Entry, name: &str) -> String {
    entry
        .field(name)
        .and_then(|v| v.as_text())
        .unwrap()
        .to_owned()
}

/// Every read of a large page: published, draft, and each revision.
fn check_page(db: &Database, rid: EntityId, seed: u64) {
    let published = db.content().get(rid).unwrap().unwrap();
    assert_eq!(field(&published, "body"), body(seed, 40 * 1024));
    let draft = db.content().draft(rid).unwrap().unwrap();
    assert_eq!(field(&draft, "body"), body(seed + 1, 30 * 1024));
    let numbers: Vec<u32> = db
        .content()
        .revisions(rid)
        .unwrap()
        .iter()
        .map(|r| r.number())
        .collect();
    assert_eq!(numbers, [1, 2]);
    let second = db.content().revision(rid, 2).unwrap().unwrap();
    assert_eq!(field(&second, "body"), body(seed + 1, 30 * 1024));
}

/// `enable` refuses the feature: only `enable_value_files` turns it on,
/// and only with an empty backup directory. Nothing is enabled by a
/// refusal.
#[test]
fn test_value_files_are_enabled_only_after_a_backup_into_an_empty_directory() {
    let t = TempDir::new("refusals");
    let db = Database::open(t.at("db")).unwrap();
    assert!(matches!(
        db.enable(Feature::ValueFiles),
        Err(Error::Invalid { .. })
    ));
    std::fs::create_dir_all(t.at("full")).unwrap();
    std::fs::write(t.at("full").join("other"), b"x").unwrap();
    assert!(matches!(
        db.enable_value_files(t.at("full")),
        Err(Error::Invalid { .. })
    ));
    assert!(!db.is_enabled(Feature::ValueFiles));

    assert!(db.value_files_backup().is_none());
    let info = db.enable_value_files(t.at("backup")).unwrap().unwrap();
    assert!(!info.incremental());
    assert!(db.is_enabled(Feature::ValueFiles));
    assert!(t.at("backup").join("SWITCH").is_file());
    // The switch records its backup, as an absolute path, across a reopen.
    let recorded = db.value_files_backup().unwrap();
    assert_eq!(
        recorded,
        (
            std::path::absolute(t.at("backup")).unwrap(),
            info.position()
        )
    );
    drop(db);
    let db = Database::open(t.at("db")).unwrap();
    assert_eq!(db.value_files_backup().unwrap(), recorded);
    assert!(db.features().contains(&Feature::ValueFiles));
    // Again: nothing is done, and no backup is taken.
    assert!(db.enable_value_files(t.at("second")).unwrap().is_none());
    assert!(!t.at("second").exists());
}

/// Pages written before the switch move to value files at the next open
/// and a compaction; pages written after go there at their flush. Every
/// read gives what was written, across reopens, and the backup the switch
/// took restores the database as it was before, without the feature.
#[test]
fn test_content_reads_back_from_value_files_across_reopens() {
    let t = TempDir::new("reads");
    let db = Database::open(t.at("db")).unwrap();
    let before = large_page(&db, "/before", 10);
    let _ = db.enable_value_files(t.at("backup")).unwrap().unwrap();
    // The open stores keep their settings until the next open.
    db.compact().unwrap();
    assert_eq!(value_files(&default_store(&t.at("db"))), 0);
    drop(db);

    let db = Database::open(t.at("db")).unwrap();
    assert!(db.is_enabled(Feature::ValueFiles));
    check_page(&db, before, 10);
    let after = large_page(&db, "/after", 20);
    db.compact().unwrap();
    assert!(value_files(&default_store(&t.at("db"))) > 0);
    check_page(&db, before, 10);
    check_page(&db, after, 20);
    drop(db);

    let db = Database::open(t.at("db")).unwrap();
    check_page(&db, before, 10);
    check_page(&db, after, 20);
    // A deleted page stays deleted through a compaction.
    db.content().delete(after).unwrap();
    db.compact().unwrap();
    assert!(db.content().get(after).unwrap().is_none());
    drop(db);
    let db = Database::open(t.at("db")).unwrap();
    assert!(db.content().get(after).unwrap().is_none());
    check_page(&db, before, 10);
    drop(db);

    // The backup taken by the switch: the database before it.
    let _ = nex_db::restore(t.at("backup"), t.at("restored"), RestorePoint::Latest).unwrap();
    let restored = Database::open(t.at("restored")).unwrap();
    assert!(!restored.is_enabled(Feature::ValueFiles));
    check_page(&restored, before, 10);
}

/// A space defined after the switch keeps large values in value files from
/// its first flush, without a reopen; a backup taken after the switch
/// restores a database that has value files enabled and reads the same.
#[test]
fn test_a_space_defined_after_the_switch_has_value_files_from_the_start() {
    let t = TempDir::new("space");
    let db = Database::open(t.at("db")).unwrap();
    let _ = db.enable_value_files(t.at("before")).unwrap().unwrap();
    db.define_space("docs", SpaceSpec::new(nex_db::Locale::new("en").unwrap()))
        .unwrap();
    let docs = db.content_space("docs").unwrap();
    let rid = docs
        .create(
            Entity::new("page")
                .field("body", body(30, 20 * 1024))
                .path("/doc"),
        )
        .unwrap();
    let _ = docs.publish(rid).unwrap();
    db.compact().unwrap();
    let store = t.at("db").join("content").join("spaces");
    let space_store = std::fs::read_dir(&store)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path().join("store"))
        .find(|p| p.exists())
        .unwrap();
    assert!(value_files(&space_store) > 0);

    let _ = db.backup(t.at("after")).unwrap();
    drop(db);
    let _ = nex_db::restore(t.at("after"), t.at("restored"), RestorePoint::Latest).unwrap();
    let restored = Database::open(t.at("restored")).unwrap();
    assert!(restored.is_enabled(Feature::ValueFiles));
    let docs = restored.content_space("docs").unwrap();
    let page = docs.get(rid).unwrap().unwrap();
    assert_eq!(field(&page, "body"), body(30, 20 * 1024));
}

/// A backup directory a switch wrote and marked, without the switch that
/// should have followed (as a crash between them leaves it), is brought up
/// to date and used by a second call with the same directory.
#[test]
fn test_a_marked_backup_of_an_unfinished_switch_is_used_again() {
    let t = TempDir::new("again");
    let db = Database::open(t.at("db")).unwrap();
    let first = large_page(&db, "/first", 40);
    let _ = db.backup(t.at("backup")).unwrap();
    std::fs::write(t.at("backup").join("SWITCH"), b"value files\n").unwrap();
    let second = large_page(&db, "/second", 50);
    let info = db.enable_value_files(t.at("backup")).unwrap().unwrap();
    assert!(info.incremental());
    // Every commit before the switch; the switch is the next one.
    assert_eq!(info.position().get() + 1, db.position().get());
    assert_eq!(db.value_files_backup().unwrap().1, info.position());
    drop(db);
    let _ = nex_db::restore(t.at("backup"), t.at("restored"), RestorePoint::Latest).unwrap();
    let restored = Database::open(t.at("restored")).unwrap();
    assert!(!restored.is_enabled(Feature::ValueFiles));
    check_page(&restored, first, 40);
    check_page(&restored, second, 50);
}
