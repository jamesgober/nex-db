//! Draft references: `Database::enable(Feature::DraftReferences)`. A draft
//! that has not changed since it was published is stored as a mark naming
//! its published revision, so a publish writes the draft's fields once.

#![cfg(feature = "content")]

use std::path::{Path, PathBuf};

use nex_db::{Database, Entity, EntityId, Feature, Locale, Patch, RestorePoint};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-draft-refs-{name}-{}-{}",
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

/// Bytes in the commit log's files.
fn log_bytes(dir: &Path) -> u64 {
    std::fs::read_dir(dir.join("core").join("log"))
        .unwrap()
        .map(|entry| entry.unwrap().metadata().unwrap().len())
        .sum()
}

/// `len` letters that do not repeat in any pattern a compressor could use.
fn text(len: usize, seed: u64) -> String {
    let mut x = seed | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            char::from(b'a' + (x % 26) as u8)
        })
        .collect()
}

const BIG: usize = 256 * 1024;

fn body(db: &Database, rid: EntityId, draft: bool) -> Option<String> {
    let entry = if draft {
        db.content().draft(rid).unwrap()
    } else {
        db.content().get(rid).unwrap()
    }?;
    entry.field("body")?.as_text().map(str::to_owned)
}

/// The log bytes of: a publish on its own, after the draft was saved; and a
/// save and a publish in one commit.
fn publish_costs(db: &Database) -> (u64, u64) {
    let rid = db
        .content()
        .create(
            Entity::new("page")
                .field("title", "Big")
                .field("body", text(BIG, 1))
                .path("/big"),
        )
        .unwrap();
    let before = log_bytes(db.path());
    assert_eq!(db.content().publish(rid).unwrap(), 1);
    let alone = log_bytes(db.path()) - before;

    let before = log_bytes(db.path());
    db.commit(|tx| {
        tx.content()
            .save_draft(rid, Patch::new().set("body", text(BIG, 2)))?;
        tx.content().publish(rid)
    })
    .unwrap();
    let together = log_bytes(db.path()) - before;
    assert_eq!(body(db, rid, false), Some(text(BIG, 2)));
    assert_eq!(body(db, rid, true), Some(text(BIG, 2)));
    (alone, together)
}

/// Without the feature a publish writes the draft's fields twice, in the
/// revision and again in the head; with it, once.
#[test]
fn test_a_publish_writes_the_fields_once() {
    let t = TempDir::new("once");
    let off = Database::open(t.at("off")).unwrap();
    let on = Database::open(t.at("on")).unwrap();
    on.enable(Feature::DraftReferences).unwrap();

    let big = BIG as u64;
    let (alone_off, together_off) = publish_costs(&off);
    let (alone_on, together_on) = publish_costs(&on);
    // A test build with `--cfg nex_draft_marks` marks heads either way.
    if !cfg!(nex_draft_marks) {
        assert!(alone_off > 2 * big, "{alone_off}");
        assert!(together_off > 2 * big, "{together_off}");
    }
    assert!(alone_on > big && alone_on < big + big / 8, "{alone_on}");
    assert!(
        together_on > big && together_on < big + big / 8,
        "{together_on}"
    );
}

/// Enabling it is recorded in the catalog, once, and survives a reopen.
#[test]
fn test_enabling_is_recorded_and_kept() {
    let t = TempDir::new("enable");
    let dir = t.at("db");
    let db = Database::open(&dir).unwrap();
    assert!(!db.is_enabled(Feature::DraftReferences));
    db.enable(Feature::DraftReferences).unwrap();
    db.enable(Feature::DraftReferences).unwrap();
    assert_eq!(db.features(), vec![Feature::DraftReferences]);
    drop(db);
    let db = Database::open(&dir).unwrap();
    assert!(db.is_enabled(Feature::DraftReferences));
    let bytes = std::fs::read(dir.join("core").join("catalog.ckpt")).unwrap();
    // Format 4: the one with a feature mask.
    assert_eq!(u16::from_le_bytes([bytes[0], bytes[1]]), 4);
}

/// Marked drafts read back as they were through every change that keeps or
/// breaks the mark, before and after a reopen.
#[test]
fn test_marked_drafts_read_back_through_edits_and_a_reopen() {
    let t = TempDir::new("edits");
    let dir = t.at("db");
    let db = Database::open(&dir).unwrap();
    db.enable(Feature::DraftReferences).unwrap();
    let fr = Locale::new("fr").unwrap();
    let rid = db
        .content()
        .create(
            Entity::new("page")
                .field("title", "One")
                .field("body", text(1000, 3))
                .path("/one"),
        )
        .unwrap();
    assert_eq!(db.content().publish(rid).unwrap(), 1);
    db.commit(|tx| {
        tx.content()
            .translate(rid, fr, Patch::new().set("title", "Un").path("/fr/un"))?;
        tx.content().publish_in(rid, &[fr])
    })
    .unwrap();
    // The path alone moves: the fields stay the published revision's.
    db.content()
        .save_draft(rid, Patch::new().path("/moved"))
        .unwrap();

    let check = |db: &Database| {
        let draft = db.content().draft(rid).unwrap().unwrap();
        assert_eq!(draft.field("title").and_then(|v| v.as_text()), Some("One"));
        assert_eq!(
            draft.route().map(|(_, p)| p.to_owned()),
            Some("/moved".into())
        );
        assert_eq!(body(db, rid, true), Some(text(1000, 3)));
        let french = db.content().draft_in(rid, fr).unwrap().unwrap();
        assert_eq!(french.field("title").and_then(|v| v.as_text()), Some("Un"));
        assert_eq!(body(db, rid, false), Some(text(1000, 3)));
    };
    check(&db);
    drop(db);
    let db = Database::open(&dir).unwrap();
    check(&db);

    // An edit breaks the mark: the draft holds its own fields, the
    // published revision stays.
    db.content()
        .save_draft(rid, Patch::new().set("title", "Two"))
        .unwrap();
    let draft = db.content().draft(rid).unwrap().unwrap();
    assert_eq!(draft.field("title").and_then(|v| v.as_text()), Some("Two"));
    let live = db.content().get(rid).unwrap().unwrap();
    assert_eq!(live.field("title").and_then(|v| v.as_text()), Some("One"));
    assert_eq!(db.content().publish(rid).unwrap(), 3);

    // Unpublished, the draft keeps its fields (the head no longer marks
    // them); reverted, it takes an older revision's.
    assert!(db.content().unpublish(rid).unwrap());
    assert_eq!(
        db.content()
            .draft(rid)
            .unwrap()
            .unwrap()
            .field("title")
            .and_then(|v| v.as_text()),
        Some("Two")
    );
    db.content().revert(rid, 1).unwrap();
    drop(db);
    let db = Database::open(&dir).unwrap();
    let draft = db.content().draft(rid).unwrap().unwrap();
    assert_eq!(draft.field("title").and_then(|v| v.as_text()), Some("One"));
    assert_eq!(body(&db, rid, true), Some(text(1000, 3)));

    db.content().delete(rid).unwrap();
    assert!(db.content().draft(rid).unwrap().is_none());
}

/// A snapshot taken before a delete still reads the marked draft.
#[test]
fn test_a_snapshot_reads_a_marked_draft_after_a_delete() {
    let t = TempDir::new("snapshot");
    let db = Database::open(t.at("db")).unwrap();
    db.enable(Feature::DraftReferences).unwrap();
    let rid = db
        .content()
        .create(Entity::new("page").field("body", text(500, 4)).path("/s"))
        .unwrap();
    let _ = db.content().publish(rid).unwrap();
    db.read(|read| {
        db.content().delete(rid)?;
        let draft = read.content().draft(rid)?.unwrap();
        assert_eq!(
            draft.field("body").and_then(|v| v.as_text()),
            Some(text(500, 4).as_str())
        );
        Ok(())
    })
    .unwrap();
    assert!(db.content().draft(rid).unwrap().is_none());
}

/// A replica fed from a database with marked heads, and a restore of its
/// backup, read the drafts.
#[test]
fn test_a_replica_and_a_restore_read_marked_drafts() {
    let t = TempDir::new("replica");
    let primary = Database::open(t.at("primary")).unwrap();
    let _ = primary.backup(t.at("base")).unwrap();
    let _ = nex_db::restore(t.at("base"), t.at("replica"), RestorePoint::Latest).unwrap();
    let replica = nex_db::open_replica(t.at("replica")).unwrap();

    primary.enable(Feature::DraftReferences).unwrap();
    let rid = primary
        .content()
        .create(Entity::new("page").field("body", text(2000, 5)).path("/r"))
        .unwrap();
    let _ = primary.content().publish(rid).unwrap();
    loop {
        let mut shipment = Vec::new();
        let _ = primary.ship(replica.position(), &mut shipment).unwrap();
        if replica.receive(&mut shipment.as_slice()).unwrap() == primary.position() {
            break;
        }
    }
    let want = Some(text(2000, 5));
    let read = |content: nex_db::Content<'_>| {
        content
            .draft(rid)
            .unwrap()
            .and_then(|e| e.field("body").and_then(|v| v.as_text()).map(str::to_owned))
    };
    assert_eq!(read(replica.content()), want);

    let _ = primary.backup(t.at("backup")).unwrap();
    drop(primary);
    let _ = nex_db::restore(t.at("backup"), t.at("restored"), RestorePoint::Latest).unwrap();
    let restored = Database::open(t.at("restored")).unwrap();
    assert!(restored.is_enabled(Feature::DraftReferences));
    assert_eq!(read(restored.content()), want);
}
