//! Revision policies: `Database::enable(Feature::RevisionPolicy)`. A type
//! or a space can keep only its newest revisions; the commit that records
//! a revision removes the older ones, never one a locale publishes.

#![cfg(feature = "content")]

use std::path::PathBuf;

use nex_db::{
    Database, Entity, EntityId, Error, Feature, FieldType, Locale, Patch, RestorePoint, Revisions,
    SpaceSpec, Type,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-revision-policy-{name}-{}-{}",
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

fn numbers(db: &Database, rid: EntityId) -> Vec<u32> {
    db.content()
        .revisions(rid)
        .unwrap()
        .iter()
        .map(|r| r.number())
        .collect()
}

/// Change the draft's title and record it as a revision.
fn save(db: &Database, rid: EntityId, title: &str) -> u32 {
    db.content()
        .save_draft(rid, Patch::new().set("title", title))
        .unwrap();
    db.content().save_revision(rid, "").unwrap()
}

fn title(db: &Database, rid: EntityId, n: u32) -> Option<String> {
    db.content().revision(rid, n).unwrap().and_then(|e| {
        e.field("title")
            .and_then(|v| v.as_text())
            .map(str::to_owned)
    })
}

fn post(keep: Option<Revisions>) -> Type {
    let ty = Type::new("post").field("title", FieldType::Text);
    match keep {
        Some(policy) => ty.revisions(policy),
        None => ty,
    }
}

/// Without the feature no policy can be set, and `Keep(0)` is never one.
#[test]
fn test_a_policy_needs_the_feature() {
    let t = TempDir::new("feature");
    let db = Database::open(t.at("db")).unwrap();
    assert!(matches!(
        db.content().define(post(Some(Revisions::Keep(2)))),
        Err(Error::Invalid { .. })
    ));
    assert!(matches!(
        db.content().set_default_revisions(Revisions::Keep(2)),
        Err(Error::Invalid { .. })
    ));
    // A type with no policy is defined as before.
    db.content().define(post(None)).unwrap();
    assert!(!db.is_enabled(Feature::RevisionPolicy));

    db.enable(Feature::RevisionPolicy).unwrap();
    assert!(db.is_enabled(Feature::RevisionPolicy));
    assert!(matches!(
        db.content().define(post(Some(Revisions::Keep(0)))),
        Err(Error::Invalid { .. })
    ));
    assert!(matches!(
        db.content().set_default_revisions(Revisions::Keep(0)),
        Err(Error::Invalid { .. })
    ));
    db.content().define(post(Some(Revisions::Keep(2)))).unwrap();
    assert_eq!(
        db.content().type_named("post").unwrap(),
        post(Some(Revisions::Keep(2)))
    );
}

/// `Keep(2)` removes all but the newest two, except the published one;
/// what readers see does not change.
#[test]
fn test_keep_removes_old_revisions_but_never_a_published_one() {
    let t = TempDir::new("keep");
    let db = Database::open(t.at("db")).unwrap();
    db.enable(Feature::RevisionPolicy).unwrap();
    db.content().define(post(Some(Revisions::Keep(2)))).unwrap();
    let rid = db
        .content()
        .create(Entity::new("post").field("title", "one").path("/p"))
        .unwrap();
    assert_eq!(db.content().save_revision(rid, "").unwrap(), 1);
    assert_eq!(db.content().publish(rid).unwrap(), 1);
    for (n, t) in [(2, "two"), (3, "three"), (4, "four"), (5, "five")] {
        assert_eq!(save(&db, rid, t), n);
    }
    assert_eq!(numbers(&db, rid), [1, 4, 5]);
    assert_eq!(title(&db, rid, 1).as_deref(), Some("one"));
    assert_eq!(title(&db, rid, 2), None);
    assert_eq!(title(&db, rid, 5).as_deref(), Some("five"));
    let published = db.content().get(rid).unwrap().unwrap();
    assert_eq!(
        published.field("title").and_then(|v| v.as_text()),
        Some("one")
    );
    // Reverting to a removed revision is refused; to a kept one works.
    assert!(matches!(
        db.content().revert(rid, 3),
        Err(Error::Invalid { .. })
    ));
    db.content().revert(rid, 4).unwrap();

    // Publishing moves the protection: the commit that records and
    // publishes revision 6 removes the revision published before.
    assert_eq!(db.content().publish(rid).unwrap(), 6);
    assert_eq!(numbers(&db, rid), [5, 6]);
    assert_eq!(save(&db, rid, "seven"), 7);
    assert_eq!(numbers(&db, rid), [6, 7]);

    // A reopen reads the same, and the policy is kept.
    drop(db);
    let db = Database::open(t.at("db")).unwrap();
    assert_eq!(numbers(&db, rid), [6, 7]);
    assert_eq!(save(&db, rid, "eight"), 8);
    assert_eq!(numbers(&db, rid), [6, 7, 8]);
    assert_eq!(save(&db, rid, "nine"), 9);
    assert_eq!(numbers(&db, rid), [6, 8, 9]);
    assert_eq!(
        db.content()
            .get(rid)
            .unwrap()
            .unwrap()
            .field("title")
            .and_then(|v| v.as_text()),
        Some("four")
    );
}

/// A commit that stops publishing a revision applies the policy too: an
/// unpublish, and a publish of a revision already recorded.
#[test]
fn test_unpublishing_removes_a_revision_past_the_policy() {
    let t = TempDir::new("unpublish");
    let db = Database::open(t.at("db")).unwrap();
    db.enable(Feature::RevisionPolicy).unwrap();
    db.content().define(post(Some(Revisions::Keep(2)))).unwrap();
    let rid = db
        .content()
        .create(Entity::new("post").field("title", "one").path("/u"))
        .unwrap();
    assert_eq!(db.content().publish(rid).unwrap(), 1);
    for title in ["two", "three", "four"] {
        let _ = save(&db, rid, title);
    }
    assert_eq!(numbers(&db, rid), [1, 3, 4]);
    assert!(db.content().unpublish(rid).unwrap());
    assert_eq!(numbers(&db, rid), [3, 4]);

    // Published again from the newest revision, recording none; then
    // moved on by a publish of a new one.
    assert_eq!(db.content().publish(rid).unwrap(), 4);
    for title in ["five", "six"] {
        let _ = save(&db, rid, title);
    }
    assert_eq!(numbers(&db, rid), [4, 5, 6]);
    assert_eq!(db.content().publish(rid).unwrap(), 6);
    assert_eq!(numbers(&db, rid), [5, 6]);
}

/// A narrowed policy removes the history it no longer keeps at the next
/// recorded revision, and a long history stays at the policy's size.
#[test]
fn test_a_narrowed_policy_and_a_long_history() {
    let t = TempDir::new("narrow");
    let db = Database::open(t.at("db")).unwrap();
    db.enable(Feature::RevisionPolicy).unwrap();
    db.content().define(post(Some(Revisions::Keep(5)))).unwrap();
    let rid = db
        .content()
        .create(Entity::new("post").field("title", "0"))
        .unwrap();
    for i in 1..=8 {
        let _ = save(&db, rid, &i.to_string());
    }
    assert_eq!(numbers(&db, rid), [4, 5, 6, 7, 8]);
    db.content().define(post(Some(Revisions::Keep(2)))).unwrap();
    let _ = save(&db, rid, "9");
    assert_eq!(numbers(&db, rid), [8, 9]);
    db.content().define(post(Some(Revisions::Keep(4)))).unwrap();
    let _ = save(&db, rid, "10");
    assert_eq!(numbers(&db, rid), [8, 9, 10]);
    for i in 11..=300 {
        let _ = save(&db, rid, &i.to_string());
    }
    assert_eq!(numbers(&db, rid), [297, 298, 299, 300]);
    assert_eq!(title(&db, rid, 300).as_deref(), Some("300"));
}

/// Revisions one commit records past the policy are never written.
#[test]
fn test_one_commit_past_the_policy_writes_only_what_it_keeps() {
    let t = TempDir::new("one-commit");
    let db = Database::open(t.at("db")).unwrap();
    db.enable(Feature::RevisionPolicy).unwrap();
    db.content().define(post(Some(Revisions::Keep(1)))).unwrap();
    let rid = db
        .content()
        .create(Entity::new("post").field("title", "a"))
        .unwrap();
    db.commit(|tx| {
        let mut content = tx.content();
        for title in ["b", "c", "d"] {
            content.save_draft(rid, Patch::new().set("title", title))?;
            let _ = content.save_revision(rid, "")?;
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(numbers(&db, rid), [3]);
    assert_eq!(title(&db, rid, 3).as_deref(), Some("d"));
}

/// A type's policy wins over the space's default; replacing the space's
/// settings keeps the default; a redefinition without a policy keeps the
/// type's.
#[test]
fn test_the_space_default_and_type_policies() {
    let t = TempDir::new("default");
    let db = Database::open(t.at("db")).unwrap();
    db.enable(Feature::RevisionPolicy).unwrap();
    assert_eq!(db.content().space().default_revisions(), Revisions::All);
    db.content()
        .set_default_revisions(Revisions::Keep(1))
        .unwrap();
    db.content().set_space(SpaceSpec::new(Locale::EN)).unwrap();
    assert_eq!(db.content().space().default_revisions(), Revisions::Keep(1));
    db.content().define(post(Some(Revisions::All))).unwrap();
    db.content()
        .define(Type::new("page").field("title", FieldType::Text))
        .unwrap();

    let post_rid = db
        .content()
        .create(Entity::new("post").field("title", "a"))
        .unwrap();
    let page_rid = db
        .content()
        .create(Entity::new("page").field("title", "a"))
        .unwrap();
    for title in ["b", "c", "d"] {
        let _ = save(&db, post_rid, title);
        let _ = save(&db, page_rid, title);
    }
    assert_eq!(numbers(&db, post_rid), [1, 2, 3]);
    assert_eq!(numbers(&db, page_rid), [3]);

    // Redefined with a new field and no policy: still `All`.
    db.content()
        .define(
            Type::new("post")
                .field("title", FieldType::Text)
                .field("summary", FieldType::Text),
        )
        .unwrap();
    let _ = save(&db, post_rid, "e");
    assert_eq!(numbers(&db, post_rid), [1, 2, 3, 4]);

    // Set to keep two: the next recorded revision removes the rest.
    db.content()
        .define(
            Type::new("post")
                .field("title", FieldType::Text)
                .field("summary", FieldType::Text)
                .revisions(Revisions::Keep(2)),
        )
        .unwrap();
    assert_eq!(numbers(&db, post_rid), [1, 2, 3, 4]);
    let _ = save(&db, post_rid, "f");
    assert_eq!(numbers(&db, post_rid), [4, 5]);
}

/// A snapshot from before a removal still reads the removed revision: as
/// the published body, and as a draft that marks it.
#[test]
fn test_a_snapshot_reads_a_removed_revision() {
    let t = TempDir::new("snapshot");
    let db = Database::open(t.at("db")).unwrap();
    db.enable(Feature::RevisionPolicy).unwrap();
    db.enable(Feature::DraftReferences).unwrap();
    db.content().define(post(Some(Revisions::Keep(1)))).unwrap();
    let rid = db
        .content()
        .create(Entity::new("post").field("title", "one").path("/s"))
        .unwrap();
    assert_eq!(db.content().publish(rid).unwrap(), 1);
    let text = |e: Option<nex_db::Entry>| {
        e.and_then(|e| {
            e.field("title")
                .and_then(|v| v.as_text())
                .map(str::to_owned)
        })
    };
    db.read(|read| {
        db.content()
            .save_draft(rid, Patch::new().set("title", "two"))?;
        assert_eq!(db.content().publish(rid)?, 2);
        assert_eq!(numbers(&db, rid), [2]);
        assert_eq!(text(read.content().get(rid)?).as_deref(), Some("one"));
        assert_eq!(text(read.content().draft(rid)?).as_deref(), Some("one"));
        Ok(())
    })
    .unwrap();
    assert_eq!(title(&db, rid, 1), None);
    assert_eq!(text(db.content().get(rid).unwrap()).as_deref(), Some("two"));
}

/// A replica and a restore remove the same revisions.
#[test]
fn test_a_replica_and_a_restore_follow_the_removals() {
    let t = TempDir::new("replica");
    let primary = Database::open(t.at("primary")).unwrap();
    let _ = primary.backup(t.at("base")).unwrap();
    let _ = nex_db::restore(t.at("base"), t.at("replica"), RestorePoint::Latest).unwrap();
    let replica = nex_db::open_replica(t.at("replica")).unwrap();

    primary.enable(Feature::RevisionPolicy).unwrap();
    primary
        .content()
        .define(post(Some(Revisions::Keep(2))))
        .unwrap();
    let rid = primary
        .content()
        .create(Entity::new("post").field("title", "a").path("/r"))
        .unwrap();
    let _ = primary.content().publish(rid).unwrap();
    for title in ["b", "c", "d", "e"] {
        let _ = save(&primary, rid, title);
    }
    let want = numbers(&primary, rid);
    assert_eq!(want, [1, 4, 5]);
    loop {
        let mut shipment = Vec::new();
        let _ = primary.ship(replica.position(), &mut shipment).unwrap();
        if replica.receive(&mut shipment.as_slice()).unwrap() == primary.position() {
            break;
        }
    }
    let replica_numbers: Vec<u32> = replica
        .content()
        .revisions(rid)
        .unwrap()
        .iter()
        .map(|r| r.number())
        .collect();
    assert_eq!(replica_numbers, want);

    let _ = primary.backup(t.at("backup")).unwrap();
    drop(primary);
    let _ = nex_db::restore(t.at("backup"), t.at("restored"), RestorePoint::Latest).unwrap();
    let restored = Database::open(t.at("restored")).unwrap();
    assert!(restored.is_enabled(Feature::RevisionPolicy));
    assert_eq!(numbers(&restored, rid), want);
}

/// A deleted entity's revisions all go, whatever was removed before.
#[test]
fn test_a_delete_after_removals() {
    let t = TempDir::new("delete");
    let db = Database::open(t.at("db")).unwrap();
    db.enable(Feature::RevisionPolicy).unwrap();
    db.content().define(post(Some(Revisions::Keep(1)))).unwrap();
    let rid = db
        .content()
        .create(Entity::new("post").field("title", "a"))
        .unwrap();
    db.commit(|tx| {
        let mut content = tx.content();
        content.save_draft(rid, Patch::new().set("title", "b"))?;
        let _ = content.save_revision(rid, "")?;
        content.save_draft(rid, Patch::new().set("title", "c"))?;
        let _ = content.save_revision(rid, "")?;
        content.delete(rid)
    })
    .unwrap();
    assert!(db.content().revisions(rid).unwrap().is_empty());
}
