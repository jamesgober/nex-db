//! Reverting: an old revision copied into its locale's working draft.

#![cfg(feature = "content")]

use std::path::PathBuf;

use nex_db::{DEFAULT_SITE, Database, Entity, EntityId, Error, Locale, Patch, RouteKind};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-revert-{name}-{}-{}",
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

fn title(db: &Database, rid: EntityId, draft: bool) -> Option<String> {
    let entry = if draft {
        db.content().draft(rid).unwrap()
    } else {
        db.content().get(rid).unwrap()
    }?;
    entry.field("title")?.as_text().map(str::to_owned)
}

/// Published twice: revision 1 at `/first` titled "First", revision 2 at
/// `/second` titled "Second".
fn two_revisions(db: &Database) -> EntityId {
    let rid = db
        .content()
        .create(Entity::new("page").field("title", "First").path("/first"))
        .unwrap();
    assert_eq!(db.content().publish(rid).unwrap(), 1);
    db.content()
        .save_draft(rid, Patch::new().set("title", "Second").path("/second"))
        .unwrap();
    assert_eq!(db.content().publish(rid).unwrap(), 2);
    rid
}

/// A revert changes the draft only: fields and path come back, readers keep
/// the published revision, and the publish after it records a new revision
/// with revision 1's contents and serves its path again.
#[test]
fn test_a_revert_copies_a_revision_into_the_draft() {
    let dir = TempDir::new("copy");
    let db = Database::open(&dir.0).unwrap();
    let rid = two_revisions(&db);
    db.content().revert(rid, 1).unwrap();
    assert_eq!(title(&db, rid, true).as_deref(), Some("First"));
    assert_eq!(title(&db, rid, false).as_deref(), Some("Second"));
    let draft = db.content().draft(rid).unwrap().unwrap();
    assert_eq!(draft.route(), Some((DEFAULT_SITE, "/first")));
    // The preview serves the reverted path; the public still the second.
    let preview = db.content().resolve_draft(DEFAULT_SITE, "/first").unwrap();
    assert_eq!(
        preview.map(|r| (r.entity(), r.kind())),
        Some((rid, RouteKind::Page))
    );
    let public = db.content().resolve(DEFAULT_SITE, "/second").unwrap();
    assert_eq!(public.map(|r| r.kind()), Some(RouteKind::Page));
    assert_eq!(db.content().revisions(rid).unwrap().len(), 2);

    assert_eq!(db.content().publish(rid).unwrap(), 3);
    assert_eq!(title(&db, rid, false).as_deref(), Some("First"));
    let route = db
        .content()
        .resolve(DEFAULT_SITE, "/first")
        .unwrap()
        .unwrap();
    assert_eq!((route.entity(), route.kind()), (rid, RouteKind::Page));
    assert_eq!(
        db.content()
            .resolve(DEFAULT_SITE, "/second")
            .unwrap()
            .map(|r| r.kind()),
        Some(RouteKind::Redirect {
            to: rid,
            status: 301
        })
    );
    let three = db.content().revision(rid, 3).unwrap().unwrap();
    let one = db.content().revision(rid, 1).unwrap().unwrap();
    assert_eq!(three.field("title"), one.field("title"));
}

/// A revision of a translation goes back into that translation's draft and
/// leaves the entity's own draft as it is.
#[test]
fn test_a_translation_reverts_into_its_own_draft() {
    let dir = TempDir::new("locale");
    let db = Database::open(&dir.0).unwrap();
    let rid = two_revisions(&db);
    let fr = Locale::new("fr").unwrap();
    let french = db
        .commit(|tx| {
            let mut c = tx.content();
            c.translate(
                rid,
                fr,
                Patch::new().set("title", "Premier").path("/fr/premier"),
            )?;
            c.publish_in(rid, &[fr])
        })
        .unwrap();
    db.commit(|tx| {
        tx.content()
            .translate(rid, fr, Patch::new().set("title", "Deuxieme"))
    })
    .unwrap();
    db.content().revert(rid, french).unwrap();
    let draft = db.content().draft_in(rid, fr).unwrap().unwrap();
    assert_eq!(
        draft.field("title").and_then(|v| v.as_text()),
        Some("Premier")
    );
    assert_eq!(draft.route(), Some((DEFAULT_SITE, "/fr/premier")));
    assert_eq!(title(&db, rid, true).as_deref(), Some("Second"));
}

/// In one transaction: a revert of a revision recorded earlier in it, then
/// a change on top; and the revert holds after a reopen.
#[test]
fn test_a_revert_in_a_transaction_and_after_a_reopen() {
    let dir = TempDir::new("tx");
    let db = Database::open(&dir.0).unwrap();
    let rid = two_revisions(&db);
    db.commit(|tx| {
        let mut c = tx.content();
        c.save_draft(rid, Patch::new().set("title", "Third"))?;
        let n = c.save_revision(rid, "third")?;
        c.save_draft(rid, Patch::new().set("title", "Fourth"))?;
        c.revert(rid, n)?;
        c.save_draft(rid, Patch::new().set("summary", "kept"))
    })
    .unwrap();
    assert_eq!(title(&db, rid, true).as_deref(), Some("Third"));
    db.content().revert(rid, 1).unwrap();
    drop(db);
    let db = Database::open(&dir.0).unwrap();
    assert_eq!(title(&db, rid, true).as_deref(), Some("First"));
    assert_eq!(title(&db, rid, false).as_deref(), Some("Second"));
}

/// No such entity or revision, revision 0, and an entity in the trash are
/// refused, and nothing changes.
#[test]
fn test_a_revert_is_refused_without_a_revision() {
    let dir = TempDir::new("refused");
    let db = Database::open(&dir.0).unwrap();
    let rid = two_revisions(&db);
    for n in [0, 3, u32::MAX] {
        assert!(matches!(
            db.content().revert(rid, n),
            Err(Error::Invalid { .. })
        ));
    }
    let other = db
        .content()
        .create(Entity::new("page").field("title", "Other"))
        .unwrap();
    assert!(matches!(
        db.content().revert(other, 1),
        Err(Error::Invalid { .. })
    ));
    db.content().delete(other).unwrap();
    assert!(db.content().revert(other, 1).is_err());
    db.content().trash(rid).unwrap();
    assert!(matches!(
        db.content().revert(rid, 1),
        Err(Error::Invalid { .. })
    ));
    db.content().restore(rid).unwrap();
    assert_eq!(title(&db, rid, true).as_deref(), Some("Second"));
    db.content().revert(rid, 1).unwrap();
    assert_eq!(title(&db, rid, true).as_deref(), Some("First"));
}

/// A reverted path another page has taken since: the revert is a draft and
/// goes through, and the publish is refused while the path is taken.
#[test]
fn test_a_reverted_path_taken_since_is_refused_at_publish() {
    let dir = TempDir::new("taken");
    let db = Database::open(&dir.0).unwrap();
    let rid = two_revisions(&db);
    let other = db
        .content()
        .put(Entity::new("page").field("title", "Taken").path("/first"))
        .unwrap();
    db.content().revert(rid, 1).unwrap();
    assert!(matches!(
        db.content().publish(rid),
        Err(Error::AlreadyExists { what: "path" })
    ));
    let route = db
        .content()
        .resolve(DEFAULT_SITE, "/first")
        .unwrap()
        .unwrap();
    assert_eq!(route.entity(), other);
}
