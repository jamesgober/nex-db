//! Previews: routes as if every draft were published (`resolve_draft`).

#![cfg(feature = "content")]

use std::path::PathBuf;

use nex_db::{
    DEFAULT_SITE, Database, Entity, EntityId, Locale, Patch, RouteEntry, RouteKind, Status,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-preview-{name}-{}-{}",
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

fn preview(db: &Database, path: &str) -> Option<RouteEntry> {
    db.content().resolve_draft(DEFAULT_SITE, path).unwrap()
}

fn public(db: &Database, path: &str) -> Option<RouteEntry> {
    db.content().resolve(DEFAULT_SITE, path).unwrap()
}

fn page_of(route: Option<RouteEntry>) -> Option<EntityId> {
    route
        .filter(|r| r.kind() == RouteKind::Page)
        .map(|r| r.entity())
}

fn create(db: &Database, path: &str) -> EntityId {
    db.content()
        .create(Entity::new("page").field("title", path).path(path))
        .unwrap()
}

/// A draft is previewed at its path and never resolved for the public;
/// once published, both answer the same, and a reopen keeps it.
#[test]
fn test_a_draft_is_previewed_and_never_public() {
    let dir = TempDir::new("draft");
    let db = Database::open(&dir.0).unwrap();
    let rid = create(&db, "/soon");
    assert_eq!(public(&db, "/soon"), None);
    let route = preview(&db, "/soon").unwrap();
    assert_eq!((route.entity(), route.kind()), (rid, RouteKind::Page));
    let draft = db.content().draft_in(rid, route.locale()).unwrap().unwrap();
    assert_eq!(draft.route(), Some((DEFAULT_SITE, "/soon")));
    assert_eq!(preview(&db, "/other"), None);
    // Another site does not see it.
    assert!(
        db.content()
            .resolve_draft("elsewhere.example", "/soon")
            .unwrap()
            .is_none()
    );
    drop(db);
    let db = Database::open(&dir.0).unwrap();
    assert_eq!(page_of(preview(&db, "/soon")), Some(rid));
    let _ = db.content().publish(rid).unwrap();
    assert_eq!(page_of(public(&db, "/soon")), Some(rid));
    assert_eq!(page_of(preview(&db, "/soon")), Some(rid));
}

/// A published page whose draft moves: the preview serves the new path and
/// redirects the old one, as the publish then does.
#[test]
fn test_a_moved_draft_redirects_its_old_page_in_the_preview() {
    let dir = TempDir::new("moved");
    let db = Database::open(&dir.0).unwrap();
    let rid = create(&db, "/old");
    let _ = db.content().publish(rid).unwrap();
    db.commit(|tx| tx.content().save_draft(rid, Patch::new().path("/new")))
        .unwrap();
    assert_eq!(page_of(public(&db, "/old")), Some(rid));
    assert_eq!(public(&db, "/new"), None);
    assert_eq!(page_of(preview(&db, "/new")), Some(rid));
    let old = preview(&db, "/old").unwrap();
    assert_eq!(
        old.kind(),
        RouteKind::Redirect {
            to: rid,
            status: 301
        }
    );
    let _ = db.content().publish(rid).unwrap();
    assert_eq!(public(&db, "/old").unwrap().kind(), old.kind());
    assert_eq!(page_of(public(&db, "/new")), Some(rid));
}

/// A draft takes the place of a redirect and a canary in the preview, as
/// its publish would; a published page stays its entity's.
#[test]
fn test_a_draft_takes_a_redirect_or_canary_path_but_not_a_page() {
    let dir = TempDir::new("over");
    let db = Database::open(&dir.0).unwrap();
    let a = create(&db, "/a");
    let _ = db.content().publish(a).unwrap();
    db.content().set_path(a, "/a2").unwrap();
    assert!(matches!(
        public(&db, "/a").map(|r| r.kind()),
        Some(RouteKind::Redirect { .. })
    ));
    let b = create(&db, "/a");
    assert_eq!(page_of(preview(&db, "/a")), Some(b));
    db.content().add_canary(DEFAULT_SITE, "/trap").unwrap();
    assert_eq!(preview(&db, "/trap"), None);
    let c = create(&db, "/trap");
    assert_eq!(page_of(preview(&db, "/trap")), Some(c));
    assert_eq!(public(&db, "/trap"), None);
    // The published page keeps its path.
    assert_eq!(page_of(preview(&db, "/a2")), Some(a));
}

/// Drafts of several entities at one path: the oldest answers; trashed,
/// archived, and deleted entities are left out.
#[test]
fn test_competing_drafts_and_entities_taken_down() {
    let dir = TempDir::new("compete");
    let db = Database::open(&dir.0).unwrap();
    let first = create(&db, "/same");
    let second = create(&db, "/same");
    assert_eq!(page_of(preview(&db, "/same")), Some(first));
    db.content().trash(first).unwrap();
    assert_eq!(page_of(preview(&db, "/same")), Some(second));
    db.commit(|tx| tx.content().set_status(second, Status::Review))
        .unwrap();
    assert_eq!(page_of(preview(&db, "/same")), Some(second));
    let _ = db.content().publish(second).unwrap();
    db.commit(|tx| tx.content().set_status(second, Status::Archived))
        .unwrap();
    assert_eq!(preview(&db, "/same"), None);
    db.content().restore(first).unwrap();
    assert_eq!(page_of(preview(&db, "/same")), Some(first));
    db.content().delete(first).unwrap();
    assert_eq!(preview(&db, "/same"), None);
    drop(db);
    let db = Database::open(&dir.0).unwrap();
    assert_eq!(preview(&db, "/same"), None);
}

/// A translation's draft path is previewed in its locale.
#[test]
fn test_a_translation_is_previewed_in_its_locale() {
    let dir = TempDir::new("locale");
    let db = Database::open(&dir.0).unwrap();
    let rid = create(&db, "/hello");
    let fr = Locale::new("fr").unwrap();
    db.commit(|tx| {
        tx.content()
            .translate(rid, fr, Patch::new().path("/fr/bonjour"))
    })
    .unwrap();
    let route = preview(&db, "/fr/bonjour").unwrap();
    assert_eq!((route.entity(), route.locale()), (rid, fr));
    assert_eq!(preview(&db, "/hello").unwrap().locale(), Locale::EN);
}
