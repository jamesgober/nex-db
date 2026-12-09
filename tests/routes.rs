//! The routes of an entity, and descendants' paths following a moved parent.

#![cfg(feature = "content")]

use std::path::PathBuf;

use nex_db::{
    DEFAULT_SITE, Database, Entity, EntityId, Error, Keys, Locale, Patch, RouteEntry, RouteKind,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-routes-{name}-{}-{}",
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

/// `rid`'s routes as (path, kind), all on the default site.
fn routes(db: &Database, rid: EntityId) -> Vec<(String, RouteKind)> {
    db.content()
        .routes(rid)
        .unwrap()
        .into_iter()
        .map(|(site, path, route)| {
            assert_eq!(site, DEFAULT_SITE);
            (path, route.kind())
        })
        .collect()
}

fn page(db: &Database, path: &str) -> EntityId {
    let rid = db.content().create(Entity::new("page").path(path)).unwrap();
    let _ = db.content().publish(rid).unwrap();
    rid
}

fn child(db: &Database, parent: EntityId, path: &str, publish: bool) -> EntityId {
    let rid = db
        .content()
        .create(Entity::new("page").parent(parent).path(path))
        .unwrap();
    if publish {
        let _ = db.content().publish(rid).unwrap();
    }
    rid
}

fn served(db: &Database, path: &str) -> Option<RouteEntry> {
    db.content().resolve(DEFAULT_SITE, path).unwrap()
}

fn moved(to: EntityId) -> RouteKind {
    RouteKind::Redirect { to, status: 301 }
}

/// An entity's routes: its page, the 301 its move left, a redirect added to
/// it, and, after its trash, the gone path; never a canary or another
/// entity's route.
#[test]
fn test_routes_lists_pages_redirects_and_gone_paths() {
    let dir = TempDir::new("list");
    let db = Database::open(&dir.0).unwrap();
    let rid = page(&db, "/b");
    let other = page(&db, "/other");
    assert_eq!(routes(&db, rid), [("/b".to_owned(), RouteKind::Page)]);
    db.content().set_path(rid, "/a").unwrap();
    db.content()
        .add_redirect(DEFAULT_SITE, "/old", rid, 308)
        .unwrap();
    db.content().add_canary(DEFAULT_SITE, "/trap").unwrap();
    assert_eq!(
        routes(&db, rid),
        [
            ("/a".to_owned(), RouteKind::Page),
            ("/b".to_owned(), moved(rid)),
            (
                "/old".to_owned(),
                RouteKind::Redirect {
                    to: rid,
                    status: 308
                }
            ),
        ]
    );
    assert_eq!(routes(&db, other), [("/other".to_owned(), RouteKind::Page)]);
    // A draft path is not a route.
    let draft = db
        .content()
        .create(Entity::new("page").path("/draft"))
        .unwrap();
    assert!(routes(&db, draft).is_empty());

    db.content().trash(rid).unwrap();
    let after: Vec<String> = routes(&db, rid).into_iter().map(|(p, _)| p).collect();
    assert_eq!(after, ["/a", "/b", "/old"]);
    assert_eq!(
        routes(&db, rid)[0],
        ("/a".to_owned(), RouteKind::Gone),
        "the trash leaves the page gone"
    );
    let ids = |db: &Database| -> Vec<EntityId> {
        db.content()
            .routes(rid)
            .unwrap()
            .into_iter()
            .map(|(_, _, r)| r.entity())
            .collect()
    };
    assert!(ids(&db).iter().all(|e| *e == rid));
}

/// A path another entity takes over leaves the first entity's routes, and
/// a removed redirect does too.
#[test]
fn test_a_path_taken_over_leaves_the_old_entity() {
    let dir = TempDir::new("taken");
    let db = Database::open(&dir.0).unwrap();
    let first = page(&db, "/x");
    db.content().set_path(first, "/y").unwrap();
    assert_eq!(routes(&db, first).len(), 2);
    let second = page(&db, "/x");
    assert_eq!(routes(&db, first), [("/y".to_owned(), RouteKind::Page)]);
    assert_eq!(routes(&db, second), [("/x".to_owned(), RouteKind::Page)]);

    db.content()
        .add_redirect(DEFAULT_SITE, "/z", first, 301)
        .unwrap();
    assert_eq!(routes(&db, first).len(), 2);
    assert!(db.content().remove_route(DEFAULT_SITE, "/z").unwrap());
    assert_eq!(routes(&db, first), [("/y".to_owned(), RouteKind::Page)]);
}

/// Moving a parent moves the paths of its descendants under its old path,
/// published and draft, and leaves a 301 at each published one; a
/// descendant whose path lies elsewhere keeps it.
#[test]
fn test_descendants_follow_a_moved_parent() {
    let dir = TempDir::new("follow");
    let db = Database::open(&dir.0).unwrap();
    let docs = page(&db, "/docs");
    let intro = child(&db, docs, "/docs/intro", true);
    let setup = child(&db, intro, "/docs/intro/setup", true);
    let elsewhere = child(&db, docs, "/about", true);
    let below = child(&db, elsewhere, "/docs/faq", true);
    let unpublished = child(&db, docs, "/docs/next", false);
    // Not a descendant, though its path lies under the parent's.
    let stranger = page(&db, "/docs/stranger");
    // `/docsx` is not under `/docs`.
    let sibling = child(&db, docs, "/docsx", true);

    db.content().set_path(docs, "/guide").unwrap();

    let at = |path: &str| served(&db, path).map(|r| (r.entity(), r.kind()));
    assert_eq!(at("/guide"), Some((docs, RouteKind::Page)));
    assert_eq!(at("/guide/intro"), Some((intro, RouteKind::Page)));
    assert_eq!(at("/guide/intro/setup"), Some((setup, RouteKind::Page)));
    assert_eq!(at("/guide/faq"), Some((below, RouteKind::Page)));
    assert_eq!(at("/docs/intro"), Some((intro, moved(intro))));
    assert_eq!(at("/docs/intro/setup"), Some((setup, moved(setup))));
    assert_eq!(at("/docs/faq"), Some((below, moved(below))));
    assert_eq!(at("/about"), Some((elsewhere, RouteKind::Page)));
    assert_eq!(at("/docs/stranger"), Some((stranger, RouteKind::Page)));
    assert_eq!(at("/docsx"), Some((sibling, RouteKind::Page)));
    let draft_path = db
        .content()
        .draft(unpublished)
        .unwrap()
        .unwrap()
        .route()
        .map(|(_, p)| p.to_owned());
    assert_eq!(draft_path.as_deref(), Some("/guide/next"));
    assert!(at("/guide/next").is_none());
    assert_eq!(
        routes(&db, setup),
        [
            ("/docs/intro/setup".to_owned(), moved(setup)),
            ("/guide/intro/setup".to_owned(), RouteKind::Page),
        ]
    );

    // Moving to the root path keeps one slash.
    db.content().set_path(docs, "/").unwrap();
    assert_eq!(at("/intro"), Some((intro, RouteKind::Page)));
    assert_eq!(at("/intro/setup"), Some((setup, RouteKind::Page)));
}

/// A descendant's published path and draft path follow each on its own: a
/// draft moved elsewhere keeps its place.
#[test]
fn test_a_descendant_draft_moved_elsewhere_stays() {
    let dir = TempDir::new("draft");
    let db = Database::open(&dir.0).unwrap();
    let docs = page(&db, "/docs");
    let intro = child(&db, docs, "/docs/intro", true);
    db.content()
        .save_draft(intro, Patch::new().path("/start"))
        .unwrap();
    db.content().set_path(docs, "/guide").unwrap();
    let draft = db.content().draft(intro).unwrap().unwrap();
    assert_eq!(draft.route(), Some((DEFAULT_SITE, "/start")));
    assert_eq!(
        served(&db, "/guide/intro").map(|r| r.kind()),
        Some(RouteKind::Page)
    );
    let _ = db.content().publish(intro).unwrap();
    assert_eq!(
        served(&db, "/start").map(|r| r.kind()),
        Some(RouteKind::Page)
    );
    assert_eq!(
        served(&db, "/guide/intro").map(|r| r.kind()),
        Some(moved(intro))
    );
}

/// A descendant's new path served by another page refuses the whole move:
/// nothing changes.
#[test]
fn test_a_taken_descendant_path_refuses_the_move() {
    let dir = TempDir::new("taken-child");
    let db = Database::open(&dir.0).unwrap();
    let docs = page(&db, "/docs");
    let intro = child(&db, docs, "/docs/intro", true);
    let squatter = page(&db, "/guide/intro");
    let result = db.content().set_path(docs, "/guide");
    assert!(
        matches!(result, Err(Error::AlreadyExists { what: "path" })),
        "{result:?}"
    );
    let at = |path: &str| served(&db, path).map(|r| (r.entity(), r.kind()));
    assert_eq!(at("/docs"), Some((docs, RouteKind::Page)));
    assert_eq!(at("/docs/intro"), Some((intro, RouteKind::Page)));
    assert_eq!(at("/guide/intro"), Some((squatter, RouteKind::Page)));
    assert!(at("/guide").is_none());
}

/// A translation's move takes the descendants' paths in that locale only.
#[test]
fn test_a_translation_move_follows_in_its_locale() {
    let dir = TempDir::new("locale");
    let db = Database::open(&dir.0).unwrap();
    let de = Locale::new("de").unwrap();
    let docs = page(&db, "/docs");
    let intro = child(&db, docs, "/docs/intro", true);
    db.commit(|tx| {
        let mut content = tx.content();
        content.translate(docs, de, Patch::new().path("/de/docs"))?;
        content.translate(intro, de, Patch::new().path("/de/docs/intro"))?;
        let _ = content.publish_in(docs, &[de])?;
        let _ = content.publish_in(intro, &[de])?;
        Ok(())
    })
    .unwrap();
    db.commit(|tx| tx.content().set_path_in(docs, de, "/de/anleitung"))
        .unwrap();
    let at = |path: &str| served(&db, path).map(|r| (r.entity(), r.kind(), r.locale()));
    assert_eq!(
        at("/de/anleitung/intro"),
        Some((intro, RouteKind::Page, de))
    );
    assert_eq!(
        at("/docs/intro"),
        Some((intro, RouteKind::Page, Locale::EN))
    );
}

/// In a sealed database with keyed digests, routes read back after a
/// reopen, and the moves made before it are listed.
#[test]
fn test_routes_in_a_sealed_database_after_a_reopen() {
    let dir = TempDir::new("sealed");
    let keys = TempDir::new("sealed-key");
    std::fs::create_dir_all(&keys.0).unwrap();
    let key = keys.0.join("root.key");
    let open = || {
        Database::builder(&dir.0)
            .keys(Keys::file(&key))
            .open()
            .unwrap()
    };
    let (docs, intro) = {
        let db = open();
        let docs = page(&db, "/docs");
        let intro = child(&db, docs, "/docs/intro", true);
        db.content().set_path(docs, "/guide").unwrap();
        (docs, intro)
    };
    let db = open();
    assert_eq!(
        routes(&db, docs),
        [
            ("/docs".to_owned(), moved(docs)),
            ("/guide".to_owned(), RouteKind::Page),
        ]
    );
    assert_eq!(
        routes(&db, intro),
        [
            ("/docs/intro".to_owned(), moved(intro)),
            ("/guide/intro".to_owned(), RouteKind::Page),
        ]
    );
}
