//! Related content: declared relations, then shared terms.

#![cfg(feature = "content")]

use std::path::PathBuf;

use nex_db::{Database, Entity, EntityId, Error, Patch, Rule, Type, Value};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-related-{name}-{}-{}",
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

fn open(t: &TempDir) -> Database {
    let db = Database::open(&t.0).unwrap();
    db.content()
        .define(Type::new("post").terms("tags", "tag"))
        .unwrap();
    db
}

fn tag(db: &Database) -> EntityId {
    db.content().put(Entity::new("tag")).unwrap()
}

/// A published post with `tags`.
fn post(db: &Database, tags: &[EntityId]) -> EntityId {
    db.content()
        .put(Entity::new("post").field("tags", Value::from(tags)))
        .unwrap()
}

/// The entities sharing the most terms first, then the newest; never the
/// entity itself; only its own type and site; only published ones.
#[test]
fn test_shared_terms_rank_by_count_then_the_newest() {
    let t = TempDir::new("terms");
    let db = open(&t);
    let c = db.content();
    let (rust, db_tag, web) = (tag(&db), tag(&db), tag(&db));
    let source = post(&db, &[rust, db_tag, web]);
    let one = post(&db, &[rust]);
    let three = post(&db, &[rust, db_tag, web]);
    let two = post(&db, &[web, db_tag]);
    let newer_one = post(&db, &[db_tag]);
    let unrelated = post(&db, &[tag(&db)]);
    // Same tag, another type, another site, a draft, the trash.
    let page = c
        .put(Entity::new("page").field("tags", Value::from(&[rust][..])))
        .unwrap();
    let elsewhere = c
        .put(
            Entity::new("post")
                .site("other.example")
                .field("tags", Value::from(&[rust][..])),
        )
        .unwrap();
    let draft = c
        .create(Entity::new("post").field("tags", Value::from(&[rust][..])))
        .unwrap();
    let trashed = post(&db, &[rust, db_tag, web]);
    c.trash(trashed).unwrap();

    let related = c.related(source, 10).unwrap();
    assert_eq!(related, vec![three, two, newer_one, one]);
    for id in [source, unrelated, page, elsewhere, draft, trashed] {
        assert!(!related.contains(&id), "{id}");
    }
    assert_eq!(c.related(source, 2).unwrap(), vec![three, two]);

    // An entity with no terms and nothing declared has nothing related.
    assert!(c.related(unrelated, 10).unwrap().is_empty());
    let lone = c.put(Entity::new("post")).unwrap();
    assert!(c.related(lone, 10).unwrap().is_empty());
}

/// Declared relations come first, in their order, and only published
/// ones; shared terms fill the rest, each entity once.
#[test]
fn test_declared_relations_come_first_in_their_order() {
    let t = TempDir::new("declared");
    let db = open(&t);
    let c = db.content();
    let rust = tag(&db);
    let a = post(&db, &[rust]);
    let b = post(&db, &[rust]);
    let other_type = c.put(Entity::new("guide")).unwrap();
    let draft = c.create(Entity::new("post")).unwrap();
    let source = c
        .put(
            Entity::new("post")
                .field("tags", Value::from(&[rust][..]))
                .field(
                    "related",
                    Value::from(vec![
                        Value::Entity(other_type),
                        Value::Entity(draft),
                        Value::Entity(a),
                        Value::Entity(other_type),
                        Value::Text("not an entity".into()),
                        Value::Entity(EntityId::from_bytes([9; 16])),
                    ]),
                ),
        )
        .err();
    // A reference to a missing entity is refused at the write.
    assert!(matches!(source, Some(Error::Invalid { .. })));

    let source = c
        .put(
            Entity::new("post")
                .field("tags", Value::from(&[rust][..]))
                .field(
                    "related",
                    Value::from(&[other_type, draft, a, other_type][..]),
                ),
        )
        .unwrap();
    // Declared (published, in order, once), then by terms: b, not a again.
    assert_eq!(c.related(source, 10).unwrap(), vec![other_type, a, b]);
    assert_eq!(c.related(source, 1).unwrap(), vec![other_type]);

    // A single entity is a declaration too.
    let single = c
        .put(Entity::new("post").field("related", Value::Entity(b)))
        .unwrap();
    assert_eq!(c.related(single, 10).unwrap(), vec![b]);

    // The draft counts once published; the declaration is what is
    // published, not the working draft.
    c.publish(draft).unwrap();
    assert_eq!(
        c.related(source, 10).unwrap(),
        vec![other_type, draft, a, b]
    );
    c.save_draft(source, Patch::new().remove("related"))
        .unwrap();
    assert_eq!(c.related(source, 2).unwrap(), vec![other_type, draft]);
    c.publish(source).unwrap();
    assert_eq!(c.related(source, 10).unwrap(), vec![b, a]);

    // An unpublished entity has nothing related.
    c.unpublish(source).unwrap();
    assert!(c.related(source, 10).unwrap().is_empty());
    assert!(
        c.related(EntityId::from_bytes([7; 16]), 10)
            .unwrap()
            .is_empty()
    );
}

/// A deleted entity drops out of a `related` field instead of refusing
/// the delete, unless the type declares another rule.
#[test]
fn test_a_deleted_relation_is_detached() {
    let t = TempDir::new("detach");
    let db = open(&t);
    let c = db.content();
    let a = post(&db, &[]);
    let b = post(&db, &[]);
    let source = c
        .put(Entity::new("post").field("related", Value::from(&[a, b][..])))
        .unwrap();
    c.delete(a).unwrap();
    assert_eq!(c.related(source, 10).unwrap(), vec![b]);
    let published = c.get(source).unwrap().unwrap();
    assert_eq!(published.field("related"), Some(&Value::from(&[b][..])));
    assert_eq!(published.revision(), 2);

    // A type that declares the field keeps its own rule.
    c.define(Type::new("note").reference("related", Rule::Restrict))
        .unwrap();
    let note = c
        .put(Entity::new("note").field("related", Value::Entity(b)))
        .unwrap();
    assert!(matches!(c.delete(b), Err(Error::Restricted { .. })));
    assert_eq!(c.related(note, 10).unwrap(), vec![b]);
}

/// A sticky entity is counted once per term, and the result survives a
/// reopen (it is read from the listing rows).
#[test]
fn test_sticky_entities_count_once_and_reopen() {
    let t = TempDir::new("sticky");
    let db = open(&t);
    let c = db.content();
    let (x, y) = (tag(&db), tag(&db));
    let source = post(&db, &[x, y]);
    let sticky = c
        .put(
            Entity::new("post")
                .sticky()
                .field("tags", Value::from(&[x][..])),
        )
        .unwrap();
    // Newer than the sticky one, with the same one term: counted twice,
    // the sticky one would come first.
    let newer = post(&db, &[x]);
    let both = post(&db, &[x, y]);
    assert_eq!(c.related(source, 10).unwrap(), vec![both, newer, sticky]);
    drop(db);
    let db = Database::open(&t.0).unwrap();
    assert_eq!(
        db.content().related(source, 10).unwrap(),
        vec![both, newer, sticky]
    );
}

#[test]
fn test_a_limit_out_of_range_is_refused() {
    let t = TempDir::new("limit");
    let db = open(&t);
    let id = post(&db, &[]);
    for limit in [0, 101] {
        assert!(matches!(
            db.content().related(id, limit),
            Err(Error::Invalid { field: "limit", .. })
        ));
    }
    assert!(db.content().related(id, 100).unwrap().is_empty());
}
