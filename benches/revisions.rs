//! Revision policies over large revisions: what pruning costs when each
//! revision holds a 64 KiB body.
//!
//! ```text
//! cargo bench --bench revisions --features content
//! ```

use std::{hint::black_box, path::PathBuf};

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use nex_db::{Database, Entity, EntityId, Feature, FieldType, Patch, Revisions, Type};

/// The size of each revision's body.
const BODY: usize = 64 * 1024;

struct TempDb {
    db: Option<Database>,
    dir: PathBuf,
}

impl TempDb {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-bench-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let db = Database::open(&dir).unwrap();
        db.enable(Feature::RevisionPolicy).unwrap();
        TempDb { db: Some(db), dir }
    }

    fn db(&self) -> &Database {
        self.db.as_ref().unwrap()
    }
}

impl Drop for TempDb {
    fn drop(&mut self) {
        drop(self.db.take());
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// `BODY` bytes of text that does not repeat in short cycles.
fn body() -> String {
    let mut x = 0x9E37_79B9_7F4A_7C15_u64;
    (0..BODY)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            char::from(b'a' + u8::try_from(x % 26).unwrap())
        })
        .collect()
}

fn note(name: &str, keep: Option<Revisions>) -> Type {
    let ty = Type::new(name)
        .field("title", FieldType::Text)
        .field("body", FieldType::Text);
    match keep {
        Some(policy) => ty.revisions(policy),
        None => ty,
    }
}

/// A published entity of type `kind` with a large body.
fn large(db: &Database, kind: &str, body: &str) -> EntityId {
    let rid = db
        .content()
        .create(Entity::new(kind).field("title", "0").field("body", body))
        .unwrap();
    let _ = db.content().publish(rid).unwrap();
    rid
}

/// One recorded revision: a draft save and `save_revision` in one commit.
fn record(db: &Database, rid: EntityId, title: &str) -> u32 {
    db.commit(|tx| {
        let mut content = tx.content();
        content.save_draft(rid, Patch::new().set("title", title))?;
        content.save_revision(rid, "")
    })
    .unwrap()
}

/// A recorded revision with a 64 KiB body, keeping every revision and
/// keeping the newest two. The difference is what the policy costs a
/// commit: it checks the revisions that fall out by key and removes one.
fn steady(c: &mut Criterion) {
    let body = body();
    let mut group = c.benchmark_group("content");
    let _ = group.sample_size(30);
    for (name, keep) in [
        ("save_revision_large", None),
        ("save_revision_keep_large", Some(Revisions::Keep(2))),
    ] {
        let t = TempDb::new(name);
        let db = t.db();
        db.content().define(note("note", keep)).unwrap();
        let rid = large(db, "note", &body);
        let mut i = 0u64;
        let _ = group.bench_function(name, |b| {
            b.iter(|| {
                i += 1;
                record(db, black_box(rid), &i.to_string())
            });
        });
    }
    group.finish();
}

/// The first recorded revision after a type's policy is narrowed to the
/// newest two over a history of 100 revisions of 64 KiB: the commit lists
/// every stored revision up to the cutoff, once, and removes 98.
fn narrowed(c: &mut Criterion) {
    let body = body();
    let t = TempDb::new("prune-narrowed");
    let db = t.db();
    let mut n = 0u32;
    let mut group = c.benchmark_group("content");
    let _ = group.sample_size(10);
    let _ = group.bench_function("prune_narrowed_100", |b| {
        b.iter_batched(
            || {
                n += 1;
                let kind = format!("note{n}");
                db.content().define(note(&kind, None)).unwrap();
                let rid = large(db, &kind, &body);
                for i in 1..=100 {
                    let _ = record(db, rid, &i.to_string());
                }
                db.content()
                    .define(note(&kind, Some(Revisions::Keep(2))))
                    .unwrap();
                rid
            },
            |rid| record(db, black_box(rid), "narrowed"),
            BatchSize::PerIteration,
        );
    });
    group.finish();
}

criterion_group!(benches, steady, narrowed);
criterion_main!(benches);
