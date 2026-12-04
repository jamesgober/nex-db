//! Latency of the reads the indexes derived from heads serve: a
//! measurement, not a test.
//!
//! ```text
//! RUSTFLAGS="--cfg nex_latency" cargo test --release --lib latency -- --nocapture --test-threads=1
//! ```
//!
//! Built only with `--cfg nex_latency`. A database of 200,000 posts, each
//! with a unique slug, a parent (10,000 parents, 20 children each), and a
//! schedule a month ahead, is closed and opened again. Warm repeats one
//! read; cold reads a different key each time, a stride apart, across more
//! blocks than the store's block cache holds (the files stay in the
//! operating system's cache). Each figure is the median of five rounds.

use std::time::{Duration, Instant};

use super::*;

const POSTS: usize = 200_000;
const PARENTS: usize = 10_000;
/// Drafts whose publish is refused, each taking another post's slug.
const DRAFTS: usize = 20_000;
const STRIDE: usize = 7_919;

fn time(label: &str, n: usize, mut f: impl FnMut(usize)) {
    let mut rounds: Vec<f64> = (0..5)
        .map(|_| {
            let start = Instant::now();
            for i in 0..n {
                f(i);
            }
            start.elapsed().as_nanos() as f64 / n as f64
        })
        .collect();
    rounds.sort_by(f64::total_cmp);
    println!("latency {label}: {:.0} ns", rounds[2]);
}

fn children(db: &crate::Database, parent: EntityId) -> usize {
    db.content().try_children(parent).unwrap().len()
}

fn next(engine: &ContentEngine) -> Option<u64> {
    engine.schedules.next()
}

fn due(engine: &ContentEngine, now: u64) -> usize {
    Schedules::due(&engine.store, engine.collection, now)
        .unwrap()
        .len()
}

#[test]
fn latency_of_index_reads() {
    let dir = std::env::temp_dir().join(format!("nex-db-latency-{}", std::process::id()));
    let later = SystemTime::now() + Duration::from_secs(30 * 86_400);
    let later_ms = later
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let (parents, drafts) = {
        let db = crate::Database::open(&dir).unwrap();
        db.content()
            .define(
                Type::new("post")
                    .field("slug", crate::FieldType::Text)
                    .unique(),
            )
            .unwrap();
        let parents: Vec<EntityId> = db
            .commit(|tx| {
                (0..PARENTS)
                    .map(|_| tx.content().create(Entity::new("page")))
                    .collect()
            })
            .unwrap();
        for chunk in 0..POSTS / 1_000 {
            db.commit(|tx| {
                for i in chunk * 1_000..(chunk + 1) * 1_000 {
                    let rid = tx.content().create(
                        Entity::new("post")
                            .field("slug", format!("post-number-{i}"))
                            .parent(parents[i % PARENTS])
                            .order(i as i64),
                    )?;
                    let _ = tx.content().publish(rid)?;
                    let at = later + Duration::from_millis(i as u64);
                    tx.content().schedule(rid, Action::Unpublish, at)?;
                }
                Ok(())
            })
            .unwrap();
        }
        let drafts: Vec<EntityId> = db
            .commit(|tx| {
                (0..DRAFTS)
                    .map(|i| {
                        let taken = (i * STRIDE) % POSTS;
                        tx.content().create(
                            Entity::new("post").field("slug", format!("post-number-{taken}")),
                        )
                    })
                    .collect()
            })
            .unwrap();
        (parents, drafts)
    };
    let db = crate::Database::open(&dir).unwrap();
    let refused = |rid: EntityId| {
        assert!(db.commit(|tx| tx.content().publish(rid)).is_err());
    };
    time("unique check, warm", DRAFTS, |_| refused(drafts[0]));
    time("unique check, cold", DRAFTS, |i| {
        refused(drafts[(i * STRIDE) % DRAFTS]);
    });
    time("children (20), warm", PARENTS, |_| {
        assert_eq!(children(&db, parents[0]), 20);
    });
    time("children (20), cold", PARENTS, |i| {
        assert_eq!(children(&db, parents[(i * STRIDE) % PARENTS]), 20);
    });
    let latest = crate::Listing::latest("post").limit(10);
    time("listing page (10), warm", 10_000, |_| {
        assert_eq!(db.content().list(&latest).unwrap().items().len(), 10);
    });
    println!("store runs: {}", db.memory().store_runs());
    let content = db.content();
    let engine = content.engine();
    time("schedule idle check", 100_000, |_| {
        assert!(next(engine).is_some());
    });
    time("schedule due scan (10 due of 200,000)", 100_000, |_| {
        assert_eq!(due(engine, later_ms + 9), 10);
    });
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
