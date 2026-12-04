//! Heap held per entity, by index: a measurement, not a test. Routes are
//! not among them: the store holds them, and memory holds a bounded cache.
//!
//! ```text
//! RUSTFLAGS="--cfg nex_measure" cargo test --release --lib measure -- --nocapture --test-threads=1
//! MEASURE_N=1000000 RUSTFLAGS="--cfg nex_measure" cargo test --release --lib measure -- --nocapture --test-threads=1
//! ```
//!
//! Built only with `--cfg nex_measure`: it installs a counting allocator for
//! the whole test binary. Each index is built on its own from published page
//! heads, through the calls a commit's apply makes; the database figure is
//! the heap a database opened on the data holds (every index rebuilt, the
//! store's buffer empty), less an empty database's.

use mod_alloc::ModAlloc;

use super::*;

#[global_allocator]
static GLOBAL: ModAlloc = ModAlloc::new();

fn live() -> i64 {
    GLOBAL.snapshot().current_bytes as i64
}

fn n() -> usize {
    std::env::var("MEASURE_N")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100_000)
}

fn report(label: &str, bytes: i64, n: usize) {
    println!(
        "memory {label}: {} bytes each ({n} entities)",
        bytes.max(0) / n as i64
    );
}

/// `n` published pages at `/page/{i}`, no fields.
fn heads(n: usize) -> Vec<Head> {
    (0..n)
        .map(|i| {
            let mut bytes = [0u8; 16];
            bytes[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
            bytes[8..].copy_from_slice(&(i as u64).wrapping_mul(2_654_435_761).to_le_bytes());
            let path = format!("/page/{i}");
            let mut head = Entity::new("page")
                .path(path.as_str())
                .into_head(EntityId::from_bytes(bytes), 1, Locale::EN)
                .unwrap();
            head.last_revision = 1;
            head.variants[0].published = Some(Published {
                revision: 1,
                at_ms: 1_700_000_000_000 + i as u64,
                path: Some(path),
                refs: Vec::new(),
            });
            head
        })
        .collect()
}

#[test]
fn measure_memory_by_index() {
    let n = n();
    let heads = heads(n);
    let start = live();
    let mut index = TypeIndex::default();
    for head in &heads {
        index.add(head);
    }
    report("type index", live() - start, n);
    drop(index);
}

#[test]
fn measure_memory_of_a_reopened_database() {
    let n = n();
    let base = std::env::temp_dir().join(format!("nex-db-measure-{}", std::process::id()));
    let (full, empty) = (base.join("full"), base.join("empty"));
    {
        let db = crate::Database::open(&full).unwrap();
        let mut done = 0;
        while done < n {
            let batch = (n - done).min(1_000);
            db.commit(|tx| {
                for i in done..done + batch {
                    let rid = tx
                        .content()
                        .create(Entity::new("page").path(format!("/page/{i}")))?;
                    let _ = tx.content().publish(rid)?;
                }
                Ok(())
            })
            .unwrap();
            done += batch;
        }
    }
    drop(crate::Database::open(&empty).unwrap());
    let start = live();
    let db = crate::Database::open(&empty).unwrap();
    let none = live() - start;
    drop(db);
    let start = live();
    let db = crate::Database::open(&full).unwrap();
    report("reopened database", live() - start - none, n);
    // Every path resolved once: the route cache full, the store's block
    // cache warm. Bounded, whatever `n` is.
    for i in 0..n {
        let path = format!("/page/{i}");
        assert!(
            db.content()
                .resolve(crate::DEFAULT_SITE, &path)
                .unwrap()
                .is_some()
        );
    }
    let held = live() - start - none;
    report("after resolving every path", held, n);
    println!(
        "memory after resolving every path: {} KiB in all",
        held / 1024
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&base);
}

/// A reopened database of posts that use the indexes derived from heads:
/// each has a unique slug, a parent, and a schedule.
#[test]
fn measure_memory_of_a_reopened_database_with_indexes() {
    let n = n();
    let base = std::env::temp_dir().join(format!("nex-db-measure-ix-{}", std::process::id()));
    let (full, empty) = (base.join("full"), base.join("empty"));
    let later = SystemTime::now() + std::time::Duration::from_secs(30 * 86_400);
    {
        let db = crate::Database::open(&full).unwrap();
        db.content()
            .define(
                Type::new("post")
                    .field("slug", crate::FieldType::Text)
                    .unique(),
            )
            .unwrap();
        let root = db.content().create(Entity::new("page")).unwrap();
        let mut done = 0;
        while done < n {
            let batch = (n - done).min(1_000);
            db.commit(|tx| {
                for i in done..done + batch {
                    let rid = tx.content().create(
                        Entity::new("post")
                            .field("slug", format!("post-number-{i}"))
                            .parent(root),
                    )?;
                    let _ = tx.content().publish(rid)?;
                    tx.content().schedule(rid, Action::Unpublish, later)?;
                }
                Ok(())
            })
            .unwrap();
            done += batch;
        }
    }
    drop(crate::Database::open(&empty).unwrap());
    let start = live();
    let db = crate::Database::open(&empty).unwrap();
    let none = live() - start;
    drop(db);
    let start = live();
    let db = crate::Database::open(&full).unwrap();
    report(
        "reopened database, unique slug, parent, schedule",
        live() - start - none,
        n,
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&base);
}
