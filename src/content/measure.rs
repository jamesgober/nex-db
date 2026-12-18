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

/// The memory budget's exit test: a database of `MEASURE_N` published pages,
/// each with a path and a 200-byte body, reopened under a budget of
/// `MEASURE_BUDGET` bytes (default 16 MiB), every entity read and every
/// path resolved twice so the caches fill. The parts the budget bounds stay
/// within it, and the heap the database holds stays within the budget plus
/// its stores' run indexes and filters (which grow with the data on disk)
/// and a fixed allowance for the rest.
#[test]
fn measure_memory_stays_within_the_budget() {
    let n = n();
    let budget: usize = std::env::var("MEASURE_BUDGET")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(16 << 20);
    let base = std::env::temp_dir().join(format!("nex-db-budget-{}", std::process::id()));
    let (full, empty) = (base.join("full"), base.join("empty"));
    let body = "b".repeat(200);
    let mut rids = Vec::with_capacity(n);
    {
        let db = crate::Database::open(&full).unwrap();
        let mut done = 0;
        while done < n {
            let batch = (n - done).min(1_000);
            let made = db
                .commit(|tx| {
                    let mut made = Vec::with_capacity(batch);
                    for i in done..done + batch {
                        let rid = tx.content().create(
                            Entity::new("page")
                                .path(format!("/page/{i}"))
                                .field("body", body.as_str()),
                        )?;
                        let _ = tx.content().publish(rid)?;
                        made.push(rid);
                    }
                    Ok(made)
                })
                .unwrap();
            rids.extend(made);
            done += batch;
        }
    }
    let open = |dir: &std::path::Path| {
        crate::Database::builder(dir)
            .memory_budget(budget)
            .open()
            .unwrap()
    };
    drop(open(&empty));
    let start = live();
    let db = open(&empty);
    let none = live() - start;
    drop(db);

    let start = live();
    let db = open(&full);
    for _ in 0..2 {
        for (i, rid) in rids.iter().enumerate() {
            assert!(db.content().get(*rid).unwrap().is_some());
            let path = format!("/page/{i}");
            assert!(
                db.content()
                    .resolve(crate::DEFAULT_SITE, &path)
                    .unwrap()
                    .is_some()
            );
        }
    }
    let held = live() - start - none;
    // Point reads: a stride over every entity (most miss the cache), and a
    // hot set of 10,000 read again.
    let get = |rid: EntityId| assert!(db.content().get(rid).unwrap().is_some());
    let reads = n.min(200_000);
    let timer = std::time::Instant::now();
    for k in 0..reads {
        get(rids[(k * 7_919) % n]);
    }
    let stride = timer.elapsed().as_nanos() / reads as u128;
    let hot = n.min(10_000);
    for rid in &rids[..hot] {
        get(*rid);
    }
    let timer = std::time::Instant::now();
    for _ in 0..3 {
        for rid in &rids[..hot] {
            get(*rid);
        }
    }
    let warm = timer.elapsed().as_nanos() / (3 * hot) as u128;
    let memory = db.memory();
    println!("memory budget {} KiB, {n} entities", budget / 1024);
    println!("memory reads: a stride over every entity {stride} ns, a hot set of {hot} {warm} ns");
    println!(
        "memory budget parts: block cache {} KiB, write buffers {} KiB, entry caches {} KiB ({} entries), route caches {} KiB ({} routes); {} KiB in all",
        memory.store_cache_bytes() / 1024,
        memory.store_write_buffer_bytes() / 1024,
        memory.entry_cache_bytes() / 1024,
        memory.entries_cached(),
        memory.route_cache_bytes() / 1024,
        memory.routes_cached(),
        memory.budget_held_bytes() / 1024
    );
    println!(
        "memory outside the budget: run indexes and filters {} KiB, snapshot {} KiB, feed {} KiB",
        memory.store_index_bytes() / 1024,
        memory.snapshot_bytes() / 1024,
        memory.feed_bytes() / 1024
    );
    println!(
        "memory heap held after reading everything: {} KiB",
        held / 1024
    );
    assert_eq!(memory.budget_bytes(), budget.max(4 << 20));
    assert!(memory.budget_held_bytes() <= memory.budget_bytes());
    let allowance = memory.budget_bytes()
        + memory.store_index_bytes()
        + memory.snapshot_bytes()
        + memory.feed_bytes()
        + (4 << 20);
    assert!(
        usize::try_from(held).unwrap() <= allowance,
        "{held} bytes held, {allowance} allowed"
    );
    drop(db);
    let _ = std::fs::remove_dir_all(&base);
}

/// Listing pages at `MEASURE_N` published posts with the default budget:
/// what a page costs, cold and warm, and what a cache of pages would
/// cost on a hit (cloning the page), for the listing-page cache decision
/// (`dev/PLAN.md` D-217). Times include this module's counting allocator.
#[test]
fn measure_listing_pages() {
    use std::time::Instant;

    let n = n();
    let dir = std::env::temp_dir().join(format!("nex-db-measure-list-{}", std::process::id()));
    {
        let db = crate::Database::open(&dir).unwrap();
        let body = "word ".repeat(60);
        let mut done = 0;
        while done < n {
            let batch = (n - done).min(1_000);
            db.commit(|tx| {
                for i in done..done + batch {
                    let rid = tx.content().create(
                        Entity::new("post")
                            .field("title", format!("post {i}"))
                            .field("body", body.as_str()),
                    )?;
                    let _ = tx.content().publish(rid)?;
                }
                Ok(())
            })
            .unwrap();
            done += batch;
        }
    }
    let db = crate::Database::open(&dir).unwrap();
    let ten = crate::Listing::latest("post").limit(10);
    let hundred = crate::Listing::latest("post").limit(100);
    let began = Instant::now();
    let page = db.content().list(&ten).unwrap();
    println!("listing: first page of 10, cold: {:.2?}", began.elapsed());
    assert_eq!(page.items().len(), 10);
    let time = |label: &str, reps: u32, f: &mut dyn FnMut()| {
        f();
        let began = Instant::now();
        for _ in 0..reps {
            f();
        }
        println!("listing: {label}: {:.2?} each", began.elapsed() / reps);
    };
    time("first page of 10, warm", 2_000, &mut || {
        let _ = db.content().list(&ten).unwrap();
    });
    time("first page of 100, warm", 200, &mut || {
        let _ = db.content().list(&hundred).unwrap();
    });
    // Pages 1 to 100 of 10 in turn, as a reader paging back.
    let mut cursors = Vec::new();
    let mut page = db.content().list(&ten).unwrap();
    while cursors.len() < 100 {
        let Some(next) = page.next().cloned() else {
            break;
        };
        page = db.content().next_page(&next).unwrap();
        cursors.push(next);
    }
    time("pages 2 to 101 of 10, each", 20, &mut || {
        for c in &cursors {
            let _ = db.content().next_page(c).unwrap();
        }
    });
    println!("listing: (the line above is per 100 pages)");
    let first = db.content().list(&ten).unwrap();
    let ids: Vec<crate::EntityId> = first.items().iter().map(Entry::id).collect();
    time(
        "the first page's 10 entries by get, warm",
        2_000,
        &mut || {
            for &id in &ids {
                let _ = db.content().get(id).unwrap();
            }
        },
    );
    time("a cache hit: cloning a page of 10", 20_000, &mut || {
        std::hint::black_box(first.clone());
    });
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
