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
    let began = std::time::Instant::now();
    let db = crate::Database::open(&full).unwrap();
    println!("open of {n} pages: {:.2?}", began.elapsed());
    report("reopened database", live() - start - none, n);
    // Every path resolved once: the route cache full, the store's block
    // cache warm. Bounded, whatever `n` is. Each route is read from the
    // store the first time, so this is a resolve with a cold route cache
    // (the files in the operating system's cache, as just written).
    let stride = (n / 10_000).max(1);
    let mut sample = Vec::new();
    let began = std::time::Instant::now();
    for i in 0..n {
        let path = format!("/page/{i}");
        let found = db.content().resolve(crate::DEFAULT_SITE, &path).unwrap();
        if i % stride == 0 {
            sample.push(found.unwrap().entity());
        } else {
            assert!(found.is_some());
        }
    }
    println!(
        "resolve, every path once after the open: {:.2?} each",
        began.elapsed() / n as u32
    );
    let held = live() - start - none;
    report("after resolving every path", held, n);
    println!(
        "memory after resolving every path: {} KiB in all",
        held / 1024
    );
    drop(db);
    // Entities read once each after another open, spread over the store:
    // the entry and block caches cold, the files in the operating
    // system's cache.
    let db = crate::Database::open(&full).unwrap();
    let began = std::time::Instant::now();
    for &id in &sample {
        assert!(db.content().get(id).unwrap().is_some());
    }
    println!(
        "get, {} entities spread over the store, first read after the open: {:.2?} each",
        sample.len(),
        began.elapsed() / sample.len() as u32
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

/// One word of a vocabulary of 20,000, drawn so a few words are common and
/// most are rare, as in prose (rank about `20,000^u` for a uniform `u`).
fn word(state: &mut u64) -> String {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    let u = (*state >> 11) as f64 / (1u64 << 53) as f64;
    let rank = 20_000f64.powf(u) as u64;
    // Letters only, so the stemmer and the tokenizer see words.
    let mut out = String::new();
    let mut n = rank + 26;
    while n > 0 {
        out.push(char::from(b'a' + (n % 26) as u8));
        n /= 26;
    }
    out
}

/// The search index of a reopened database: `MEASURE_N` published posts,
/// each with a searchable title of 6 words and a body of 60, from a
/// vocabulary of 20,000 words. Reports the heap held per post with the
/// index rebuilt at open (less the same database without searchable
/// fields), the open time of each, and a query's time.
#[test]
fn measure_the_search_index() {
    let n = n();
    let base = std::env::temp_dir().join(format!("nex-db-measure-search-{}", std::process::id()));
    let (searchable, plain) = (base.join("searchable"), base.join("plain"));
    for (dir, search) in [(&searchable, true), (&plain, false)] {
        let db = crate::Database::open(dir).unwrap();
        let post = Type::new("post")
            .field("title", crate::FieldType::Text)
            .field("body", crate::FieldType::Text);
        let post = if search {
            Type::new("post")
                .field("title", crate::FieldType::Text)
                .searchable(3)
                .field("body", crate::FieldType::Text)
                .searchable(1)
        } else {
            post
        };
        db.content().define(post).unwrap();
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut done = 0;
        while done < n {
            let batch = (n - done).min(1_000);
            db.commit(|tx| {
                for _ in done..done + batch {
                    let title: Vec<String> = (0..6).map(|_| word(&mut state)).collect();
                    let body: Vec<String> = (0..60).map(|_| word(&mut state)).collect();
                    let rid = tx.content().create(
                        Entity::new("post")
                            .field("title", title.join(" "))
                            .field("body", body.join(" ")),
                    )?;
                    let _ = tx.content().publish(rid)?;
                }
                Ok(())
            })
            .unwrap();
            done += batch;
        }
    }
    let open = |dir: &std::path::Path| {
        let start = live();
        let began = std::time::Instant::now();
        let db = crate::Database::open(dir).unwrap();
        (db, live() - start, began.elapsed())
    };
    let (db, plain_bytes, plain_time) = open(&plain);
    drop(db);
    let (db, search_bytes, search_time) = open(&searchable);
    report("search index", search_bytes - plain_bytes, n);
    let memory = db.memory();
    println!(
        "memory search index: {} KiB in all, {} documents, {} words",
        (search_bytes - plain_bytes) / 1024,
        memory.search_documents(),
        memory.search_words()
    );
    println!("open with the search index: {search_time:.2?}, without: {plain_time:.2?}");
    let mut state = 7u64;
    let queries: Vec<String> = (0..200)
        .map(|_| format!("{} {}", word(&mut state), word(&mut state)))
        .collect();
    let began = std::time::Instant::now();
    for q in &queries {
        let _ = db
            .content()
            .search(Locale::EN, &crate::Search::new(q.as_str()).limit(10))
            .unwrap();
    }
    println!(
        "search, two words, 10 hits: {:.2?} each",
        began.elapsed() / queries.len() as u32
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

/// A first backup's write hold at `MEASURE_N` pages of 4 KiB and at ten
/// times that, with a writer committing while it runs: how long it took,
/// how long writes waited (`BackupInfo::held`), and the longest commit the
/// writer saw. Then the same first backups with every store copied while
/// writes wait, as before 0.9.52, for comparison.
#[test]
fn measure_first_backup_hold() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    let n = n() / 10;
    let base = std::env::temp_dir().join(format!("nex-db-measure-bk-{}", std::process::id()));
    let db = crate::Database::open(base.join("db")).unwrap();
    let body = "m".repeat(4096);
    let seed = |from: usize, to: usize| {
        let mut done = from;
        while done < to {
            let batch = (to - done).min(500);
            db.commit(|tx| {
                for i in done..done + batch {
                    let _ = tx.content().put(
                        Entity::new("page")
                            .field("body", body.as_str())
                            .path(format!("/page/{i}")),
                    )?;
                }
                Ok(())
            })
            .unwrap();
            done += batch;
        }
    };
    let backup = |dir: &str, frozen: bool| {
        let stop = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                let mut longest = Duration::ZERO;
                let mut k = 0;
                while !stop.load(Ordering::Acquire) {
                    let began = Instant::now();
                    let _ = db
                        .content()
                        .create(Entity::new("page").path(format!("/w/{dir}/{k}")))
                        .unwrap();
                    longest = longest.max(began.elapsed());
                    k += 1;
                }
                longest
            });
            std::thread::sleep(Duration::from_millis(100));
            crate::backup::TEST_FROZEN.with(|f| f.set(frozen));
            let began = Instant::now();
            let info = db.backup(base.join(dir)).unwrap();
            let took = began.elapsed();
            crate::backup::TEST_FROZEN.with(|f| f.set(false));
            std::thread::sleep(Duration::from_millis(100));
            stop.store(true, Ordering::Release);
            let longest = writer.join().unwrap();
            println!(
                "first backup {dir}{}: took {took:.2?}, held {:.2?}, longest commit {longest:.2?}",
                if frozen {
                    " (stores copied while writes wait)"
                } else {
                    ""
                },
                info.held()
            );
        });
    };
    seed(0, n);
    println!("{n} pages of 4 KiB:");
    backup("1x", false);
    backup("1x-frozen", true);
    seed(n, 10 * n);
    println!("{} pages of 4 KiB:", 10 * n);
    backup("10x", false);
    backup("10x-frozen", true);
    drop(db);
    let _ = std::fs::remove_dir_all(&base);
}

/// Commits slower than 100 ms at `MEASURE_N` pages of 4 KiB, with a writer
/// committing alone for 7 s and then during a first backup, five times
/// over (`MEASURE_ROUNDS`). With `MEASURE_BURST` set, each of those starts
/// right after that many more pages are written, as the 0.9.52 figures
/// were taken. `MEASURE_DUMP_RATES` lists the rates to write the store
/// dumps at, in MiB/s, one backup each per round (0: unpaced); default
/// "0,128", as fast as they go and the rate a backup uses.
/// With `MEASURE_REMOVE` set, each backup is removed while the writer still
/// commits. A
/// probe writes and syncs 128 bytes to a file of its own every 10 ms, so a
/// wait of the disk shows on it too. Each slow commit is printed with the
/// spans (`crate::trace`) that overlap it on every thread: what it waited
/// on (D-220).
#[test]
fn measure_slow_commits_during_first_backup() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    let n = n();
    let rounds: usize = std::env::var("MEASURE_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5);
    let slow = Duration::from_millis(100);
    let base = std::env::temp_dir().join(format!("nex-db-measure-slow-{}", std::process::id()));
    let burst: usize = std::env::var("MEASURE_BURST")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let db = crate::Database::open(base.join("db")).unwrap();
    let body = "m".repeat(4096);
    let mut done = 0;
    let mut seed = |to: usize| {
        while done < to {
            let batch = (to - done).min(500);
            db.commit(|tx| {
                for i in done..done + batch {
                    let _ = tx.content().put(
                        Entity::new("page")
                            .field("body", body.as_str())
                            .path(format!("/page/{i}")),
                    )?;
                }
                Ok(())
            })
            .unwrap();
            done += batch;
        }
    };
    seed(n);
    println!("{n} pages of 4 KiB, {burst} more before each run; commits over {slow:?}:");
    let mut k = 0usize;
    let mut pages = n;
    let rates: Vec<u64> = std::env::var("MEASURE_DUMP_RATES")
        .unwrap_or_else(|_| "0,128".into())
        .split(',')
        .filter_map(|r| r.trim().parse().ok())
        .collect();
    let remove_live = std::env::var_os("MEASURE_REMOVE").is_some();
    // (a backup, its dump's rate in MiB/s (0 unpaced))
    let runs: Vec<(bool, u64)> = std::iter::once((false, 0))
        .chain(rates.iter().map(|&r| (true, r)))
        .collect();
    for round in 0..rounds {
        for &(backup, rate) in &runs {
            crate::backup::TEST_DUMP_RATE.store(rate << 20, Ordering::Relaxed);
            crate::backup::TEST_DUMP_BYTES.store(0, Ordering::Relaxed);
            pages += burst;
            seed(pages);
            let stop = AtomicBool::new(false);
            let zero = Instant::now();
            crate::trace::start();
            let (commits, took) = std::thread::scope(|scope| {
                let writer = std::thread::Builder::new()
                    .name("writer".into())
                    .spawn_scoped(scope, || {
                        let mut commits = Vec::new();
                        while !stop.load(Ordering::Acquire) {
                            let began = Instant::now();
                            let _ = db
                                .content()
                                .create(Entity::new("page").path(format!("/w/{k}")))
                                .unwrap();
                            commits.push((began, began.elapsed()));
                            k += 1;
                        }
                        commits
                    })
                    .unwrap();
                // A small synced write beside the database every 10 ms: a
                // slow one is the disk's, whatever the database does.
                let probe = std::thread::Builder::new()
                    .name("probe".into())
                    .spawn_scoped(scope, || {
                        use std::io::Write;
                        let mut file = std::fs::File::create(base.join("probe")).unwrap();
                        while !stop.load(Ordering::Acquire) {
                            {
                                span!("probe.write+sync");
                                file.write_all(&[0u8; 128]).unwrap();
                                file.sync_data().unwrap();
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                    })
                    .unwrap();
                std::thread::sleep(Duration::from_millis(100));
                let began = Instant::now();
                let dir = base.join(format!("bk-{round}"));
                let took = if backup {
                    let _ = db.backup(&dir).unwrap();
                    let took = began.elapsed();
                    std::thread::sleep(Duration::from_millis(1000));
                    if remove_live {
                        // Removing a backup as large as the database, with
                        // commits going on.
                        span!("measure.remove_backup");
                        let _ = std::fs::remove_dir_all(&dir);
                    }
                    took
                } else {
                    std::thread::sleep(Duration::from_secs(7));
                    began.elapsed()
                };
                stop.store(true, Ordering::Release);
                probe.join().unwrap();
                let commits = writer.join().unwrap();
                let _ = std::fs::remove_dir_all(&dir);
                (commits, took)
            });
            let spans = crate::trace::stop();
            let longest = commits.iter().map(|c| c.1).max().unwrap_or_default();
            let mut sorted: Vec<Duration> = commits.iter().map(|c| c.1).collect();
            sorted.sort();
            let p99 = sorted
                .get(sorted.len().saturating_sub(1) * 99 / 100)
                .copied()
                .unwrap_or_default();
            println!(
                "round {round} {}: {took:.2?}, {} commits, p99 {p99:.2?}, longest {longest:.2?}",
                match (backup, rate) {
                    (false, _) => "writer alone".to_owned(),
                    (true, 0) => "first backup, unpaced".to_owned(),
                    (true, r) => format!("first backup, dump at {r} MiB/s"),
                },
                commits.len()
            );
            if backup {
                let total = |name: &str| -> Duration {
                    spans
                        .iter()
                        .filter(|s| s.name == name)
                        .map(|s| s.ended - s.began)
                        .sum()
                };
                let mib = crate::backup::TEST_DUMP_BYTES.load(Ordering::Relaxed) as f64
                    / f64::from(1u32 << 20);
                println!(
                    "  dumps {mib:.0} MiB: written in {:.2?} (paced {:.2?}), synced in {:.2?}",
                    total("bk.dump.write"),
                    total("bk.dump.pace"),
                    total("bk.dump.sync")
                );
            }
            let at = |t: Instant| t.saturating_duration_since(zero).as_secs_f64() * 1000.0;
            for &(began, long) in commits.iter().filter(|c| c.1 >= slow) {
                let ended = began + long;
                println!("  commit {long:.2?} at {:.0} ms:", at(began));
                for s in spans.iter().filter(|s| {
                    s.began < ended
                        && s.ended > began
                        && s.ended - s.began >= Duration::from_millis(5)
                }) {
                    println!(
                        "    {:<20} {:<24} {:>9.2?}  {:.0}..{:.0} ms",
                        s.thread,
                        s.name,
                        s.ended - s.began,
                        at(s.began),
                        at(s.ended)
                    );
                }
            }
            if backup {
                let mut phases: Vec<_> = spans
                    .iter()
                    .filter(|s| {
                        s.name.starts_with("bk.")
                            || s.name.starts_with("measure.")
                            || s.name == "checkpoint"
                    })
                    .filter(|s| s.ended - s.began >= Duration::from_millis(20))
                    .collect();
                phases.sort_by_key(|s| s.began);
                for s in phases {
                    println!(
                        "    phase {:<20} {:>9.2?}  {:.0}..{:.0} ms",
                        s.name,
                        s.ended - s.began,
                        at(s.began),
                        at(s.ended)
                    );
                }
            }
        }
    }
    drop(db);
    let _ = std::fs::remove_dir_all(&base);
}

/// Commits and reads right after a burst of bulk writes, while the stores'
/// background compaction runs, at each compaction rate in
/// `MEASURE_COMPACTION_RATES` (MiB/s, 0: unpaced; default "0,16,32,64").
/// The database holds `MEASURE_N` pages of 4 KiB; each run reopens it with
/// the rate, writes `MEASURE_BURST` more pages (default 51,200: 200 MiB),
/// then for 10 s a writer commits, a reader resolves random paths, and a
/// probe writes and syncs 128 bytes to a file of its own every 10 ms, so a
/// wait of the disk shows on it too. `MEASURE_ROUNDS` rounds (default 3).
#[test]
fn measure_commits_after_bulk_writes() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    let env = |name: &str, default: usize| -> usize {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };
    let n = n();
    let rounds = env("MEASURE_ROUNDS", 3);
    let burst = env("MEASURE_BURST", 51_200);
    let rates: Vec<u64> = std::env::var("MEASURE_COMPACTION_RATES")
        .unwrap_or_else(|_| "0,16,32,64".into())
        .split(',')
        .filter_map(|r| r.trim().parse().ok())
        .collect();
    let base = std::env::temp_dir().join(format!("nex-db-measure-bulk-{}", std::process::id()));
    let body = "m".repeat(4096);
    let write = |db: &crate::Database, from: usize, to: usize| {
        let mut done = from;
        while done < to {
            let batch = (to - done).min(500);
            db.commit(|tx| {
                for i in done..done + batch {
                    let _ = tx.content().put(
                        Entity::new("page")
                            .field("body", body.as_str())
                            .path(format!("/page/{i}")),
                    )?;
                }
                Ok(())
            })
            .unwrap();
            done += batch;
        }
    };
    let quantiles = |mut v: Vec<Duration>| -> (Duration, Duration) {
        v.sort();
        let p99 = v
            .get(v.len().saturating_sub(1) * 99 / 100)
            .copied()
            .unwrap_or_default();
        (p99, v.last().copied().unwrap_or_default())
    };
    {
        let db = crate::Database::open(base.join("db")).unwrap();
        write(&db, 0, n);
    }
    println!("{n} pages of 4 KiB, then {burst} more before each run:");
    let mut pages = n;
    let mut k = 0usize;
    for round in 0..rounds {
        for &rate in &rates {
            crate::budget::TEST_COMPACTION_RATE.store(rate << 20, Ordering::Relaxed);
            let db = crate::Database::open(base.join("db")).unwrap();
            let began = Instant::now();
            write(&db, pages, pages + burst);
            let wrote = began.elapsed();
            pages += burst;
            let stop = AtomicBool::new(false);
            let (commits, reads, probes) = std::thread::scope(|scope| {
                let writer = scope.spawn(|| {
                    let mut commits = Vec::new();
                    while !stop.load(Ordering::Acquire) {
                        let began = Instant::now();
                        let _ = db
                            .content()
                            .create(Entity::new("page").path(format!("/w/{k}")))
                            .unwrap();
                        commits.push(began.elapsed());
                        k += 1;
                    }
                    commits
                });
                // Every read counts toward the longest; every 64th is kept
                // for the p99, so the samples stay small.
                let reader = scope.spawn(|| {
                    let mut reads = Vec::new();
                    let (mut total, mut longest) = (0usize, Duration::ZERO);
                    let mut x = 0x9e37_79b9_7f4a_7c15u64 ^ pages as u64;
                    while !stop.load(Ordering::Acquire) {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        let path = format!("/page/{}", x % pages as u64);
                        let began = Instant::now();
                        let found = db.content().resolve(crate::DEFAULT_SITE, &path).unwrap();
                        let took = began.elapsed();
                        assert!(found.is_some());
                        longest = longest.max(took);
                        if total % 64 == 0 {
                            reads.push(took);
                        }
                        total += 1;
                    }
                    reads.push(longest);
                    (reads, total)
                });
                let probe = scope.spawn(|| {
                    use std::io::Write;
                    let mut file = std::fs::File::create(base.join("probe")).unwrap();
                    let mut probes = Vec::new();
                    while !stop.load(Ordering::Acquire) {
                        let began = Instant::now();
                        file.write_all(&[0u8; 128]).unwrap();
                        file.sync_data().unwrap();
                        probes.push(began.elapsed());
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    probes
                });
                std::thread::sleep(Duration::from_secs(10));
                stop.store(true, Ordering::Release);
                (
                    writer.join().unwrap(),
                    reader.join().unwrap(),
                    probe.join().unwrap(),
                )
            });
            let (reads, read_count) = reads;
            let count = (commits.len(), read_count);
            let (c99, cmax) = quantiles(commits);
            let (r99, rmax) = quantiles(reads);
            let (p99, pmax) = quantiles(probes);
            let label = if rate == 0 {
                "unpaced".to_owned()
            } else {
                format!("{rate} MiB/s")
            };
            println!(
                "round {round} compaction {label}: burst written in {wrote:.2?}; \
                 {} commits, p99 {c99:.2?}, longest {cmax:.2?}; \
                 {} reads, p99 {r99:.2?}, longest {rmax:.2?}; \
                 probe p99 {p99:.2?}, longest {pmax:.2?}",
                count.0, count.1
            );
            drop(db);
        }
    }
    let _ = std::fs::remove_dir_all(&base);
}
