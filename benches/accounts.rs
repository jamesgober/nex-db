//! Benchmarks for opening a database by its account count, writing an
//! account, and backing up and restoring.
//!
//! ```text
//! cargo bench --bench accounts
//! ```
//!
//! - `auth/open/<n>`: closing and opening a database holding `n` accounts
//!   (1,000 and 100,000), each with its identifier. The open reads every
//!   row of the account store once to check it.
//! - `auth/create_account_durable`: one account made in its own commit,
//!   its password hashed beforehand, in a database of 1,000 accounts.
//! - `auth/change_cold_durable`: one existing account's password changed
//!   in its own commit, in a database of 100,000 accounts opened with the
//!   smallest memory budget (4 MiB), so the store is larger than its
//!   cache; the accounts are taken in a scattered order. Prints the p50
//!   and p99 of the commits it timed.
//! - `backup/first_1000`: a first backup of a database of 1,000 accounts
//!   and 1,000 pages into a new directory.
//! - `backup/restore_1000`: restoring that backup into a new directory and
//!   opening it once.

use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use criterion::{Criterion, criterion_group, criterion_main};
use nex_db::{Database, Entity};

fn unique() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

fn temp(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "nex-db-bench-accounts-{name}-{}-{}",
        std::process::id(),
        unique()
    ))
}

/// Make `n` accounts in `db`, 100 to a commit.
fn accounts(db: &Database, name: &str, n: usize) {
    let password = db.auth().hash_password("bench password").unwrap();
    let ids: Vec<usize> = (0..n).collect();
    for chunk in ids.chunks(100) {
        db.commit(|tx| {
            for i in chunk {
                let _ = tx
                    .auth()
                    .create_account(&format!("{name}{i}@example.com"), &password)?;
            }
            Ok(())
        })
        .unwrap();
    }
}

fn pages(db: &Database, n: usize) {
    let ids: Vec<usize> = (0..n).collect();
    for chunk in ids.chunks(100) {
        db.commit(|tx| {
            for i in chunk {
                let rid = tx.content().create(
                    Entity::new("page")
                        .field("title", "a page")
                        .path(format!("/p/{i}")),
                )?;
                tx.content().publish(rid)?;
            }
            Ok(())
        })
        .unwrap();
    }
}

fn open_by_accounts(c: &mut Criterion) {
    let mut group = c.benchmark_group("auth/open");
    let _ = group.sample_size(10);
    for n in [1_000, 100_000] {
        let dir = temp(&format!("open-{n}"));
        {
            let db = Database::open(&dir).unwrap();
            accounts(&db, "open", n);
            db.compact().unwrap();
        }
        let _ = group.bench_function(format!("{n}"), |b| {
            b.iter(|| drop(Database::open(&dir).unwrap()));
        });
        let _ = std::fs::remove_dir_all(&dir);
    }
    group.finish();
}

fn create_account(c: &mut Criterion) {
    let dir = temp("create");
    let db = Database::open(&dir).unwrap();
    accounts(&db, "seed", 1_000);
    let password = db.auth().hash_password("bench password").unwrap();
    let mut i = 0u64;
    let _ = c.bench_function("auth/create_account_durable", |b| {
        b.iter(|| {
            i += 1;
            db.auth()
                .create_account(&format!("new{i}@example.com"), &password)
                .unwrap()
        });
    });
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

fn change_cold(c: &mut Criterion) {
    let dir = temp("cold");
    let ids = {
        let db = Database::open(&dir).unwrap();
        let password = db.auth().hash_password("bench password").unwrap();
        let mut ids = Vec::with_capacity(100_000);
        for chunk in 0..1_000 {
            db.commit(|tx| {
                for i in 0..100 {
                    ids.push(
                        tx.auth()
                            .create_account(&format!("cold{chunk}-{i}@example.com"), &password)?,
                    );
                }
                Ok(())
            })
            .unwrap();
        }
        db.compact().unwrap();
        ids
    };
    let db = Database::builder(&dir)
        .memory_budget(4 << 20)
        .open()
        .unwrap();
    let other = db.auth().hash_password("another password").unwrap();
    let mut next = 0usize;
    let mut times = Vec::new();
    let _ = c.bench_function("auth/change_cold_durable", |b| {
        b.iter_custom(|iters| {
            let mut total = std::time::Duration::ZERO;
            for _ in 0..iters {
                // A stride prime to the count: every account once, scattered.
                next = (next + 7_919) % ids.len();
                let started = std::time::Instant::now();
                db.auth().set_password(ids[next], &other).unwrap();
                let took = started.elapsed();
                total += took;
                times.push(took);
            }
            total
        });
    });
    times.sort();
    if !times.is_empty() {
        println!(
            "auth/change_cold_durable: p50 {:?}, p99 {:?}, {} commits",
            times[times.len() / 2],
            times[times.len() * 99 / 100],
            times.len()
        );
    }
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

fn backup_and_restore(c: &mut Criterion) {
    let root = temp("backup");
    let db = Database::open(root.join("db")).unwrap();
    accounts(&db, "backup", 1_000);
    pages(&db, 1_000);
    let mut group = c.benchmark_group("backup");
    let _ = group.sample_size(10);
    let _ = group.bench_function("first_1000", |b| {
        b.iter_custom(|iters| {
            timed(
                iters,
                |to| {
                    let _ = db.backup(to).unwrap();
                },
                &root,
            )
        });
    });
    let backup = root.join("kept");
    let _ = db.backup(&backup).unwrap();
    drop(db);
    let _ = group.bench_function("restore_1000", |b| {
        b.iter_custom(|iters| {
            timed(
                iters,
                |into| {
                    let _ = nex_db::restore(&backup, into, nex_db::RestorePoint::Latest).unwrap();
                    drop(Database::open(into).unwrap());
                },
                &root,
            )
        });
    });
    group.finish();
    let _ = std::fs::remove_dir_all(&root);
}

/// Run `f` on a new directory under `root` `iters` times; only `f` is
/// timed, the directory's removal is not.
fn timed(iters: u64, mut f: impl FnMut(&Path), root: &Path) -> std::time::Duration {
    let mut total = std::time::Duration::ZERO;
    for _ in 0..iters {
        let dir = root.join(format!("t{}", unique()));
        let started = std::time::Instant::now();
        f(&dir);
        total += started.elapsed();
        let _ = std::fs::remove_dir_all(&dir);
    }
    total
}

criterion_group!(
    benches,
    open_by_accounts,
    create_account,
    change_cold,
    backup_and_restore
);
criterion_main!(benches);
