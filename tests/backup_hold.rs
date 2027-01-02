//! The first backup's hold on writes stays flat as the database grows.
//!
//! This test has a binary of its own, and so runs by itself: cargo runs one
//! test binary at a time. Among the other backup tests, which copy and sync
//! their own databases on the same disk at the same moment, the hold
//! measured what they did to the disk. On a macOS Intel runner it was 26 ms
//! at 1x and 232 ms at 10x, twice. The same test alone there, ten rounds
//! over two versions, held 13 to 23 ms at 1x and 12 to 34 ms at 10x, with
//! no step of the hold growing with size. The limit and the sizes are the
//! same as when it ran among them.
//!
//! Alone, it still failed now and then, and each time the disk or the
//! checkpoint the seeding had set off was the cause, not the backup. On a
//! Linux runner the hold at 10x was 355 ms, 354 ms of it the freeze step:
//! the backup waited there for that checkpoint to end, while commits went
//! on. On a macOS Intel runner it was 240 ms at 10x, spread over steps that
//! each read or sync a few small files (81, 41, and 95 ms), against 21 ms
//! at 1x: the disk was busy with the store merges and the checkpoint that
//! the 43 MiB of seeding set off. Each backup is now taken after `compact`,
//! which finishes both, so the hold measured is the backup's own.
//!
//! The figures are printed on every run, with the hold split by step
//! (`BackupInfo::held_steps`, 0.9.54).
//!
//! The comparison leaves out the wait for a commit in flight
//! (`HoldSteps::in_flight`, 0.9.57): writes wait for that commit's sync
//! with no backup running. On an Ubuntu runner one such sync took about
//! 190 ms and made the whole hold at 10x 185 ms, its copy 0 ms. It
//! compares only the steps a larger store could stretch: the base, the
//! freeze, the log tail, and a copy. The checks, the log's sync, and the
//! key copies do not grow with size and wait on the disk; at 1x they
//! varied from 4 to 100 ms between rounds on one machine.

use std::path::{Path, PathBuf};

use nex_db::{Database, Entity, RestorePoint};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-backup-hold-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )))
    }

    fn at(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn resolves(db: &Database, path: &str) -> bool {
    db.content()
        .resolve(nex_db::DEFAULT_SITE, path)
        .unwrap()
        .is_some()
}

fn open(dir: &Path) -> Database {
    Database::open(dir).unwrap()
}

/// Seed `db` with `pages` published pages of 16 KiB each.
fn seed_pages(db: &Database, from: usize, pages: usize) {
    let body = "s".repeat(16 * 1024);
    for chunk in (from..from + pages).step_by(100) {
        let to = (chunk + 100).min(from + pages);
        db.commit(|tx| {
            for i in chunk..to {
                let _ = tx.content().put(
                    Entity::new("page")
                        .field("body", body.as_str())
                        .path(format!("/seed/{i}")),
                )?;
            }
            Ok(())
        })
        .unwrap();
    }
}

/// A first backup of `db` into `to` while a writer creates pages: how
/// long the backup took, how long it says writes waited, and the longest
/// wait of a commit made while it ran.
fn first_backup_under_writes(
    db: &Database,
    to: &Path,
) -> (
    std::time::Duration,
    std::time::Duration,
    std::time::Duration,
    nex_db::Position,
    nex_db::HoldSteps,
) {
    use std::{
        sync::atomic::{AtomicBool, Ordering},
        time::{Duration, Instant},
    };
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            let mut waits = Vec::new();
            let mut n = 0;
            while !stop.load(Ordering::Acquire) {
                let started = Instant::now();
                let _ = db
                    .content()
                    .create(Entity::new("page").path(format!("/during/{n}")))
                    .unwrap();
                waits.push((started, started.elapsed()));
                n += 1;
            }
            waits
        });
        std::thread::sleep(Duration::from_millis(100));
        let from = Instant::now();
        let info = db.backup(to).unwrap();
        let until = Instant::now();
        std::thread::sleep(Duration::from_millis(100));
        stop.store(true, Ordering::Release);
        let waits = writer.join().unwrap();
        assert!(!info.incremental());
        let during = waits
            .iter()
            .filter(|(s, w)| *s <= until && *s + *w >= from)
            .map(|(_, w)| *w)
            .max()
            .unwrap_or_default();
        (
            until - from,
            info.held(),
            during,
            info.position(),
            info.held_steps(),
        )
    })
}

/// The first backup holds writes only for a moment at its base and while
/// it adds the last log records, not while it copies the stores: the hold
/// stays flat when the database grows tenfold.
fn test_a_first_backup_holds_writes_the_same_at_ten_times_the_size() {
    let t = TempDir::new("flat");
    let db = open(&t.at("live"));
    seed_pages(&db, 0, 300);
    db.compact().unwrap();
    let (took_1, held_1, during_1, at_1, steps_1) = first_backup_under_writes(&db, &t.at("one"));
    seed_pages(&db, 300, 2700);
    db.compact().unwrap();
    let (took_10, held_10, during_10, at_10, steps_10) =
        first_backup_under_writes(&db, &t.at("ten"));
    println!(
        "first backup at 1x (4.8 MiB of pages): took {took_1:?}, held {held_1:?}, longest \
         commit wait {during_1:?}; at 10x: took {took_10:?}, held {held_10:?}, longest commit \
         wait {during_10:?}"
    );
    for (size, steps) in [("1x", steps_1), ("10x", steps_10)] {
        println!(
            "held at {size}: base {:?}, freeze {:?} (in flight {:?}), checks {:?}, log tail \
             {:?}, sync {:?}, keys {:?}, copy {:?}",
            steps.base(),
            steps.freeze(),
            steps.in_flight(),
            steps.checks(),
            steps.log_tail(),
            steps.sync(),
            steps.keys(),
            steps.copy()
        );
    }
    for (steps, held) in [(steps_1, held_1), (steps_10, held_10)] {
        let sum = steps.base()
            + steps.freeze()
            + steps.checks()
            + steps.log_tail()
            + steps.sync()
            + steps.keys()
            + steps.copy();
        assert!(sum <= held, "{steps:?} {held:?}");
        assert!(
            steps.in_flight() <= steps.base() + steps.freeze(),
            "{steps:?}"
        );
        assert_eq!(steps.copy(), std::time::Duration::ZERO, "{steps:?}");
    }
    // The steps a larger store could stretch (the base, the freeze, the
    // log tail, a copy), the wait for a commit in flight left out. The
    // checks, the log's sync, and the key copies do not grow with the
    // store and wait on the disk: across rounds on one machine they took
    // 4 to 100 ms at 1x, which lifted a limit scaled from the whole hold
    // above a planted 190 ms hold.
    let own = |steps: nex_db::HoldSteps| {
        (steps.base() + steps.freeze() + steps.log_tail() + steps.copy())
            .saturating_sub(steps.in_flight())
    };
    let (own_1, own_10) = (own(steps_1), own(steps_10));
    let slack = std::time::Duration::from_millis(100);
    assert!(
        own_10 <= own_1 * 3 + slack,
        "{own_1:?} {own_10:?} (held {held_1:?} {held_10:?})"
    );
    assert!(held_10 < took_10 / 2, "{held_10:?} {took_10:?}");
    // No commit waits for the copy: with writes held for the whole copy
    // the longest wait is close to the copy's whole time.
    assert!(during_10 < took_10 / 2, "{during_10:?} {took_10:?}");
    drop(db);
    for (dir, pages, at) in [("one", 300, at_1), ("ten", 3000, at_10)] {
        let restored = t.at(&format!("restored-{dir}"));
        // The backup holds every commit up to the one it names, those
        // made while it added the last log records included.
        assert_eq!(
            nex_db::restore(t.at(dir), &restored, RestorePoint::Latest).unwrap(),
            at,
            "{dir}"
        );
        let db = open(&restored);
        assert!(resolves(&db, "/seed/0") && resolves(&db, &format!("/seed/{}", pages - 1)));
    }
}

const NAME: &str = "test_a_first_backup_holds_writes_the_same_at_ten_times_the_size";

/// `cargo test -- name` runs this test when `name` is part of its name, and
/// `--skip name` leaves it out, as libtest does.
fn main() {
    let mut filters: Vec<String> = Vec::new();
    let mut skips: Vec<String> = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--skip" {
            skips.extend(args.next());
        } else if !arg.starts_with('-') {
            filters.push(arg);
        }
    }
    let chosen = filters.is_empty() || filters.iter().any(|f| NAME.contains(f.as_str()));
    if !chosen || skips.iter().any(|s| NAME.contains(s.as_str())) {
        println!("backup_hold: 0 run, 1 left out");
        return;
    }
    test_a_first_backup_holds_writes_the_same_at_ten_times_the_size();
    println!("backup_hold: 1 passed");
}
