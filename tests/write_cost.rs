//! Bytes a content save and publish write: to the commit log, and on Linux
//! to the disk (`write_bytes` in `/proc/self/io`, which leaves out the file
//! system's journal). A measurement, not a check; run it with
//!
//! ```text
//! cargo test --release --all-features --test write_cost -- --ignored --nocapture
//! ```
//!
//! `WRITE_COST_DIR` names the directory the databases go in (the system's
//! temporary directory when unset), so a run can pick the disk it measures.

#![cfg(feature = "content")]

use std::path::{Path, PathBuf};

use nex_db::{Database, Entity, Feature, Patch};

fn log_bytes(dir: &Path) -> u64 {
    std::fs::read_dir(dir.join("core").join("log"))
        .unwrap()
        .map(|entry| entry.unwrap().metadata().unwrap().len())
        .sum()
}

/// Bytes this process has had written to the disk; 0 off Linux.
fn disk_bytes() -> u64 {
    std::fs::read_to_string("/proc/self/io")
        .ok()
        .and_then(|io| {
            io.lines()
                .find_map(|line| line.strip_prefix("write_bytes: ")?.trim().parse().ok())
        })
        .unwrap_or(0)
}

/// `len` letters, a different run of them for each `seed`.
fn text(len: usize, seed: u64) -> String {
    let mut x = seed * 2 + 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            char::from(b'a' + (x % 26) as u8)
        })
        .collect()
}

fn fresh(name: &str) -> PathBuf {
    let base = std::env::var_os("WRITE_COST_DIR").map_or_else(std::env::temp_dir, PathBuf::from);
    let dir = base.join(format!("nex-db-write-cost-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// Log and disk bytes since `start`.
fn since(dir: &Path, start: (u64, u64)) -> (u64, u64) {
    (log_bytes(dir) - start.0, disk_bytes() - start.1)
}

fn now(dir: &Path) -> (u64, u64) {
    (log_bytes(dir), disk_bytes())
}

#[test]
#[ignore = "a measurement: run it by name"]
fn write_cost() {
    const SAVES: u64 = 200;
    const BIG: usize = 267 * 1024;
    for references in [false, true] {
        let dir = fresh(if references { "on" } else { "off" });
        let db = Database::open(&dir).unwrap();
        if references {
            db.enable(Feature::DraftReferences).unwrap();
        }
        let label = if references {
            "references on "
        } else {
            "references off"
        };

        let rid = db
            .content()
            .create(
                Entity::new("page")
                    .field("title", "Small")
                    .field("body", text(1200, 0))
                    .path("/small"),
            )
            .unwrap();
        let _ = db.content().publish(rid).unwrap();
        let start = now(&dir);
        let clock = std::time::Instant::now();
        for i in 0..SAVES {
            db.content()
                .save_draft(rid, Patch::new().set("body", text(1200, 1 + i)))
                .unwrap();
        }
        let ms = clock.elapsed().as_secs_f64() * 1000.0 / SAVES as f64;
        let (log, disk) = since(&dir, start);
        println!(
            "{label} 1.2 KB save:            log {:>7} B  disk {:>7} B  {ms:.2} ms",
            log / SAVES,
            disk / SAVES
        );
        let start = now(&dir);
        for i in 0..SAVES {
            db.content()
                .save_draft(rid, Patch::new().set("body", text(1200, 1000 + i)))
                .unwrap();
            let _ = db.content().publish(rid).unwrap();
        }
        let (log, disk) = since(&dir, start);
        println!(
            "{label} 1.2 KB save, publish:   log {:>7} B  disk {:>7} B",
            log / SAVES,
            disk / SAVES
        );

        let rid = db
            .content()
            .create(
                Entity::new("page")
                    .field("body", text(BIG, 2000))
                    .path("/big"),
            )
            .unwrap();
        let _ = db.content().publish(rid).unwrap();
        let start = now(&dir);
        db.content()
            .save_draft(rid, Patch::new().set("body", text(BIG, 2001)))
            .unwrap();
        let (log, disk) = since(&dir, start);
        println!("{label} 267 KB save:            log {log:>7} B  disk {disk:>7} B");
        let start = now(&dir);
        let _ = db.content().publish(rid).unwrap();
        let (log, disk) = since(&dir, start);
        println!("{label} 267 KB publish:         log {log:>7} B  disk {disk:>7} B");
        let start = now(&dir);
        db.commit(|tx| {
            tx.content()
                .save_draft(rid, Patch::new().set("body", text(BIG, 2002)))?;
            tx.content().publish(rid)
        })
        .unwrap();
        let (log, disk) = since(&dir, start);
        println!("{label} 267 KB save+publish, one commit: log {log:>7} B  disk {disk:>7} B");
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
