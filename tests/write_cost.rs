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
//!
//! `write_cost_large_values` counts every byte the process passes to write
//! calls over many large saves, flushes and compactions included: `wchar`
//! on Linux (and `write_bytes`, what reaches the disk), the process's write
//! transfer count (through PowerShell) on Windows. Mark files bound the
//! measured rounds, so a trace of the write calls (`strace -f -y`) can split
//! the bytes by file.

#![cfg(feature = "content")]

use std::path::{Path, PathBuf};

use nex_db::{Database, Entity, Feature, FieldType, Patch, Revisions, Type};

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

/// A field of `/proc/self/io`; 0 off Linux.
fn proc_io(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/io")
        .ok()
        .and_then(|io| {
            io.lines()
                .find_map(|line| line.strip_prefix(field)?.trim().parse().ok())
        })
        .unwrap_or(0)
}

/// Bytes this process has passed to write calls: `wchar` on Linux, the
/// write transfer count on Windows (the same measure); 0 elsewhere.
fn process_writes() -> u64 {
    if cfg!(windows) {
        let filter = format!("ProcessId={}", std::process::id());
        let out = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                &format!("(Get-CimInstance Win32_Process -Filter '{filter}').WriteTransferCount"),
            ])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse()
            .unwrap_or(0)
    } else {
        proc_io("wchar:")
    }
}

/// Every byte written per 267 KB save and publish in one commit, over
/// [`ROUNDS`] of them spread over [`PAGES`] pages, and the close that
/// flushes what is left: the log, the store's flushes and its compactions.
/// An 8 MiB memory budget, so the store flushes and compacts as a busy
/// one does. With draft references and `Keep(2)` throughout; value files
/// off, then on.
#[test]
#[ignore = "a measurement: run it by name"]
fn write_cost_large_values() {
    const ROUNDS: u64 = 240;
    const PAGES: u64 = 24;
    const BIG: usize = 267 * 1024;
    for value_files in [false, true] {
        let dir = fresh(if value_files { "vf-on" } else { "vf-off" });
        let label = if value_files {
            "value files on "
        } else {
            "value files off"
        };
        {
            let db = Database::open(&dir).unwrap();
            db.enable(Feature::DraftReferences).unwrap();
            db.enable(Feature::RevisionPolicy).unwrap();
            if value_files {
                let _ = db.enable_value_files(dir.with_extension("backup")).unwrap();
            }
        }
        let db = Database::builder(&dir)
            .memory_budget(8 * 1024 * 1024)
            .open()
            .unwrap();
        db.content()
            .define(
                Type::new("page")
                    .field("title", FieldType::Text)
                    .field("body", FieldType::Text)
                    .revisions(Revisions::Keep(2)),
            )
            .unwrap();
        let rids: Vec<_> = (0..PAGES)
            .map(|n| {
                let rid = db
                    .content()
                    .create(
                        Entity::new("page")
                            .field("body", text(BIG, 5000 + n))
                            .path(format!("/big{n}")),
                    )
                    .unwrap();
                let _ = db.content().publish(rid).unwrap();
                rid
            })
            .collect();
        // The log is truncated at each checkpoint, so only the process's
        // own count covers it. The two mark files bound the measured rounds
        // for a trace of the write calls (`strace -y`), which can then split
        // the bytes by file.
        std::fs::write(dir.with_extension("mark-start"), b"m").unwrap();
        let start = process_writes();
        let disk_start = disk_bytes();
        for i in 0..ROUNDS {
            let rid = rids[usize::try_from(i % PAGES).unwrap()];
            db.commit(|tx| {
                tx.content()
                    .save_draft(rid, Patch::new().set("body", text(BIG, 9000 + i)))?;
                tx.content().publish(rid)
            })
            .unwrap();
        }
        drop(db);
        let all = process_writes() - start;
        let disk = disk_bytes() - disk_start;
        std::fs::write(dir.with_extension("mark-end"), b"m").unwrap();
        println!(
            "{label} 267 KB save+publish x{ROUNDS} over {PAGES} pages, then close: {:>9} B written per round",
            all / ROUNDS
        );
        if disk > 0 {
            println!(
                "{label}   to the disk (write_bytes, page-granular): {:>9} B per round",
                disk / ROUNDS
            );
        }
        let _ = std::fs::remove_file(dir.with_extension("mark-start"));
        let _ = std::fs::remove_file(dir.with_extension("mark-end"));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(dir.with_extension("backup"));
    }
}
