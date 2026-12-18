//! Power cuts on a real file system, with the checkpoint thread racing
//! commits.
//!
//! The database runs unchanged on an ext4 or XFS file system over a
//! `dm-log-writes` device, which records every write and flush that reaches
//! it. A commit is acknowledged once `commit` returns. The device is then
//! rebuilt as a power cut would have left it after each logged entry (and
//! with some of the writes still in its cache, and with torn writes), and
//! the database is opened on each such state. So cuts land part-way through
//! a checkpoint's flush, between a file's write and its rename, and at the
//! log trim, while other commits are in flight. On every state:
//!
//! - the database opens;
//! - every acknowledged commit is there, whole: its session validates and
//!   its page resolves and names the session's account, and every page the
//!   second writer committed resolves;
//! - a new commit after the open goes through.
//!
//! What the open and that commit write is cut again, once, and checked the
//! same way.
//!
//! Needs Linux, root (or passwordless `sudo`), the `dm-log-writes` module,
//! and a mount point it may use. Run by the CI job "Power cuts":
//!
//! ```text
//! OUTAGE_KERNEL_WORK=/tmp/nex-db-power OUTAGE_KERNEL_MNT=/mnt/nex-db-power \
//!   cargo test --release --test power_cut -- --ignored --test-threads=1 --nocapture
//! ```
//!
//! `OUTAGE_KERNEL_FS=xfs` selects XFS.

#![cfg(all(target_os = "linux", not(outage)))]

use std::{
    path::{Path, PathBuf},
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use nex_db::{Database, Entity, SessionSpec, Validation, Value};
use outage::{
    Acks, Budget, Outage,
    kernel::{FileSystem, Kernel},
};

const SITE: &str = "power.example";

/// Acknowledged commits per run.
const COMMITS: u64 = 24;

/// Log bytes between checkpoints: a few commits, so the checkpoint thread
/// runs many times while commits go on.
const CHECKPOINT_EVERY: u64 = 2048;

fn kernel(name: &str) -> Kernel {
    let var =
        |v: &str| PathBuf::from(std::env::var_os(v).unwrap_or_else(|| panic!("{v} is not set")));
    let fs = match std::env::var("OUTAGE_KERNEL_FS").as_deref() {
        Ok("xfs") => FileSystem::Xfs,
        _ => FileSystem::Ext4,
    };
    Kernel::new(
        var("OUTAGE_KERNEL_WORK").join(name),
        var("OUTAGE_KERNEL_MNT"),
    )
    .file_system(fs)
    .size(512 << 20)
    .log_size(2 << 30)
    .subsets(16)
}

fn io(e: nex_db::Error) -> std::io::Error {
    std::io::Error::other(e.to_string())
}

/// One acknowledged commit.
#[derive(Debug, Clone)]
enum Ack {
    /// A commit of the main thread: its number and its session's token.
    Profile { i: u64, token: String },
    /// A page the second writer committed.
    Note { n: u64 },
}

fn profile_path(i: u64) -> String {
    format!("/p/{i}")
}

fn note_path(n: u64) -> String {
    format!("/n/{n}")
}

/// Commits an account, a page naming it, and a session in one commit, from
/// this thread, while a second thread commits pages of its own and the
/// checkpoint thread checkpoints. Acknowledges each commit of either thread
/// once `commit` returns.
fn workload(root: &Path, acks: &mut Acks<Ack>) -> std::io::Result<()> {
    let db = Database::builder(root.join("db"))
        .checkpoint_every(CHECKPOINT_EVERY)
        .open()
        .map_err(io)?;
    let password = db.auth().hash_password("power cut password").map_err(io)?;
    let stop = AtomicBool::new(false);
    let acks = Mutex::new(acks);
    let ack = |a: Ack| acks.lock().unwrap_or_else(PoisonError::into_inner).push(a);
    std::thread::scope(|s| {
        let other = s.spawn(|| -> nex_db::Result<()> {
            let mut n = 0u64;
            while !stop.load(Ordering::Acquire) {
                db.commit(|tx| {
                    let rid = tx.content().create(
                        Entity::new("note")
                            .field("n", n.to_string())
                            .site(SITE)
                            .path(note_path(n)),
                    )?;
                    tx.content().publish(rid)
                })?;
                ack(Ack::Note { n });
                n += 1;
            }
            Ok(())
        });
        let main = (|| -> std::io::Result<()> {
            for i in 0..COMMITS {
                let token = db
                    .commit(|tx| {
                        let account = tx
                            .auth()
                            .create_account(&format!("p{i}@example.com"), &password)?;
                        let rid = tx.content().create(
                            Entity::new("profile")
                                .field("account", account)
                                .site(SITE)
                                .path(profile_path(i)),
                        )?;
                        let _ = tx.content().publish(rid)?;
                        tx.auth().issue_session(account, SessionSpec::web())
                    })
                    .map_err(io)?;
                ack(Ack::Profile {
                    i,
                    token: token.as_str().to_owned(),
                });
            }
            Ok(())
        })();
        stop.store(true, Ordering::Release);
        let other = other
            .join()
            .map_err(|_| std::io::Error::other("the second writer panicked"))?
            .map_err(io);
        main.and(other)
    })
}

fn check(root: &Path, acked: &[Ack]) -> Result<(), String> {
    let db = Database::open(root.join("db")).map_err(|e| {
        format!(
            "{} commits acknowledged; the database does not open: {e}",
            acked.len()
        )
    })?;
    for ack in acked {
        let (i, token) = match ack {
            Ack::Profile { i, token } => (*i, token),
            Ack::Note { n } => {
                let _ = db
                    .content()
                    .resolve(SITE, &note_path(*n))
                    .map_err(|e| format!("note {n}: resolve: {e}"))?
                    .ok_or_else(|| format!("note {n}: the acknowledged page is gone"))?;
                continue;
            }
        };
        let session = match db.auth().validate(token) {
            Ok(Validation::Valid(session)) => session,
            other => return Err(format!("commit {i}: the acknowledged session is {other:?}")),
        };
        let route = db
            .content()
            .resolve(SITE, &profile_path(i))
            .map_err(|e| format!("commit {i}: resolve: {e}"))?
            .ok_or_else(|| format!("commit {i}: the acknowledged page is gone"))?;
        let entry = db
            .content()
            .get(route.entity())
            .map_err(|e| format!("commit {i}: get: {e}"))?
            .ok_or_else(|| format!("commit {i}: the page's entity is gone"))?;
        if entry.field("account").and_then(Value::as_account) != Some(session.account()) {
            return Err(format!("commit {i}: the page and the session disagree"));
        }
    }
    // A path of its own each time: a crash during this check's own writes
    // may keep the page an earlier check of the same state committed.
    static CHECKS: AtomicU64 = AtomicU64::new(0);
    let after = format!("/after/{}", CHECKS.fetch_add(1, Ordering::Relaxed));
    db.commit(|tx| {
        let rid = tx
            .content()
            .create(Entity::new("note").site(SITE).path(after.as_str()))?;
        tx.content().publish(rid)
    })
    .map_err(|e| format!("a commit after the open: {e}"))?;
    Ok(())
}

#[test]
#[ignore = "needs root and dm-log-writes"]
fn test_every_power_cut_keeps_every_acknowledged_commit() {
    let report = Outage::new()
        .kernel(kernel("checkpoints"))
        .recovery(Budget::new(4, 400))
        .run(workload, check)
        .unwrap_or_else(|e| panic!("{e}"));
    eprintln!("power cuts: {report}");
    assert!(report.acknowledgements > COMMITS as usize, "{report}");
    assert!(report.states_checked >= COMMITS as usize, "{report}");
}
