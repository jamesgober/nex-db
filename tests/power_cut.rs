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
//!   its page resolves and names the session's account;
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
//!
//! Built with `--cfg outage`, one more test holds every commit for 150 ms
//! after it is numbered and before it is durable (the hold point
//! `nex.commit.slow`), so checkpoints start while commits are numbered but
//! not yet applied: the window a checkpoint that took in more than was
//! durable would lose a commit in. Run by the CI job "Power cuts" too:
//!
//! ```text
//! RUSTFLAGS="--cfg outage" OUTAGE_KERNEL_WORK=... OUTAGE_KERNEL_MNT=... \
//!   cargo test --release --test power_cut -- --ignored --test-threads=1 --nocapture held
//! ```

#![cfg(target_os = "linux")]

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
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

/// The checkpoint size of [`backup_workload`]: more log than that
/// workload writes, so no checkpoint drops a backup directory's last record.
const BACKUP_CHECKPOINT_EVERY: u64 = 64 << 20;

/// How many commits the second writer of [`backup_workload`] makes at most.
const SECOND_WRITER_COMMITS: u64 = 400;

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

/// One acknowledged commit: its number and its session's token.
#[derive(Debug, Clone)]
struct Ack {
    i: u64,
    token: String,
}

fn profile_path(i: u64) -> String {
    format!("/p/{i}")
}

/// Commits an account, a page naming it, and a session in one commit, from
/// this thread, while a second thread commits pages of its own and the
/// checkpoint thread checkpoints. Acknowledges each commit of this thread
/// once `commit` returns.
fn workload(root: &Path, acks: &mut Acks<Ack>) -> std::io::Result<()> {
    let db = Arc::new(
        Database::builder(root.join("db"))
            .checkpoint_every(CHECKPOINT_EVERY)
            .open()
            .map_err(io)?,
    );
    let password = db.auth().hash_password("power cut password").map_err(io)?;
    let stop = Arc::new(AtomicBool::new(false));
    let other = {
        let (db, stop) = (Arc::clone(&db), Arc::clone(&stop));
        std::thread::spawn(move || -> nex_db::Result<()> {
            let mut n = 0u64;
            while !stop.load(Ordering::Acquire) {
                db.commit(|tx| {
                    let rid = tx.content().create(
                        Entity::new("note")
                            .field("n", n.to_string())
                            .site(SITE)
                            .path(format!("/n/{n}")),
                    )?;
                    tx.content().publish(rid)
                })?;
                n += 1;
            }
            Ok(())
        })
    };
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
        acks.push(Ack {
            i,
            token: token.as_str().to_owned(),
        });
    }
    stop.store(true, Ordering::Release);
    other
        .join()
        .map_err(|_| std::io::Error::other("the second writer panicked"))?
        .map_err(io)?;
    Ok(())
}

fn check(root: &Path, acked: &[Ack]) -> Result<(), String> {
    let db = Database::open(root.join("db")).map_err(|e| {
        format!(
            "{} commits acknowledged; the database does not open: {e}",
            acked.len()
        )
    })?;
    holds(&db, acked)?;
    commit_after(&db)
}

/// Every acknowledged commit is in `db`, whole.
fn holds<'a>(db: &Database, acked: impl IntoIterator<Item = &'a Ack>) -> Result<(), String> {
    for ack in acked {
        let i = ack.i;
        let session = match db.auth().validate(&ack.token) {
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
    Ok(())
}

/// A new commit goes through.
fn commit_after(db: &Database) -> Result<(), String> {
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
    assert_eq!(report.acknowledgements, COMMITS as usize, "{report}");
    assert!(report.states_checked >= COMMITS as usize, "{report}");
}

/// As [`test_every_power_cut_keeps_every_acknowledged_commit`], with every
/// commit, of both writers, held for 150 ms after it is numbered and before
/// it is durable, so the checkpoint thread starts checkpoints while commits
/// are numbered but not yet applied. A checkpoint that took in a commit
/// not yet durable loses it once the power is cut after its
/// acknowledgement (the planted `checkpoint_not_durable`).
#[cfg(outage)]
#[test]
#[ignore = "needs root and dm-log-writes"]
fn test_every_power_cut_with_checkpoints_racing_held_commits_keeps_every_acknowledged_commit() {
    use outage::failpoint::{Action, When};
    let mut scope = outage::failpoint::global_scope();
    let _ = scope.arm(
        "nex.commit.slow",
        When::Always,
        Action::Error(std::io::ErrorKind::Other),
    );
    let report = Outage::new()
        .kernel(kernel("held"))
        .recovery(Budget::new(4, 400))
        .run(workload, check)
        .unwrap_or_else(|e| panic!("{e}"));
    eprintln!("power cuts, commits held: {report}");
    assert_eq!(report.acknowledgements, COMMITS as usize, "{report}");
    assert!(report.states_checked >= COMMITS as usize, "{report}");
    assert!(
        scope.hits("nex.commit.slow") >= COMMITS,
        "the hold point was not reached: {} hits",
        scope.hits("nex.commit.slow")
    );
}

/// One acknowledgement of the backup workload.
#[derive(Debug, Clone)]
enum Step {
    /// A commit as in [`workload`].
    Commit(Ack),
    /// A backup into the directory returned, holding the commits
    /// acknowledged before it.
    Backup { dir: &'static str, commits: usize },
}

/// One acknowledged commit as in [`workload`].
fn commit_one(db: &Database, password: &nex_db::HashedPassword, i: u64) -> nex_db::Result<Ack> {
    let token = db.commit(|tx| {
        let account = tx
            .auth()
            .create_account(&format!("p{i}@example.com"), password)?;
        let rid = tx.content().create(
            Entity::new("profile")
                .field("account", account)
                .site(SITE)
                .path(profile_path(i)),
        )?;
        let _ = tx.content().publish(rid)?;
        tx.auth().issue_session(account, SessionSpec::web())
    })?;
    Ok(Ack {
        i,
        token: token.as_str().to_owned(),
    })
}

/// Commits as in [`workload`] with a second writer, and backups between
/// them: a first backup into `b1`, a later one into it, and a first backup
/// into `b2`. Acknowledges each commit, and each backup once it returns.
///
/// The log is checkpointed only past [`BACKUP_CHECKPOINT_EVERY`], so the
/// later backup into `b1` still finds that directory's last record in the
/// log; a checkpoint during a backup is tested in the library's unit tests.
/// The second writer stops after [`SECOND_WRITER_COMMITS`] commits to keep
/// the recorded run short, and is stopped and joined whatever the steps
/// return, so no open file is left on the file system under test.
fn backup_workload(root: &Path, acks: &mut Acks<Step>) -> std::io::Result<()> {
    let db = Arc::new(
        Database::builder(root.join("db"))
            .checkpoint_every(BACKUP_CHECKPOINT_EVERY)
            .open()
            .map_err(io)?,
    );
    let stop = Arc::new(AtomicBool::new(false));
    let other = {
        let (db, stop) = (Arc::clone(&db), Arc::clone(&stop));
        std::thread::spawn(move || -> nex_db::Result<()> {
            let mut n = 0u64;
            while n < SECOND_WRITER_COMMITS && !stop.load(Ordering::Acquire) {
                db.commit(|tx| {
                    let rid = tx.content().create(
                        Entity::new("note")
                            .field("n", n.to_string())
                            .site(SITE)
                            .path(format!("/n/{n}")),
                    )?;
                    tx.content().publish(rid)
                })?;
                n += 1;
            }
            Ok(())
        })
    };
    let steps = backup_steps(&db, root, acks);
    stop.store(true, Ordering::Release);
    let joined = other
        .join()
        .map_err(|_| std::io::Error::other("the second writer panicked"))
        .and_then(|done| {
            done.map_err(|e| std::io::Error::other(format!("the second writer: {e}")))
        });
    drop(db);
    steps.and(joined)
}

/// The commits and backups of [`backup_workload`], each acknowledged.
fn backup_steps(db: &Database, root: &Path, acks: &mut Acks<Step>) -> std::io::Result<()> {
    let password = db.auth().hash_password("power cut password").map_err(io)?;
    let mut commits = 0;
    for (dir, after) in [("b1", 4), ("b1", 3), ("b2", 3), ("", 2)] {
        for _ in 0..after {
            let ack = commit_one(db, &password, commits as u64)
                .map_err(|e| std::io::Error::other(format!("commit {commits}: {e}")))?;
            acks.push(Step::Commit(ack));
            commits += 1;
        }
        if !dir.is_empty() {
            let _ = db.backup(root.join(dir)).map_err(|e| {
                std::io::Error::other(format!("backup into {dir} after {commits} commits: {e}"))
            })?;
            acks.push(Step::Backup { dir, commits });
        }
    }
    Ok(())
}

/// The database opens with every acknowledged commit, and each backup
/// directory restores every commit its last acknowledged backup holds: a
/// cut during a backup leaves the one before it as it was.
fn backup_check(root: &Path, acked: &[Step]) -> Result<(), String> {
    let commits: Vec<Ack> = acked
        .iter()
        .filter_map(|s| match s {
            Step::Commit(ack) => Some(ack.clone()),
            Step::Backup { .. } => None,
        })
        .collect();
    let db = Database::open(root.join("db")).map_err(|e| {
        format!(
            "{} commits acknowledged; the database does not open: {e}",
            commits.len()
        )
    })?;
    holds(&db, &commits)?;
    commit_after(&db)?;
    drop(db);
    static RESTORES: AtomicU64 = AtomicU64::new(0);
    for dir in ["b1", "b2"] {
        let last = acked.iter().rev().find_map(|s| match s {
            Step::Backup { dir: d, commits } if *d == dir => Some(*commits),
            _ => None,
        });
        let Some(held) = last else { continue };
        let into = root.join(format!(
            "restored-{}",
            RESTORES.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = nex_db::restore(root.join(dir), &into, nex_db::RestorePoint::Latest)
            .map_err(|e| format!("backup {dir} ({held} commits): does not restore: {e}"))?;
        let restored = Database::open(&into)
            .map_err(|e| format!("backup {dir} ({held} commits): does not open: {e}"))?;
        holds(&restored, &commits[..held]).map_err(|e| format!("backup {dir}: {e}"))?;
        drop(restored);
        std::fs::remove_dir_all(&into).map_err(|e| format!("{e}"))?;
    }
    Ok(())
}

#[test]
#[ignore = "needs root and dm-log-writes"]
fn test_every_power_cut_during_backups_keeps_the_database_and_the_last_backup() {
    let report = Outage::new()
        .kernel(kernel("backups"))
        .recovery(Budget::new(2, 600))
        .run(backup_workload, backup_check)
        .unwrap_or_else(|e| panic!("{e}"));
    eprintln!("power cuts during backups: {report}");
    assert_eq!(report.acknowledgements, 15, "{report}");
    assert!(report.states_checked >= 15, "{report}");
}
