//! Kill test: a child process commits in a loop and is killed at a random
//! point; the database is then reopened and checked against every commit the
//! child acknowledged.
//!
//! Each iteration the child opens the database, hashes one password, then
//! runs four writers on four threads. Each writer repeats one commit (an
//! account with a role and a standing, a profile page, and a session) on
//! its own numbers and prints
//! `ACK <writer> <i> <token>` after `commit` returns. Every fourth commit is
//! followed by a revocation commit and `REVOKED <writer> <i>`. Several
//! writers keep commits numbered but not yet applied while a checkpoint
//! starts, which one writer rarely does: against a checkpoint planted to
//! take in such a commit, four writers caught it in 15 of 15 CI runs
//! measured, two in four of six, one in five of nine (`dev/PLAN.md` D-211). The parent kills the child (`SIGKILL` /
//! `TerminateProcess`), sometimes while it is still opening the database,
//! then reopens and checks, for each writer:
//!
//! - the database opens;
//! - every acknowledged commit is there, whole: the session validates (or is
//!   revoked, when the revocation was acknowledged), the profile resolves and
//!   names the session's account, and the account has its role and standing;
//! - the commit in flight is either whole or absent: its profile exists
//!   exactly when its identifier is taken, and then its account has its role
//!   and standing;
//! - nothing past it exists.
//!
//! The iteration count comes from `NEX_KILL_ITERATIONS` (default 25), the
//! number of writers from `NEX_KILL_WRITERS` (default 4). The 0.1.0 exit
//! criterion is 10,000 iterations:
//!
//! ```text
//! NEX_KILL_ITERATIONS=10000 cargo test --release --test kill -- --nocapture
//! ```
//!
//! The test prints its progress every 500 iterations. `NEX_KILL_BUDGET_SECS`
//! stops it after that many seconds, at the end of an iteration: it then
//! runs the last full check, says how many iterations it ran, and passes, so
//! a run that must finish them all checks the final line.

use std::{
    collections::HashMap,
    env,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use nex_db::{
    AccountId, Database, Entity, Error, HashedPassword, Role, RoleId, SessionSpec, Standing,
    Validation, Value,
};

const SITE: &str = "kill.example";

fn identifier(writer: usize, i: u64) -> String {
    format!("k{writer}-{i}@example.com")
}

fn profile_path(writer: usize, i: u64) -> String {
    format!("/k/{writer}/{i}")
}

/// One line to the parent, written whole and flushed.
fn say(line: &str) {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}").unwrap();
    out.flush().unwrap();
}

/// The role every account gets in the commit that creates it.
const ROLE: &str = "member";

fn role(db: &Database) -> RoleId {
    db.auth().role_named(ROLE).unwrap()
}

/// The account has what its creating commit gave it.
fn check_account(db: &Database, account: AccountId, at: &str) {
    let found = db
        .auth()
        .account(account)
        .unwrap()
        .unwrap_or_else(|| panic!("{at}: account {account:?} missing"));
    assert_eq!(found.roles(), [role(db)], "{at}: roles of {account:?}");
    assert_eq!(
        found.standing(),
        Standing::PendingVerification,
        "{at}: standing of {account:?}"
    );
}

/// One writer of the child: commit until killed.
fn write_until_killed(
    db: &Database,
    password: &HashedPassword,
    member: RoleId,
    writer: usize,
    start: u64,
) {
    for i in start..start + 10_000 {
        let token = loop {
            let result = db.commit(|tx| {
                let account = tx.auth().create_account(&identifier(writer, i), password)?;
                tx.auth().assign_roles(account, &[member])?;
                tx.auth()
                    .set_standing(account, Standing::PendingVerification, None)?;
                let rid = tx.content().create(
                    Entity::new("profile")
                        .field("account", account)
                        .site(SITE)
                        .path(profile_path(writer, i)),
                )?;
                let _ = tx.content().publish(rid)?;
                tx.auth().issue_session(account, SessionSpec::web())
            });
            match result {
                // The writers touch different keys, but a conflict is not
                // a commit: try again.
                Err(Error::Conflict) => continue,
                other => break other.unwrap(),
            }
        };
        say(&format!("ACK {writer} {i} {}", token.as_str()));
        if i % 4 == 3 {
            assert!(db.auth().revoke(&token).unwrap());
            say(&format!("REVOKED {writer} {i}"));
        }
    }
}

/// The child: commit until killed, one thread per writer.
#[test]
fn kill_child() {
    let (Ok(dir), Ok(starts)) = (env::var("NEX_KILL_CHILD"), env::var("NEX_KILL_START")) else {
        return;
    };
    let starts: Vec<u64> = starts.split(',').map(|s| s.parse().unwrap()).collect();
    // Half the children checkpoint (and truncate the log) every few
    // commits, so kills land inside checkpoints too.
    let mut builder = Database::builder(&dir);
    if let Some(every) = env::var("NEX_KILL_CHECKPOINT")
        .ok()
        .and_then(|v| v.parse().ok())
    {
        builder = builder.checkpoint_every(every);
    }
    let db = builder.open().unwrap();
    let password = db.auth().hash_password("kill test password").unwrap();
    let member = role(&db);
    say("READY");
    thread::scope(|scope| {
        for (writer, &start) in starts.iter().enumerate().skip(1) {
            let (db, password) = (&db, &password);
            let _ = scope.spawn(move || write_until_killed(db, password, member, writer, start));
        }
        write_until_killed(&db, &password, member, 0, starts[0]);
    });
}

/// A small xorshift generator; the seed is printed so a failure can be
/// replayed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// What the parent knows about one commit.
struct Known {
    /// The token, when the commit was acknowledged.
    token: Option<String>,
    /// The revocation was acknowledged.
    revoked: bool,
}

/// Exists exactly when `identifier` is taken: stage an account for it and
/// abort the commit.
fn identifier_taken(db: &Database, password: &HashedPassword, identifier: &str) -> bool {
    let probe: nex_db::Result<()> = db.commit(|tx| {
        let _ = tx.auth().create_account(identifier, password)?;
        Err(Error::Invalid {
            field: "probe",
            reason: "abort",
        })
    });
    match probe {
        Err(Error::AlreadyExists { .. }) => true,
        Err(Error::Invalid { field: "probe", .. }) => false,
        other => panic!("probe for {identifier}: {other:?}"),
    }
}

/// Checks acknowledged commit `i` of `writer`; `at` says when, for the
/// failure message.
fn check_commit(db: &Database, writer: usize, i: u64, known: &Known, at: &str) {
    let token = known.token.as_deref().unwrap();
    let check = db.auth().validate(token).unwrap();
    let session = match check {
        Validation::Valid(session) => {
            assert!(
                !known.revoked,
                "{at}: writer {writer} commit {i}: revoked session validates"
            );
            Some(session)
        }
        Validation::Revoked { .. } => None,
        other => panic!("{at}: writer {writer} commit {i}: acknowledged session is {other:?}"),
    };
    let route = db
        .content()
        .resolve(SITE, &profile_path(writer, i))
        .unwrap()
        .unwrap_or_else(|| {
            panic!("{at}: writer {writer} commit {i}: acknowledged profile missing")
        });
    let entry = db.content().get(route.entity()).unwrap().unwrap();
    let account = entry.field("account").and_then(Value::as_account).unwrap();
    if let Some(session) = session {
        assert_eq!(
            account,
            session.account(),
            "{at}: writer {writer} commit {i}: profile and session disagree"
        );
    }
    check_account(db, account, &format!("{at}: writer {writer} commit {i}"));
}

fn run_child(dir: &Path, starts: &[u64], rng: &mut Rng) -> Vec<String> {
    let mut command = Command::new(env::current_exe().unwrap());
    if rng.below(2) == 0 {
        let _ = command.env("NEX_KILL_CHECKPOINT", (1 + rng.below(4096)).to_string());
    }
    let mut child = command
        .args(["kill_child", "--exact", "--nocapture", "--test-threads=1"])
        .env("NEX_KILL_CHILD", dir)
        .env(
            "NEX_KILL_START",
            starts
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(","),
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let reader = thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let mut lines = Vec::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                // A line cut by the kill has no newline: not acknowledged.
                Ok(_) if line.ends_with('\n') => {
                    let text = line.trim_end().to_owned();
                    // The test harness prints its "test kill_child ... "
                    // prefix on the same line.
                    if text.ends_with("READY") {
                        let _ = tx.send(text.clone());
                    }
                    lines.push(text);
                }
                Ok(_) => {}
            }
        }
        lines
    });

    // One kill in five lands while the child may still be opening (and
    // recovering) the database; the rest land while it commits.
    let during_open = rng.below(5) == 0;
    if during_open {
        thread::sleep(Duration::from_millis(rng.below(60)));
    } else {
        let _ = rx.recv_timeout(Duration::from_secs(30));
        thread::sleep(Duration::from_micros(rng.below(40_000)));
    }
    let _ = child.kill();
    let _ = child.wait();
    reader.join().unwrap()
}

#[test]
fn kill_test() {
    if env::var("NEX_KILL_CHILD").is_ok() {
        return;
    }
    let iterations: u64 = env::var("NEX_KILL_ITERATIONS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(25);
    let writers: usize = env::var("NEX_KILL_WRITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4)
        .max(1);
    let budget = env::var("NEX_KILL_BUDGET_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map(Duration::from_secs);
    let seed = env::var("NEX_KILL_SEED")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos() as u64
                | 1
        });
    let dir: PathBuf = env::temp_dir().join(format!("nex-db-kill-{}-{seed}", std::process::id()));
    eprintln!(
        "kill test: {iterations} iterations, {writers} writers, seed {seed}, dir {}",
        dir.display()
    );

    let password = {
        let db = Database::open(&dir).unwrap();
        let _ = db
            .auth()
            .define_role(Role::new(ROLE).permission("profile.edit"))
            .unwrap();
        db.auth().hash_password("kill test password").unwrap()
    };
    let mut rng = Rng(seed);
    // Keyed by writer and commit number.
    let mut known: HashMap<(usize, u64), Known> = HashMap::new();
    // Commits 0..next[writer] of each writer are in the database.
    let mut next: Vec<u64> = vec![0; writers];
    let started = Instant::now();
    let mut done: u64 = 0;
    let commits = |next: &[u64]| -> u64 { next.iter().sum() };

    for iteration in 0..iterations {
        if budget.is_some_and(|b| started.elapsed() >= b) {
            eprintln!(
                "kill test: stopped by its time budget after {done} of {iterations} iterations, \
                 {} commits, {:.1?}",
                commits(&next),
                started.elapsed()
            );
            break;
        }
        let lines = run_child(&dir, &next, &mut rng);
        let mut last_ack: Vec<Option<u64>> = vec![None; writers];
        for line in &lines {
            let mut parts = line.split(' ');
            match (parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some("ACK"), Some(writer), Some(i), Some(token)) => {
                    let (writer, i): (usize, u64) = (writer.parse().unwrap(), i.parse().unwrap());
                    let _ = known.insert(
                        (writer, i),
                        Known {
                            token: Some(token.to_owned()),
                            revoked: false,
                        },
                    );
                    last_ack[writer] = Some(i);
                }
                (Some("REVOKED"), Some(writer), Some(i), None) => {
                    let (writer, i): (usize, u64) = (writer.parse().unwrap(), i.parse().unwrap());
                    known.get_mut(&(writer, i)).unwrap().revoked = true;
                }
                _ => {}
            }
        }

        let db = Database::open(&dir)
            .unwrap_or_else(|e| panic!("iteration {iteration} (seed {seed}): reopen failed: {e}"));
        for (writer, last) in last_ack.iter().enumerate() {
            if let Some(last) = last {
                next[writer] = last + 1;
            }
        }
        // Every acknowledged commit of this child, and a sample of older
        // ones (all of them every 100 iterations).
        let full = iteration % 100 == 99;
        let at = format!("iteration {iteration} (seed {seed})");
        for (&(writer, i), commit) in &known {
            let recent = last_ack[writer].is_some_and(|last| i + 8 > last);
            if commit.token.is_some() && (full || recent) {
                check_commit(&db, writer, i, commit, &at);
            }
        }
        for (writer, next) in next.iter_mut().enumerate() {
            // The commit in flight is whole or absent.
            let n = *next;
            let in_flight_profile = db
                .content()
                .resolve(SITE, &profile_path(writer, n))
                .unwrap()
                .is_some();
            let in_flight_account = identifier_taken(&db, &password, &identifier(writer, n));
            assert_eq!(
                in_flight_profile, in_flight_account,
                "iteration {iteration} (seed {seed}): writer {writer} commit {n} is in part"
            );
            if in_flight_profile {
                let route = db
                    .content()
                    .resolve(SITE, &profile_path(writer, n))
                    .unwrap()
                    .unwrap();
                let entry = db.content().get(route.entity()).unwrap().unwrap();
                let account = entry.field("account").and_then(Value::as_account).unwrap();
                check_account(
                    &db,
                    account,
                    &format!("iteration {iteration} (seed {seed}): writer {writer} commit {n}"),
                );
                let _ = known.insert(
                    (writer, n),
                    Known {
                        token: None,
                        revoked: false,
                    },
                );
                *next += 1;
            }
            // Nothing past it.
            let n = *next;
            assert!(
                db.content()
                    .resolve(SITE, &profile_path(writer, n))
                    .unwrap()
                    .is_none(),
                "iteration {iteration} (seed {seed}): writer {writer} commit {n} appeared"
            );
            assert!(
                !identifier_taken(&db, &password, &identifier(writer, n)),
                "iteration {iteration} (seed {seed}): writer {writer} commit {n} appeared"
            );
        }
        drop(db);
        done = iteration + 1;
        if done % 500 == 0 && done < iterations {
            eprintln!(
                "kill test: {done} of {iterations} iterations, {} commits, {:.1?}",
                commits(&next),
                started.elapsed()
            );
        }
    }

    // A last full check.
    let db = Database::open(&dir).unwrap();
    for (&(writer, i), commit) in &known {
        if commit.token.is_some() {
            check_commit(
                &db,
                writer,
                i,
                commit,
                &format!("the last check (seed {seed})"),
            );
        }
    }
    drop(db);
    eprintln!(
        "kill test: {done} iterations, {} commits ({}), {:.1?}",
        commits(&next),
        next.iter()
            .enumerate()
            .map(|(writer, n)| format!("writer {writer}: {n}"))
            .collect::<Vec<_>>()
            .join(", "),
        started.elapsed()
    );
    let _ = std::fs::remove_dir_all(&dir);
}
