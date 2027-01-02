//! Crashes around collection definitions and log truncation.
//!
//! A child process (this test binary, run again) does the work and ends with
//! `std::process::exit`, so the database is never closed: no checkpoint runs
//! on the way out, as after a kill. The parent then reopens the directory and
//! checks that the database opens and holds every commit the child
//! acknowledged.
//!
//! Built with `RUSTFLAGS="--cfg outage"`, the sweep test also stops the child
//! at every crash point the library marks (`nex.crash`), one run per point,
//! and checks the same after each. With `NEX_CRASH_TRACE` set, a stopped
//! child prints a backtrace of the point it stopped at.

use std::{
    env,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Mutex, MutexGuard},
};

use nex_db::{
    DEFAULT_SITE, Database, Entity, Error, Keys, Locale, RealmPolicy, SessionSpec, SpaceSpec,
    Validation,
};

const PASSWORD: &str = "crash test password";

/// One test at a time in this binary. On Unix a child started from one
/// thread holds a copy of every open file until it runs the new program,
/// the lock of a database another thread has open included; a database
/// closed and reopened in that moment would find its directory locked.
static SERIAL: Mutex<()> = Mutex::new(());

/// Hold this for the whole of a test that opens a database in this process
/// or starts a child.
fn serial() -> MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(env::temp_dir().join(format!(
            "nex-db-crash-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What a child acknowledged, one line each.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Ack {
    /// A realm was defined.
    Realm(String),
    /// A session in a realm was issued.
    Session(String, String),
    /// A space was defined.
    Space(String),
    /// A page in a space was published at a path.
    Page(String, String),
    /// A release was created and scheduled, in one commit.
    Release(String),
    /// The observer reported a release run.
    Fired(String),
    /// A backup returned, at a position.
    Backup(u64),
    /// A first backup into a second directory returned, at a position.
    Fresh(u64),
    /// An account was made, with this identifier.
    Account(String),
}

impl Ack {
    fn line(&self) -> String {
        match self {
            Ack::Realm(name) => format!("ACK realm {name}"),
            Ack::Session(realm, token) => format!("ACK session {realm} {token}"),
            Ack::Space(name) => format!("ACK space {name}"),
            Ack::Page(space, path) => format!("ACK page {space} {path}"),
            Ack::Release(id) => format!("ACK release {id}"),
            Ack::Fired(id) => format!("ACK fired {id}"),
            Ack::Backup(at) => format!("ACK backup {at}"),
            Ack::Fresh(at) => format!("ACK fresh {at}"),
            Ack::Account(who) => format!("ACK account {who}"),
        }
    }

    fn parse(line: &str) -> Option<Ack> {
        // The test harness may print its own text ahead of the first line.
        let line = &line[line.find("ACK ")?..];
        let mut words = line.split_whitespace();
        if words.next() != Some("ACK") {
            return None;
        }
        let kind = words.next()?;
        let a = words.next()?.to_owned();
        Some(match kind {
            "realm" => Ack::Realm(a),
            "session" => Ack::Session(a, words.next()?.to_owned()),
            "space" => Ack::Space(a),
            "page" => Ack::Page(a, words.next()?.to_owned()),
            "release" => Ack::Release(a),
            "fired" => Ack::Fired(a),
            "backup" => Ack::Backup(a.parse().ok()?),
            "fresh" => Ack::Fresh(a.parse().ok()?),
            "account" => Ack::Account(a),
            _ => return None,
        })
    }
}

fn say(ack: &Ack) {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{}", ack.line()).unwrap();
    out.flush().unwrap();
}

/// Commit an account and a session in `realm`, then acknowledge it.
fn session_in(db: &Database, realm: &str, identifier: &str) {
    let password = db.auth().hash_password(PASSWORD).unwrap();
    let token = db
        .commit(|tx| {
            let mut auth = tx.auth_realm(realm)?;
            let account = auth.create_account(identifier, &password)?;
            auth.issue_session(account, SessionSpec::web())
        })
        .unwrap();
    say(&Ack::Session(realm.to_owned(), token.as_str().to_owned()));
}

/// Publish a page at `path` in `space`, then acknowledge it.
fn page_in(db: &Database, space: &str, path: &str) {
    db.commit(|tx| {
        let mut content = tx.content_space(space)?;
        let rid = content.create(Entity::new("page").field("title", path).path(path))?;
        let _ = content.publish(rid)?;
        Ok(())
    })
    .unwrap();
    say(&Ack::Page(space.to_owned(), path.to_owned()));
}

fn realm(db: &Database, name: &str) {
    db.define_realm(name, RealmPolicy::new()).unwrap();
    say(&Ack::Realm(name.to_owned()));
}

fn space(db: &Database, name: &str) {
    db.define_space(name, SpaceSpec::new(Locale::new("en").unwrap()))
        .unwrap();
    say(&Ack::Space(name.to_owned()));
}

/// The key the sweep's workload re-keys to.
fn next_key(dir: &Path) -> Keys {
    Keys::file(dir.join("next.key"))
}

/// Open `dir` with its key: the one in the directory, or after a re-key
/// went through, the next one. Without a next key the first open's error
/// stands, so a damaged database is not reported as a missing key.
fn open_db(dir: &Path) -> nex_db::Result<Database> {
    match Database::open(dir) {
        Ok(db) => Ok(db),
        Err(_) if dir.join("next.key").exists() => {
            Database::builder(dir).keys(next_key(dir)).open()
        }
        Err(err) => Err(err),
    }
}

/// The work a child does, by name. Every step ends without closing the
/// database.
fn child_work(dir: &Path, step: &str) {
    match step {
        // What a server does on its first runs: some commits and a clean
        // stop, then a start (recovery truncates the log), new collections,
        // and a kill.
        "define" => {
            {
                let db = Database::open(dir).unwrap();
                session_in(&db, "users", "u0@example.com");
                page_in(&db, "site", "/p0");
            }
            let db = Database::open(dir).unwrap();
            realm(&db, "staff");
            session_in(&db, "staff", "s0@example.com");
            space(&db, "docs");
            page_in(&db, "docs", "/d0");
            std::process::exit(0);
        }
        // A later run: commits in every collection, then a kill.
        "again" => {
            let db = Database::open(dir).unwrap();
            session_in(&db, "staff", "s1@example.com");
            page_in(&db, "docs", "/d1");
            std::process::exit(0);
        }
        // Sealed audit records: a session, a clean close, then sessions,
        // the switch, and sessions after it, and a kill: the log holds the
        // records before the switch and after it.
        "seal" => {
            {
                let db = Database::open(dir).unwrap();
                session_in(&db, "users", "a0@example.com");
            }
            let db = Database::open(dir).unwrap();
            session_in(&db, "users", "a1@example.com");
            db.enable(nex_db::Feature::SealedAudit).unwrap();
            session_in(&db, "users", "a2@example.com");
            session_in(&db, "users", "a3@example.com");
            std::process::exit(0);
        }
        // After a crash: reopen, commit, and a kill.
        "touch" => {
            let db = open_db(dir).unwrap();
            page_in(&db, "site", "/touched");
            std::process::exit(0);
        }
        #[cfg(outage)]
        "sweep" => sweep::child(dir),
        #[cfg(outage)]
        "race" => sweep::race_child(dir),
        #[cfg(outage)]
        "convert" => sweep::convert_child(dir),
        #[cfg(outage)]
        "release" => sweep::release_child(dir),
        #[cfg(outage)]
        "backup" => sweep::backup_child(dir),
        #[cfg(outage)]
        "value-files" => sweep::value_files_child(dir),
        #[cfg(outage)]
        "first-open" => sweep::first_open_child(dir),
        #[cfg(outage)]
        "reauthenticate" => sweep::reauthenticate_child(dir),
        other => panic!("unknown step {other}"),
    }
}

/// Exit code of a child stopped at a crash point.
const CRASHED: i32 = 86;
/// Exit code of a child that failed.
const FAILED: i32 = 87;

/// The child: run one step and end without closing.
#[test]
fn crash_child() {
    let (Ok(dir), Ok(step)) = (env::var("NEX_CRASH_CHILD"), env::var("NEX_CRASH_STEP")) else {
        return;
    };
    // A panic ends the process at once, before anything unwinds (and so
    // before the database could close): a crash point is the kill the
    // test stands for, anything else is a failure, reported to the parent.
    std::panic::set_hook(Box::new(|info| {
        let text = info.to_string();
        if text.contains("`nex.crash`") {
            if std::env::var("NEX_CRASH_TRACE").is_ok() {
                println!("TRACE {}", std::backtrace::Backtrace::force_capture());
            }
            std::process::exit(CRASHED);
        }
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "FAILED {}", text.replace('\n', " "));
        let _ = out.flush();
        std::process::exit(FAILED);
    }));
    child_work(Path::new(&dir), &step);
}

/// How a child ended.
struct Ended {
    code: Option<i32>,
    acks: Vec<Ack>,
    failure: Option<String>,
}

/// Run `step` in a child.
fn run_child(dir: &Path, step: &str, envs: &[(&str, String)]) -> Ended {
    let mut command = Command::new(env::current_exe().unwrap());
    for (key, value) in envs {
        let _ = command.env(key, value);
    }
    let mut child = command
        .args(["crash_child", "--exact", "--nocapture", "--test-threads=1"])
        .env("NEX_CRASH_CHILD", dir)
        .env("NEX_CRASH_STEP", step)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut acks = Vec::new();
    let mut failure = None;
    for line in BufReader::new(stdout)
        .lines()
        .map_while(std::result::Result::ok)
    {
        if let Some(at) = line.find("FAILED ") {
            failure = Some(line[at..].to_owned());
        } else if let Some(ack) = Ack::parse(&line) {
            acks.push(ack);
        }
    }
    let code = child.wait().unwrap().code();
    Ended {
        code,
        acks,
        failure,
    }
}

/// Open `dir` and check every acknowledgement in `acks`.
fn check(dir: &Path, acks: &[Ack]) -> Result<(), String> {
    let db = open_db(dir).map_err(|e| format!("open: {e}"))?;
    // A crash during a seal or an unseal may leave the database sealed.
    db.unseal().map_err(|e| format!("unseal: {e}"))?;
    for ack in acks {
        let found = match ack {
            Ack::Realm(name) => db.auth_realm(name).is_ok(),
            Ack::Space(name) => db.content_space(name).is_ok(),
            Ack::Session(realm, token) => matches!(
                db.auth_realm(realm).and_then(|auth| auth.validate(token)),
                Ok(Validation::Valid(_))
            ),
            Ack::Page(space, path) => matches!(
                db.content_space(space)
                    .and_then(|content| content.resolve(DEFAULT_SITE, path)),
                Ok(Some(_))
            ),
            // Checked by the release and backup sweeps.
            Ack::Release(_) | Ack::Fired(_) | Ack::Backup(_) | Ack::Fresh(_) | Ack::Account(_) => {
                true
            }
        };
        if !found {
            return Err(format!("lost after reopening: {}", ack.line()));
        }
    }
    Ok(())
}

#[test]
fn test_collections_defined_after_truncation_survive_a_kill() {
    let _serial = serial();
    let dir = TempDir::new("define");
    let define = run_child(&dir.0, "define", &[]);
    assert_eq!(define.code, Some(0), "{:?}", define.failure);
    let mut acks = define.acks;
    assert_eq!(acks.len(), 6, "{acks:?}");
    // Reopened after the kill, and killed again before anything closed
    // the database cleanly.
    let again = run_child(&dir.0, "again", &[]);
    assert_eq!(again.code, Some(0), "{:?}", again.failure);
    assert_eq!(again.acks.len(), 2, "{:?}", again.acks);
    acks.extend(again.acks);
    check(&dir.0, &acks).unwrap();
    // And again after the clean close that check ends with.
    check(&dir.0, &acks).unwrap();
}

/// Replay writes sealed audit records again as they were first written:
/// the records after the last checkpoint, both sides of the switch, come
/// back byte for byte.
#[test]
fn test_replay_writes_the_same_sealed_audit_records() {
    let _serial = serial();
    let dir = TempDir::new("seal");
    let run = run_child(&dir.0, "seal", &[]);
    assert_eq!(run.code, Some(0), "{:?}", run.failure);
    assert_eq!(run.acks.len(), 4, "{:?}", run.acks);
    let path = dir.0.join("auth").join("audit.chain");
    let written = std::fs::read(&path).unwrap();
    let sealed = |bytes: &[u8]| bytes.windows(6).filter(|w| w == b"sealed").count();
    // Two sessions after the switch: an account and a session each.
    assert_eq!(sealed(&written), 4);
    // The last record cut short, as by a crash in its write: the open cuts
    // the file back to the last checkpoint, below it, and replay writes
    // what follows again.
    std::fs::write(&path, &written[..written.len() - 1]).unwrap();
    check(&dir.0, &run.acks).unwrap();
    let replayed = std::fs::read(&path).unwrap();
    assert_eq!(replayed, written);
}

#[test]
fn test_a_collection_store_lost_after_truncation_keeps_the_database_closed() {
    let _serial = serial();
    let dir = TempDir::new("lost");
    {
        let db = Database::open(&dir.0).unwrap();
        db.define_realm("staff", RealmPolicy::new()).unwrap();
        session_in(&db, "staff", "s0@example.com");
    }
    // The clean close checkpointed every engine; this open truncates the
    // log past the realm's definition.
    {
        let db = Database::open(&dir.0).unwrap();
        session_in(&db, "users", "u0@example.com");
    }
    let realms = dir.0.join("auth").join("realms");
    let store = std::fs::read_dir(&realms)
        .unwrap()
        .map(|entry| entry.unwrap().path().join("accounts"))
        .next()
        .unwrap();
    std::fs::remove_dir_all(&store).unwrap();
    assert!(matches!(Database::open(&dir.0), Err(Error::Corrupt { .. })));
}

/// The crash-point sweep: built with `RUSTFLAGS="--cfg outage"`.
#[cfg(outage)]
mod sweep {
    use std::path::Path;

    use nex_db::Database;
    use std::io::ErrorKind;

    use outage::failpoint::{self, Action, When};

    use super::{Ack, CRASHED, TempDir, check, page_in, realm, run_child, session_in, space};

    /// What the swept child does: two runs that end with a clean close
    /// (the second starts with recovery truncating the log, then defines
    /// collections), then a run that checkpoints and truncates after every
    /// commit while it defines more.
    fn workload(dir: &Path) {
        {
            let db = Database::open(dir).unwrap();
            session_in(&db, "users", "u0@example.com");
            page_in(&db, "site", "/p0");
        }
        {
            let db = Database::open(dir).unwrap();
            realm(&db, "staff");
            session_in(&db, "staff", "s0@example.com");
            space(&db, "docs");
            page_in(&db, "docs", "/d0");
        }
        let db = Database::builder(dir).checkpoint_every(1).open().unwrap();
        realm(&db, "ops");
        session_in(&db, "ops", "o0@example.com");
        space(&db, "wiki");
        page_in(&db, "wiki", "/w0");
        session_in(&db, "users", "u1@example.com");
        // A seal, content while sealed, and an unseal.
        db.seal().unwrap();
        page_in(&db, "wiki", "/w1");
        db.unseal().unwrap();
        session_in(&db, "ops", "o1@example.com");
        // A re-key off the directory's key, and commits under the new one.
        db.rekey(super::next_key(dir)).unwrap();
        session_in(&db, "ops", "o2@example.com");
        session_in(&db, "users", "u2@example.com");
    }

    /// The child: stop at crash point `NEX_CRASH_AT` (counted from 1), or
    /// finish the workload when there are fewer.
    pub(super) fn child(dir: &Path) {
        let at: u64 = std::env::var("NEX_CRASH_AT").unwrap().parse().unwrap();
        let mut scope = failpoint::global_scope();
        let _ = scope.arm("nex.crash", When::Nth(at), Action::Error(ErrorKind::Other));
        workload(dir);
        std::process::exit(0);
    }

    /// The racing child: checkpoints every few commits on the checkpoint
    /// thread, each held for 100 ms as it starts and again between its
    /// stores' flush and the log cut, while two more threads commit pages
    /// and sessions, each commit held for 150 ms between its numbering and
    /// the log write; the process stops 50 ms after cut `NEX_CRASH_AT`.
    /// Commits land in each held checkpoint, and some are numbered and not
    /// yet durable when it starts.
    pub(super) fn race_child(dir: &Path) {
        let at: u64 = std::env::var("NEX_CRASH_AT").unwrap().parse().unwrap();
        let mut scope = failpoint::global_scope();
        let _ = scope
            .arm(
                "nex.checkpoint.slow",
                When::Always,
                Action::Error(ErrorKind::Other),
            )
            .arm(
                "nex.commit.slow",
                When::Always,
                Action::Error(ErrorKind::Other),
            )
            .arm(
                "nex.checkpoint.cut",
                When::Nth(at),
                Action::Error(ErrorKind::Other),
            );
        let db = std::sync::Arc::new(
            Database::builder(dir)
                .checkpoint_every(2048)
                .open()
                .unwrap(),
        );
        // Two writers, pages and sessions, so a commit to each engine is
        // often in flight while the other's wakes the checkpoint thread.
        let pages = std::sync::Arc::clone(&db);
        let _ = std::thread::spawn(move || {
            let mut n = 0u64;
            loop {
                page_in(&pages, "site", &format!("/race/{n}"));
                n += 1;
            }
        });
        let password = db.auth().hash_password(super::PASSWORD).unwrap();
        let mut n = 0u64;
        loop {
            let token = db
                .commit(|tx| {
                    let mut auth = tx.auth_realm("users")?;
                    let account =
                        auth.create_account(&format!("race{n}@example.com"), &password)?;
                    auth.issue_session(account, nex_db::SessionSpec::web())
                })
                .unwrap();
            super::say(&Ack::Session("users".to_owned(), token.as_str().to_owned()));
            n += 1;
        }
    }

    /// Commits that race a checkpoint on the checkpoint thread survive a
    /// kill just after its log cut: what landed between the stores' flush
    /// and the cut, and what was in flight when the checkpoint started.
    /// Each run stops after a later cut; the database must then open, hold
    /// every acknowledged commit, and do the same after a commit and
    /// another kill.
    #[test]
    fn test_commits_racing_a_checkpoint_survive_a_kill_after_the_cut() {
        let _serial = super::serial();
        let mut acknowledged = 0;
        for at in 1..=6u64 {
            let dir = TempDir::new(&format!("race-{at}"));
            let run = run_child(&dir.0, "race", &[("NEX_CRASH_AT", at.to_string())]);
            assert_eq!(
                run.code,
                Some(CRASHED),
                "cut {at}: the child did not stop at the cut: {:?}",
                run.failure
            );
            let mut acks = run.acks;
            acknowledged += acks.len();
            let touch = run_child(&dir.0, "touch", &[]);
            assert_eq!(
                touch.code,
                Some(0),
                "cut {at}: the database did not reopen: {:?}",
                touch.failure
            );
            acks.extend(touch.acks);
            check(&dir.0, &acks).unwrap_or_else(|e| panic!("cut {at}: {e}"));
        }
        println!("{acknowledged} racing commits checked over 6 cuts");
    }

    /// Copy the database 0.9.17 wrote and 0.9.56 sealed
    /// (`tests/fixtures/content-0.9.17-then-0.9.56`) to `to`, and accept it
    /// once with `reauthenticate`, as an upgrade from 0.9.56 does.
    fn fixture(to: &Path) {
        fn copy(from: &Path, to: &Path) {
            std::fs::create_dir_all(to).unwrap();
            for entry in std::fs::read_dir(from).unwrap() {
                let path = entry.unwrap().path();
                let target = to.join(path.file_name().unwrap());
                if path.is_dir() {
                    copy(&path, &target);
                } else if path.file_name().is_some_and(|name| name == "LOCK") {
                    // The lock file of the process that made the fixture, which
                    // ended long ago. It names that process's id, which a thread
                    // of a runner can have now, and the open in a build without
                    // file locks takes such a file for one in use. A stopped
                    // database opens the same without it.
                } else {
                    let _ = std::fs::copy(&path, &target).unwrap();
                }
            }
        }
        copy(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/content-0.9.17-then-0.9.56"),
            to,
        );
        let _ = nex_db::reauthenticate(to, nex_db::Keys::default()).unwrap();
    }

    /// What the upgrade sweep's child does, on an accepted copy of the
    /// fixture: commits with a checkpoint after each, a seal of what is
    /// left (nothing), and a re-key that seals it all again.
    fn convert(dir: &Path) {
        let db = Database::builder(dir).checkpoint_every(1).open().unwrap();
        page_in(&db, "site", "/c0");
        page_in(&db, "docs", "/c1");
        db.encrypt_content().unwrap();
        page_in(&db, "site", "/c2");
        db.rekey(super::next_key(dir)).unwrap();
        page_in(&db, "docs", "/c3");
    }

    pub(super) fn convert_child(dir: &Path) {
        let at: u64 = std::env::var("NEX_CRASH_AT").unwrap().parse().unwrap();
        let mut scope = failpoint::global_scope();
        let _ = scope.arm("nex.crash", When::Nth(at), Action::Error(ErrorKind::Other));
        convert(dir);
        std::process::exit(0);
    }

    /// Prints each release run the observer reports.
    struct Fired;

    impl nex_db::Observer for Fired {
        fn on_release(&self, event: &nex_db::ReleaseEvent) {
            super::say(&Ack::Fired(event.release.to_string()));
        }
    }

    /// Counts the release runs the observer reports, in this process.
    #[derive(Default, Clone)]
    struct Count(std::sync::Arc<std::sync::Mutex<Vec<nex_db::ReleaseEvent>>>);

    impl nex_db::Observer for Count {
        fn on_release(&self, event: &nex_db::ReleaseEvent) {
            self.0.lock().unwrap().push(event.clone());
        }
    }

    const RELEASE_PAGES: [&str; 3] = ["/r0", "/r1", "/r2"];

    /// Wait up to 10 s for release `id` to leave its schedule.
    fn settled(db: &Database, id: nex_db::ReleaseId) -> Option<nex_db::ReleaseState> {
        for _ in 0..200 {
            let state = db.content().release(id).unwrap().map(|r| r.state().clone());
            if !matches!(state, Some(nex_db::ReleaseState::Scheduled { .. })) {
                return state;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        None
    }

    /// What the release sweep's child does: drafts, then a release of them
    /// created and scheduled for a time already past in one commit, which
    /// the schedule thread runs, with a checkpoint after every commit.
    fn release_workload(dir: &Path) {
        let db = Database::builder(dir)
            .checkpoint_every(1)
            .observer(Fired)
            .open()
            .unwrap();
        db.enable(nex_db::Feature::Releases).unwrap();
        let mut drafts = Vec::new();
        for path in RELEASE_PAGES {
            drafts.push(
                db.content()
                    .create(nex_db::Entity::new("page").field("title", path).path(path))
                    .unwrap(),
            );
        }
        let past = std::time::SystemTime::now() - std::time::Duration::from_secs(1);
        let id = db
            .commit(|tx| {
                let mut content = tx.content();
                let id = content.create_release("launch")?;
                for rid in &drafts {
                    content.add_to_release(
                        id,
                        *rid,
                        &[nex_db::Locale::EN],
                        nex_db::Action::Publish,
                    )?;
                }
                content.schedule_release(id, past)?;
                Ok(id)
            })
            .unwrap();
        super::say(&Ack::Release(id.to_string()));
        assert!(matches!(
            settled(&db, id),
            Some(nex_db::ReleaseState::Published { .. })
        ));
    }

    pub(super) fn release_child(dir: &Path) {
        let at: u64 = std::env::var("NEX_CRASH_AT").unwrap().parse().unwrap();
        let mut scope = failpoint::global_scope();
        let _ = scope.arm("nex.crash", When::Nth(at), Action::Error(ErrorKind::Other));
        release_workload(dir);
        std::process::exit(0);
    }

    /// A scheduled release runs exactly once, whatever point a crash
    /// stops the process at: the release's state and its items land in one
    /// commit, so after a crash it either ran (and does not run again) or
    /// did not (and runs at the next open, reported late).
    #[test]
    fn test_every_crash_point_of_a_release_runs_it_once() {
        let _serial = super::serial();
        let mut at = 1;
        loop {
            let dir = TempDir::new(&format!("release-{at}"));
            let run = run_child(&dir.0, "release", &[("NEX_CRASH_AT", at.to_string())]);
            assert!(
                run.code == Some(0) || run.code == Some(CRASHED),
                "crash point {at}: the workload failed: {:?} ({:?})",
                run.failure,
                run.code
            );
            let finished = run.code == Some(0);
            let fired_before = run
                .acks
                .iter()
                .filter(|a| matches!(a, Ack::Fired(_)))
                .count();
            let acked = run.acks.iter().find_map(|a| match a {
                Ack::Release(id) => Some(id.parse::<nex_db::ReleaseId>().unwrap()),
                _ => None,
            });
            // The next open: the schedule thread runs a release that did
            // not run before the crash.
            let count = Count::default();
            let db = Database::builder(&dir.0)
                .observer(count.clone())
                .open()
                .unwrap_or_else(|e| panic!("crash point {at}: the database did not reopen: {e}"));
            let releases = db.content().releases().unwrap();
            assert!(releases.len() <= 1, "crash point {at}: {releases:?}");
            if let Some(release) = releases.first() {
                let state = settled(&db, release.id());
                assert!(
                    matches!(state, Some(nex_db::ReleaseState::Published { .. })),
                    "crash point {at}: {state:?}"
                );
                for path in RELEASE_PAGES {
                    assert!(
                        db.content()
                            .resolve(super::DEFAULT_SITE, path)
                            .unwrap()
                            .is_some(),
                        "crash point {at}: {path} not published"
                    );
                }
            } else {
                assert!(
                    acked.is_none(),
                    "crash point {at}: the acknowledged release is lost"
                );
            }
            let events = count.0.lock().unwrap().clone();
            assert!(
                fired_before + events.len() <= 1,
                "crash point {at}: ran {fired_before} times before the crash and {} after",
                events.len()
            );
            if let Some(event) = events.first() {
                assert!(event.failed.is_none(), "crash point {at}: {event:?}");
                assert_eq!(event.published, RELEASE_PAGES.len());
                assert!(event.late() >= std::time::Duration::from_secs(1));
            }
            drop(db);
            if finished {
                break;
            }
            at += 1;
        }
        assert!(at > 10, "only {at} crash points");
        println!("{at} crash points of a release checked");
    }

    /// Pages the fixture holds: in its stores, and in its log only.
    fn fixture_pages() -> Vec<Ack> {
        let page = |space: &str, path: &str| Ack::Page(space.to_owned(), path.to_owned());
        vec![
            page("site", "/p-0"),
            page("site", "/p-299"),
            page("site", "/p-319"),
            page("docs", "/d-39"),
        ]
    }

    #[test]
    fn test_every_crash_point_after_an_upgrade_from_0_9_56_leaves_a_database_that_opens() {
        let _serial = super::serial();
        let mut at = 1;
        loop {
            let dir = TempDir::new(&format!("convert-{at}"));
            fixture(&dir.0);
            let run = run_child(&dir.0, "convert", &[("NEX_CRASH_AT", at.to_string())]);
            assert!(
                run.code == Some(0) || run.code == Some(CRASHED),
                "crash point {at}: the workload failed: {:?} ({:?})",
                run.failure,
                run.code
            );
            let finished = run.code == Some(0);
            let mut acks = fixture_pages();
            acks.extend(run.acks);
            let touch = run_child(&dir.0, "touch", &[]);
            assert_eq!(
                touch.code,
                Some(0),
                "crash point {at}: the database did not reopen: {:?}",
                touch.failure
            );
            acks.extend(touch.acks);
            check(&dir.0, &acks).unwrap_or_else(|e| panic!("crash point {at}: {e}"));
            // Whatever the crash interrupted finishes: a re-key down to
            // retiring its previous keys.
            let db = super::open_db(&dir.0).unwrap();
            db.encrypt_content().unwrap();
            let status = db.key_status().unwrap();
            assert!(
                !status.content_sealing() && !status.finishing(),
                "crash point {at}: not finished: {status:?}"
            );
            drop(db);
            if finished {
                break;
            }
            at += 1;
        }
        assert!(at > 20, "only {at} crash points");
        println!("{at} crash points after an upgrade from 0.9.56 checked");
    }

    /// Make an account named `who`, then acknowledge it.
    fn account_in(db: &Database, who: &str) {
        let hash = db.auth().hash_password(super::PASSWORD).unwrap();
        let _ = db.auth().create_account(who, &hash).unwrap();
        super::say(&Ack::Account(who.to_owned()));
    }

    /// The newest account acknowledged in `acks` signs in on the database
    /// at `dir`.
    fn newest_signs_in(dir: &Path, acks: &[Ack], at: u64) {
        let Some(who) = acks.iter().rev().find_map(|a| match a {
            Ack::Account(who) => Some(who),
            _ => None,
        }) else {
            return;
        };
        let db = Database::open(dir).unwrap_or_else(|e| panic!("crash point {at}: {e}"));
        assert!(
            matches!(
                db.auth().verify_password(who, super::PASSWORD),
                Ok(nex_db::PasswordCheck::Verified(_))
            ),
            "crash point {at}: {who} does not sign in"
        );
    }

    /// The identifier of the account the backup sweep makes in `realm`.
    fn staff_of(realm: &str) -> String {
        format!("{realm}@example.com")
    }

    /// Every realm account acknowledged in `acks` signs in on `db` when
    /// `all`, and otherwise reads (it signs in, or its realm or the account
    /// is not there yet): a realm made since the directory's last finished
    /// backup has its key file named before the log that holds it.
    fn realm_accounts_read(db: &Database, acks: &[Ack], all: bool, at: u64) {
        for ack in acks {
            let Ack::Session(realm, _) = ack else {
                continue;
            };
            let who = staff_of(realm);
            let check = db
                .auth_realm(realm)
                .map(|auth| auth.verify_password(&who, super::PASSWORD));
            match check {
                Ok(Ok(nex_db::PasswordCheck::Verified(_))) => {}
                Ok(Ok(nex_db::PasswordCheck::Failed)) | Err(_) if !all => {}
                other => panic!("crash point {at}: {who}: {other:?}"),
            }
        }
    }

    /// What the backup sweep's child does: a full backup, then two later
    /// ones, with commits, new accounts, and a new realm with an account
    /// between them.
    fn backup_workload(dir: &Path) {
        let db = Database::open(dir.join("db")).unwrap();
        let backup = dir.join("backup");
        for round in 0..3 {
            page_in(&db, "site", &format!("/b{round}-0"));
            account_in(&db, &format!("b{round}@example.com"));
            let name = format!("br{round}");
            realm(&db, &name);
            session_in(&db, &name, &staff_of(&name));
            page_in(&db, "site", &format!("/b{round}-1"));
            let info = db.backup(&backup).unwrap();
            super::say(&Ack::Backup(info.position().get()));
        }
        // A first backup into a second directory: a crash in it leaves the
        // backup above as it was.
        page_in(&db, "site", "/f0");
        let info = db.backup(dir.join("fresh")).unwrap();
        super::say(&Ack::Fresh(info.position().get()));
    }

    pub(super) fn backup_child(dir: &Path) {
        let at: u64 = std::env::var("NEX_CRASH_AT").unwrap().parse().unwrap();
        let mut scope = failpoint::global_scope();
        let _ = scope.arm("nex.crash", When::Nth(at), Action::Error(ErrorKind::Other));
        backup_workload(dir);
        std::process::exit(0);
    }

    /// A page with a 20 KiB body, which a store with value files keeps in
    /// one.
    fn large_page_in(db: &Database, path: &str) {
        let body: String = (0..20 * 1024)
            .map(|i| char::from(b'a' + u8::try_from((i * 7 + path.len()) % 26).unwrap()))
            .collect();
        db.commit(|tx| {
            let mut content = tx.content();
            let rid = content.create(
                nex_db::Entity::new("page")
                    .field("title", path)
                    .field("body", body.as_str())
                    .path(path),
            )?;
            let _ = content.publish(rid)?;
            Ok(())
        })
        .unwrap();
        super::say(&Ack::Page("site".to_owned(), path.to_owned()));
    }

    /// The switch to value files: large pages, `enable_value_files` with
    /// its backup, more pages, a clean close and an open that takes value
    /// files up, a compaction that moves the older pages into them, and
    /// pages after it.
    fn value_files_workload(dir: &Path) {
        {
            let db = Database::open(dir.join("db")).unwrap();
            large_page_in(&db, "/v0");
            let info = db.enable_value_files(dir.join("backup")).unwrap().unwrap();
            super::say(&Ack::Backup(info.position().get()));
            large_page_in(&db, "/v1");
        }
        let db = Database::open(dir.join("db")).unwrap();
        large_page_in(&db, "/v2");
        db.compact().unwrap();
        large_page_in(&db, "/v3");
    }

    pub(super) fn value_files_child(dir: &Path) {
        let at: u64 = std::env::var("NEX_CRASH_AT").unwrap().parse().unwrap();
        let mut scope = failpoint::global_scope();
        let _ = scope.arm("nex.crash", When::Nth(at), Action::Error(ErrorKind::Other));
        value_files_workload(dir);
        std::process::exit(0);
    }

    /// Whatever crash point stops the switch to value files, the database
    /// opens with every page acknowledged, the switch is on or off as a
    /// whole (on once its backup returned), the backup it took restores the
    /// pages before it, and the database takes more large pages and a
    /// compaction and opens again.
    #[test]
    fn test_every_crash_point_of_the_switch_to_value_files() {
        let _serial = super::serial();
        let mut at = 1;
        // Stops between the backup's mark and the switch's commit.
        let mut retried = 0;
        loop {
            let dir = TempDir::new(&format!("value-files-{at}"));
            let run = run_child(&dir.0, "value-files", &[("NEX_CRASH_AT", at.to_string())]);
            assert!(
                run.code == Some(0) || run.code == Some(CRASHED),
                "crash point {at}: the workload failed: {:?} ({:?})",
                run.failure,
                run.code
            );
            let finished = run.code == Some(0);
            let pages: Vec<Ack> = run
                .acks
                .iter()
                .filter(|a| matches!(a, Ack::Page(..)))
                .cloned()
                .collect();
            let db_dir = dir.0.join("db");
            check(&db_dir, &pages).unwrap_or_else(|e| panic!("crash point {at}: {e}"));
            let switched = run.acks.iter().position(|a| matches!(a, Ack::Backup(_)));
            if let Some(i) = switched {
                let into = dir.0.join("restored");
                let _ = nex_db::restore(dir.0.join("backup"), &into, nex_db::RestorePoint::Latest)
                    .unwrap_or_else(|e| panic!("crash point {at}: the backup: {e}"));
                check(&into, &run.acks[..i])
                    .unwrap_or_else(|e| panic!("crash point {at}: restored: {e}"));
            }
            {
                let db = Database::open(&db_dir)
                    .unwrap_or_else(|e| panic!("crash point {at}: reopen: {e}"));
                if switched.is_some() {
                    assert!(
                        db.is_enabled(nex_db::Feature::ValueFiles),
                        "crash point {at}: the switch returned and is not on"
                    );
                }
                // Stopped before the switch committed: nothing is switched,
                // and a second call works, into the same directory once the
                // backup there was read back and marked.
                if !db.is_enabled(nex_db::Feature::ValueFiles) {
                    assert!(db.value_files_backup().is_none(), "crash point {at}");
                    let backup = dir.0.join("backup");
                    let marked = backup.join("SWITCH").is_file();
                    let again = match db.enable_value_files(&backup) {
                        Ok(info) => info,
                        Err(e) if !marked => {
                            assert!(
                                matches!(e, nex_db::Error::Invalid { .. }),
                                "crash point {at}: {e}"
                            );
                            db.enable_value_files(dir.0.join("backup-2"))
                                .unwrap_or_else(|e| panic!("crash point {at}: second call: {e}"))
                        }
                        Err(e) => panic!("crash point {at}: second call, marked backup: {e}"),
                    };
                    let again = again.unwrap_or_else(|| panic!("crash point {at}"));
                    if marked {
                        retried += 1;
                        assert!(again.incremental(), "crash point {at}");
                    }
                    assert!(
                        db.is_enabled(nex_db::Feature::ValueFiles),
                        "crash point {at}"
                    );
                    assert_eq!(
                        db.value_files_backup().map(|(_, p)| p),
                        Some(again.position()),
                        "crash point {at}"
                    );
                }
                large_page_in(&db, "/after");
                db.compact()
                    .unwrap_or_else(|e| panic!("crash point {at}: compact: {e}"));
            }
            let mut after = pages;
            after.push(Ack::Page("site".to_owned(), "/after".to_owned()));
            check(&db_dir, &after).unwrap_or_else(|e| panic!("crash point {at}: after: {e}"));
            if finished {
                break;
            }
            at += 1;
        }
        assert!(at > 10, "only {at} crash points");
        assert!(
            retried > 0,
            "no stop fell between the backup and the switch"
        );
        println!(
            "{at} crash points of the switch to value files checked; {retried} stopped between its backup and its commit"
        );
    }

    /// Whatever point a crash stops a backup at, the backup directory
    /// restores every commit the last backup that returned holds, and the
    /// next backup into it works: a later backup copies commits before
    /// writes wait, and a crash there or anywhere after leaves an archive
    /// that still ends on a whole commit.
    #[test]
    fn test_every_crash_point_of_a_backup_leaves_one_that_restores() {
        let _serial = super::serial();
        let mut at = 1;
        loop {
            let dir = TempDir::new(&format!("backup-{at}"));
            let run = run_child(&dir.0, "backup", &[("NEX_CRASH_AT", at.to_string())]);
            assert!(
                run.code == Some(0) || run.code == Some(CRASHED),
                "crash point {at}: the workload failed: {:?} ({:?})",
                run.failure,
                run.code
            );
            let finished = run.code == Some(0);
            let backup = dir.0.join("backup");
            // The pages acknowledged before the last backup that returned.
            let last = run.acks.iter().rposition(|a| matches!(a, Ack::Backup(_)));
            if let Some(i) = last {
                let Ack::Backup(position) = run.acks[i] else {
                    unreachable!()
                };
                let into = dir.0.join("restored");
                let got = nex_db::restore(&backup, &into, nex_db::RestorePoint::Latest)
                    .unwrap_or_else(|e| {
                        panic!("crash point {at}: the backup did not restore: {e}")
                    });
                assert!(
                    got.get() >= position,
                    "crash point {at}: {got:?} < {position}"
                );
                let pages: Vec<Ack> = run.acks[..i]
                    .iter()
                    .filter(|a| matches!(a, Ack::Page(..)))
                    .cloned()
                    .collect();
                check(&into, &pages).unwrap_or_else(|e| panic!("crash point {at}: restored: {e}"));
                newest_signs_in(&into, &run.acks[..i], at);
                let back = Database::open(&into).unwrap();
                realm_accounts_read(&back, &run.acks[..i], true, at);
                realm_accounts_read(&back, &run.acks, false, at);
            }
            if let Some(i) = run.acks.iter().position(|a| matches!(a, Ack::Fresh(_))) {
                let Ack::Fresh(position) = run.acks[i] else {
                    unreachable!()
                };
                let into = dir.0.join("restored-fresh");
                let got = nex_db::restore(dir.0.join("fresh"), &into, nex_db::RestorePoint::Latest)
                    .unwrap_or_else(|e| {
                        panic!("crash point {at}: the fresh backup did not restore: {e}")
                    });
                assert!(
                    got.get() >= position,
                    "crash point {at}: {got:?} < {position}"
                );
                let pages: Vec<Ack> = run.acks[..i]
                    .iter()
                    .filter(|a| matches!(a, Ack::Page(..)))
                    .cloned()
                    .collect();
                check(&into, &pages)
                    .unwrap_or_else(|e| panic!("crash point {at}: restored fresh: {e}"));
                newest_signs_in(&into, &run.acks[..i], at);
            }
            // The database reopens, and the next backup into the same
            // directory works. A first backup the crash cut short leaves a
            // directory that is not a backup: it starts again in an empty one.
            // Once the fresh backup returned, the close's checkpoint may
            // drop the commits after the first directory's last backup:
            // the next one goes into the fresh directory.
            let fresh = run.acks.iter().any(|a| matches!(a, Ack::Fresh(_)));
            let (backup, last) = if fresh {
                (dir.0.join("fresh"), Some(0))
            } else {
                (backup, last)
            };
            let db = Database::open(dir.0.join("db"))
                .unwrap_or_else(|e| panic!("crash point {at}: the database did not reopen: {e}"));
            let info = match db.backup(&backup) {
                Ok(info) => info,
                Err(_) if last.is_none() => {
                    std::fs::remove_dir_all(&backup).unwrap();
                    db.backup(&backup).unwrap()
                }
                Err(e) => panic!("crash point {at}: the next backup failed: {e}"),
            };
            // A backup can be whole and the crash come before it returned.
            assert!(info.incremental() || last.is_none(), "crash point {at}");
            assert_eq!(info.position(), db.position(), "crash point {at}");
            drop(db);
            let again = dir.0.join("again");
            let got = nex_db::restore(&backup, &again, nex_db::RestorePoint::Latest)
                .unwrap_or_else(|e| panic!("crash point {at}: after the next backup: {e}"));
            assert_eq!(got, info.position(), "crash point {at}");
            newest_signs_in(&again, &run.acks, at);
            let back = Database::open(&again).unwrap();
            realm_accounts_read(&back, &run.acks, true, at);
            if finished {
                break;
            }
            at += 1;
        }
        assert!(at > 20, "only {at} crash points");
        println!("{at} crash points of a backup checked");
    }

    /// The child: open the restored database at `dir` (its first open,
    /// which checks what the restore read and writes its state record),
    /// stopping at crash point `NEX_CRASH_AT`, then publish a page.
    pub(super) fn first_open_child(dir: &Path) {
        let at: u64 = std::env::var("NEX_CRASH_AT").unwrap().parse().unwrap();
        let mut scope = failpoint::global_scope();
        let _ = scope.arm("nex.crash", When::Nth(at), Action::Error(ErrorKind::Other));
        let db = Database::open(dir).unwrap();
        page_in(&db, "site", "/after");
        std::process::exit(0);
    }

    /// Whatever point a crash stops a restored database's first open at,
    /// the next open checks it again and opens it with every commit the
    /// backup held.
    #[test]
    fn test_every_crash_point_of_a_restored_first_open() {
        let _serial = super::serial();
        let made = TempDir::new("first-open-made");
        let backup = made.0.join("backup");
        let pages = vec![
            Ack::Page("site".to_owned(), "/p0".to_owned()),
            Ack::Page("docs".to_owned(), "/d0".to_owned()),
        ];
        {
            let db = Database::open(made.0.join("db")).unwrap();
            session_in(&db, "users", "u0@example.com");
            page_in(&db, "site", "/p0");
            space(&db, "docs");
            page_in(&db, "docs", "/d0");
            let _ = db.backup(&backup).unwrap();
        }
        let mut at = 1;
        loop {
            let dir = TempDir::new(&format!("first-open-{at}"));
            let into = dir.0.join("restored");
            let _ = nex_db::restore(&backup, &into, nex_db::RestorePoint::Latest).unwrap();
            let run = run_child(&into, "first-open", &[("NEX_CRASH_AT", at.to_string())]);
            assert!(
                run.code == Some(0) || run.code == Some(CRASHED),
                "crash point {at}: the first open failed: {:?} ({:?})",
                run.failure,
                run.code
            );
            check(&into, &pages).unwrap_or_else(|e| panic!("crash point {at}: {e}"));
            assert!(
                !into.join("auth").join("restored").exists(),
                "crash point {at}: the restore's file stayed"
            );
            if run.code == Some(0) {
                break;
            }
            at += 1;
        }
        assert!(at > 5, "only {at} crash points");
        println!("{at} crash points of a restored first open checked");
    }

    /// The child: `reauthenticate` the directory at `dir`, stopping at
    /// crash point `NEX_CRASH_AT`.
    pub(super) fn reauthenticate_child(dir: &Path) {
        let at: u64 = std::env::var("NEX_CRASH_AT").unwrap().parse().unwrap();
        let mut scope = failpoint::global_scope();
        let _ = scope.arm("nex.crash", When::Nth(at), Action::Error(ErrorKind::Other));
        let _ = nex_db::reauthenticate(dir, nex_db::Keys::default()).unwrap();
        std::process::exit(0);
    }

    /// Whatever point a crash stops `reauthenticate` at, on a database
    /// 0.9.55 wrote, the directory is either not accepted yet (a second
    /// call accepts it) or accepted, and opens with what it held.
    #[test]
    fn test_every_crash_point_of_reauthenticate() {
        let _serial = super::serial();
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("erasure-0.9.55");
        let mut at = 1;
        loop {
            let dir = TempDir::new(&format!("reauthenticate-{at}"));
            copy_tree(&fixture, &dir.0);
            let run = run_child(
                &dir.0,
                "reauthenticate",
                &[("NEX_CRASH_AT", at.to_string())],
            );
            assert!(
                run.code == Some(0) || run.code == Some(CRASHED),
                "crash point {at}: reauthenticate failed: {:?} ({:?})",
                run.failure,
                run.code
            );
            match nex_db::reauthenticate(&dir.0, nex_db::Keys::default()) {
                Ok(_) | Err(nex_db::Error::AlreadyAuthenticated) => {}
                Err(e) => panic!("crash point {at}: the second call: {e}"),
            }
            let db = Database::open(&dir.0)
                .unwrap_or_else(|e| panic!("crash point {at}: the open after: {e}"));
            assert!(
                matches!(
                    db.auth()
                        .verify_password("ann@example.com", "correct horse battery staple"),
                    Ok(nex_db::PasswordCheck::Verified(_))
                ),
                "crash point {at}"
            );
            drop(db);
            if run.code == Some(0) {
                break;
            }
            at += 1;
        }
        assert!(at > 5, "only {at} crash points");
        println!("{at} crash points of reauthenticate checked");
    }

    /// A copy of the directory tree `from` at `to`.
    fn copy_tree(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for entry in std::fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let to = to.join(entry.file_name());
            if entry.path().is_dir() {
                copy_tree(&entry.path(), &to);
            } else {
                let _ = std::fs::copy(entry.path(), to).unwrap();
            }
        }
    }

    #[test]
    fn test_every_crash_point_leaves_a_database_that_opens() {
        let _serial = super::serial();
        let mut at = 1;
        loop {
            let dir = TempDir::new(&format!("sweep-{at}"));
            let run = run_child(&dir.0, "sweep", &[("NEX_CRASH_AT", at.to_string())]);
            assert!(
                run.code == Some(0) || run.code == Some(CRASHED),
                "crash point {at}: the workload failed: {:?} ({:?})",
                run.failure,
                run.code
            );
            let finished = run.code == Some(0);
            let mut acks = run.acks;
            // Reopened after the crash, written, and killed again before
            // anything closed the database cleanly.
            let touch = run_child(&dir.0, "touch", &[]);
            assert_eq!(
                touch.code,
                Some(0),
                "crash point {at}: the database did not reopen: {:?}",
                touch.failure
            );
            acks.extend(touch.acks);
            check(&dir.0, &acks).unwrap_or_else(|e| panic!("crash point {at}: {e}"));
            if finished {
                break;
            }
            at += 1;
        }
        // The workload passes every kind of crash point many times over.
        assert!(at > 40, "only {at} crash points");
        println!("{at} crash points checked");
    }
}
