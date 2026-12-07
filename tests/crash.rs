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
}

impl Ack {
    fn line(&self) -> String {
        match self {
            Ack::Realm(name) => format!("ACK realm {name}"),
            Ack::Session(realm, token) => format!("ACK session {realm} {token}"),
            Ack::Space(name) => format!("ACK space {name}"),
            Ack::Page(space, path) => format!("ACK page {space} {path}"),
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
/// went through, the next one.
fn open_db(dir: &Path) -> nex_db::Result<Database> {
    Database::open(dir).or_else(|_| Database::builder(dir).keys(next_key(dir)).open())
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
        // After a crash: reopen, commit, and a kill.
        "touch" => {
            let db = open_db(dir).unwrap();
            page_in(&db, "site", "/touched");
            std::process::exit(0);
        }
        #[cfg(outage)]
        "sweep" => sweep::child(dir),
        #[cfg(outage)]
        "convert" => sweep::convert_child(dir),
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
    use outage::failpoint::{self, Action, When};

    use super::{
        Ack, CRASHED, TempDir, check, page_in, realm, run_child, session_in, space,
    };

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
        let _ = scope.arm("nex.crash", When::Nth(at), Action::Panic);
        workload(dir);
        std::process::exit(0);
    }

    /// Copy the database 0.9.17 wrote (`tests/fixtures/content-0.9.17`),
    /// its content in plaintext, to `to`.
    fn fixture(to: &Path) {
        fn copy(from: &Path, to: &Path) {
            std::fs::create_dir_all(to).unwrap();
            for entry in std::fs::read_dir(from).unwrap() {
                let path = entry.unwrap().path();
                let target = to.join(path.file_name().unwrap());
                if path.is_dir() {
                    copy(&path, &target);
                } else {
                    let _ = std::fs::copy(&path, &target).unwrap();
                }
            }
        }
        copy(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/content-0.9.17"),
            to,
        );
    }

    /// What the conversion sweep's child does, on a copy of the fixture: the
    /// conversion through checkpoints after every commit, a seal of what is
    /// left at once, and a re-key that seals it all again.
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
        let _ = scope.arm("nex.crash", When::Nth(at), Action::Panic);
        convert(dir);
        std::process::exit(0);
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
    fn test_every_crash_point_of_a_conversion_leaves_a_database_that_opens() {
        let _serial = super::serial();
        let mut at = 1;
        loop {
            let dir = TempDir::new(&format!("convert-{at}"));
            fixture(&dir.0);
            let run = run_child(&dir.0, "convert", &[("NEX_CRASH_AT", at.to_string())]);
            assert!(
                run.code == Some(0) || run.code == Some(CRASHED),
                "crash point {at}: the conversion failed: {:?} ({:?})",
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
            // Whatever the crash interrupted finishes: the conversion, and
            // a re-key down to retiring its previous keys.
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
        println!("{at} crash points of a conversion checked");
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
