//! Crash points with split auth: the auth engines in a process of their
//! own, stopped at every crash point of either process.
//!
//! This binary is the parent, the application process the parent starts
//! as a child, and the auth process the child starts: `main` hands over to
//! `serve_auth_process` when it was started as one. A child does the work
//! and ends with `std::process::exit`, so nothing closes the database. The
//! parent reopens the directory, once with split auth and once without,
//! and checks that it opens and holds every commit the child acknowledged.
//!
//! Built with `RUSTFLAGS="--cfg outage"`; without it the test does
//! nothing. One pass stops the application process at each of its crash
//! points in turn (`NEX_CRASH_APP_AT`), the other the auth process at each
//! of its own (`NEX_CRASH_AUTH_AT`, which the auth process inherits).

use std::{
    env,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use nex_db::{
    AuthMode, DEFAULT_SITE, Database, Entity, Keys, RealmPolicy, SessionSpec, Validation,
};

const PASSWORD: &str = "crash test password";

/// Exit code of a process stopped at a crash point.
const CRASHED: i32 = 86;
/// Exit code of a child that failed.
const FAILED: i32 = 87;
/// The file the auth process leaves in the database's directory when it
/// stops at a crash point, so the parent can tell its stop from a failure
/// of the application process.
const AUTH_STOPPED: &str = "auth-stopped";

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(env::temp_dir().join(format!(
            "nex-db-crash-split-{name}-{}-{}",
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
    Realm(String),
    Session(String, String),
    Page(String),
}

impl Ack {
    fn line(&self) -> String {
        match self {
            Ack::Realm(name) => format!("ACK realm {name}"),
            Ack::Session(realm, token) => format!("ACK session {realm} {token}"),
            Ack::Page(path) => format!("ACK page {path}"),
        }
    }

    fn parse(line: &str) -> Option<Ack> {
        let line = &line[line.find("ACK ")?..];
        let mut words = line.split_whitespace().skip(1);
        let kind = words.next()?;
        let a = words.next()?.to_owned();
        Some(match kind {
            "realm" => Ack::Realm(a),
            "session" => Ack::Session(a, words.next()?.to_owned()),
            "page" => Ack::Page(a),
            _ => return None,
        })
    }
}

fn say(ack: &Ack) {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{}", ack.line()).unwrap();
    out.flush().unwrap();
}

/// The key the workload re-keys to.
fn next_key(dir: &Path) -> Keys {
    Keys::file(dir.join("next.key"))
}

/// Open `dir` with split auth or without, with the directory's key or,
/// after a re-key went through, the next one.
fn open(dir: &Path, split: bool) -> nex_db::Result<Database> {
    let builder = |keys: Option<Keys>| {
        let mut builder = Database::builder(dir);
        if let Some(keys) = keys {
            builder = builder.keys(keys);
        }
        if split {
            builder = builder.auth(AuthMode::separate_process());
        }
        builder
    };
    match builder(None).open() {
        Ok(db) => Ok(db),
        Err(_) if dir.join("next.key").exists() => builder(Some(next_key(dir))).open(),
        Err(err) => Err(err),
    }
}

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

fn page_in(db: &Database, path: &str) {
    db.commit(|tx| {
        let rid = tx
            .content()
            .create(Entity::new("page").field("title", path).path(path))?;
        let _ = tx.content().publish(rid)?;
        Ok(())
    })
    .unwrap();
    say(&Ack::Page(path.to_owned()));
}

/// What the swept child does, with split auth: a run that ends with a clean
/// close, a run that defines a realm, then a run that checkpoints after
/// every commit, seals, writes content while sealed, unseals, re-keys, and
/// writes under the new key. Every step of it reaches the auth process.
fn workload(dir: &Path) {
    {
        let db = open(dir, true).unwrap();
        session_in(&db, "users", "u0@example.com");
        page_in(&db, "/p0");
    }
    {
        let db = open(dir, true).unwrap();
        db.define_realm("staff", RealmPolicy::new()).unwrap();
        say(&Ack::Realm("staff".to_owned()));
        session_in(&db, "staff", "s0@example.com");
    }
    let db = Database::builder(dir)
        .auth(AuthMode::separate_process())
        .checkpoint_every(1)
        .open()
        .unwrap();
    session_in(&db, "users", "u1@example.com");
    page_in(&db, "/p1");
    db.seal().unwrap();
    page_in(&db, "/p2");
    db.unseal().unwrap();
    session_in(&db, "staff", "s1@example.com");
    db.rekey(next_key(dir)).unwrap();
    session_in(&db, "staff", "s2@example.com");
    session_in(&db, "users", "u2@example.com");
    page_in(&db, "/p3");
}

/// After a stop: reopen with split auth, unseal (a stop during a seal may
/// leave the database sealed), commit, and end without closing.
fn touch(dir: &Path) {
    let db = open(dir, true).unwrap();
    db.unseal().unwrap();
    session_in(&db, "users", "t0@example.com");
    page_in(&db, "/touched");
}

/// Open `dir` and check every acknowledgement in `acks`.
fn check(dir: &Path, acks: &[Ack], split: bool) -> Result<(), String> {
    let db = open(dir, split).map_err(|e| format!("open (split {split}): {e}"))?;
    // A stop during a seal or an unseal may leave the database sealed.
    db.unseal().map_err(|e| format!("unseal: {e}"))?;
    for ack in acks {
        let found = match ack {
            Ack::Realm(name) => db.auth_realm(name).is_ok(),
            Ack::Session(realm, token) => matches!(
                db.auth_realm(realm).and_then(|auth| auth.validate(token)),
                Ok(Validation::Valid(_))
            ),
            Ack::Page(path) => matches!(db.content().resolve(DEFAULT_SITE, path), Ok(Some(_))),
        };
        if !found {
            return Err(format!(
                "lost after reopening (split {split}): {}",
                ack.line()
            ));
        }
    }
    Ok(())
}

/// How a child ended.
struct Ended {
    code: Option<i32>,
    acks: Vec<Ack>,
    failure: Option<String>,
}

fn run_child(dir: &Path, step: &str, envs: &[(&str, String)]) -> Ended {
    let mut command = Command::new(env::current_exe().unwrap());
    for (key, value) in envs {
        let _ = command.env(key, value);
    }
    let mut child = command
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

/// Arm the crash point `nex.crash` at its `var`th pass, when `var` is set:
/// the process stops there (see the panic hooks below).
#[cfg(outage)]
fn arm(var: &str) -> Option<outage::failpoint::Scope> {
    use outage::failpoint::{self, Action, When};
    let at: u64 = env::var(var).ok()?.parse().unwrap();
    let mut scope = failpoint::global_scope();
    let _ = scope.arm(
        "nex.crash",
        When::Nth(at),
        Action::Error(std::io::ErrorKind::Other),
    );
    Some(scope)
}

/// The auth process: armed when the sweep stops it, and served.
fn auth_process() -> bool {
    if env::var_os("NEX_DB_AUTH_PROCESS").is_none() {
        return false;
    }
    #[cfg(outage)]
    let _scope = arm("NEX_CRASH_AUTH_AT");
    std::panic::set_hook(Box::new(|info| {
        if info.to_string().contains("`nex.crash`") {
            if let Some(dir) = env::var_os("NEX_CRASH_CHILD") {
                let _ = std::fs::write(Path::new(&dir).join(AUTH_STOPPED), b"");
            }
            std::process::exit(CRASHED);
        }
        std::process::exit(FAILED);
    }));
    nex_db::serve_auth_process().unwrap()
}

/// The application process: one step, ended without closing.
fn child(dir: &Path, step: &str) {
    #[cfg(outage)]
    let _scope = arm("NEX_CRASH_APP_AT");
    std::panic::set_hook(Box::new(|info| {
        let text = info.to_string();
        if text.contains("`nex.crash`") {
            std::process::exit(CRASHED);
        }
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "FAILED {}", text.replace('\n', " "));
        let _ = out.flush();
        std::process::exit(FAILED);
    }));
    match step {
        "sweep" => workload(dir),
        "touch" => touch(dir),
        other => panic!("unknown step {other}"),
    }
    std::process::exit(0);
}

/// Stop the process `var` names at each crash point in turn, and check
/// the directory after each stop. Returns the number of points.
fn sweep(var: &str, process: &str) -> u64 {
    let mut at = 1;
    loop {
        let dir = TempDir::new(&format!("{process}-{at}"));
        let run = run_child(&dir.0, "sweep", &[(var, at.to_string())]);
        let auth_stopped = dir.0.join(AUTH_STOPPED).exists();
        // The auth process stopped: the application process sees its
        // channel close and fails, which is the stop this pass stands for.
        let stopped = run.code == Some(CRASHED) || (auth_stopped && run.code == Some(FAILED));
        assert!(
            run.code == Some(0) || stopped,
            "{process} crash point {at}: the workload failed: {:?} ({:?})",
            run.failure,
            run.code
        );
        let finished = run.code == Some(0) && !auth_stopped;
        let mut acks = run.acks;
        let touch = run_child(&dir.0, "touch", &[]);
        assert_eq!(
            touch.code,
            Some(0),
            "{process} crash point {at}: the database did not reopen: {:?}",
            touch.failure
        );
        acks.extend(touch.acks);
        for split in [true, false] {
            check(&dir.0, &acks, split)
                .unwrap_or_else(|e| panic!("{process} crash point {at}: {e}"));
        }
        if finished {
            return at;
        }
        at += 1;
    }
}

fn main() {
    if auth_process() {
        return;
    }
    if let (Ok(dir), Ok(step)) = (env::var("NEX_CRASH_CHILD"), env::var("NEX_CRASH_STEP")) {
        child(Path::new(&dir), &step);
        return;
    }
    if !cfg!(outage) {
        println!("crash points not built: run with RUSTFLAGS=\"--cfg outage\"");
        return;
    }
    // `cargo test -- --list` and filters: one test here.
    if env::args().any(|arg| arg == "--list") {
        println!("crash_split: test");
        return;
    }
    let app = sweep("NEX_CRASH_APP_AT", "app");
    println!("{app} crash points of the application process checked");
    let auth = sweep("NEX_CRASH_AUTH_AT", "auth");
    println!("{auth} crash points of the auth process checked");
    assert!(
        app > 20,
        "only {app} crash points in the application process"
    );
    assert!(auth > 5, "only {auth} crash points in the auth process");
}
