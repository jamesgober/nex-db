//! A restored database's removals: nothing is served while they wait,
//! and the end of the pass that applies them holds whatever stops it.
#![cfg(all(feature = "auth", feature = "content"))]

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use nex_db::{
    AccountId, ApiKeyCheck, Database, Entity, Error, Observer, Purpose, RestorePoint,
    SecurityEvent, SessionSpec, Validation,
};

const PASSWORD: &str = "correct horse battery staple";

struct TempDir(PathBuf);
impl TempDir {
    fn new(name: &str) -> Self {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        TempDir(std::env::temp_dir().join(format!("nex-db-pass-{name}-{}-{n}", std::process::id())))
    }
    fn at(&self, n: &str) -> PathBuf {
        self.0.join(n)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Made {
    into: PathBuf,
    ids: Vec<AccountId>,
    tokens: Vec<String>,
    key: String,
    reset: String,
}

/// Restored to a point before: token 0 revoked alone, a reset token used,
/// an API key revoked, everyone else signed out everywhere.
fn restored(t: &TempDir, accounts: usize, sealed: bool) -> Made {
    let (dir, backup, into) = (t.at("db"), t.at("backup"), t.at("restored"));
    let mut m = Made {
        into: into.clone(),
        ids: Vec::new(),
        tokens: Vec::new(),
        key: String::new(),
        reset: String::new(),
    };
    let point = {
        let mut db = Database::open(&dir).unwrap();
        let hash = db.auth().hash_password(PASSWORD).unwrap();
        for n in 0..accounts {
            let id = db
                .auth()
                .create_account(&format!("u{n}@example.com"), &hash)
                .unwrap();
            let token = db.auth().issue_session(id, SessionSpec::web()).unwrap();
            m.tokens.push(token.as_str().to_owned());
            m.ids.push(id);
        }
        let reset = db
            .auth()
            .single_use_token(Purpose::ResetPassword, m.ids[0], Duration::from_secs(3600))
            .unwrap();
        m.reset.push_str(reset.as_str());
        // Closed and opened: the session checkpoint the backup copies
        // holds every session, or a directory marked sealed by hand opens
        // without them and nothing below would be served in any case.
        drop(db);
        db = Database::open(&dir).unwrap();
        // Last before the point, and it writes the account store: a commit
        // the store's mark is behind cannot be replayed by a sealed open.
        let k = db.auth().create_api_key(m.ids[0], &["a"], None).unwrap();
        m.key.push_str(k.as_str());
        let point = db.backup(&backup).unwrap().position();
        for id in &m.ids[1..] {
            let _ = db.auth().revoke_all(*id).unwrap();
        }
        assert!(db.auth().revoke_api_key(k.id()).unwrap());
        assert!(
            db.auth()
                .redeem(&m.reset, Purpose::ResetPassword)
                .unwrap()
                .is_some()
        );
        assert!(db.auth().revoke(&m.tokens[0]).unwrap());
        let _ = db.backup(&backup).unwrap();
        point
    };
    let _ = nex_db::restore(&backup, &into, RestorePoint::Position(point)).unwrap();
    if sealed {
        std::fs::write(into.join("auth").join("sealed"), b"sealed\n").unwrap();
    }
    m
}

fn session_valid(db: &Database, token: &str) -> bool {
    matches!(db.auth().validate(token), Ok(Validation::Valid(_)))
}
fn key_valid(db: &Database, key: &str) -> bool {
    matches!(
        db.auth().validate_api_key(key),
        Ok(ApiKeyCheck::Valid { .. })
    )
}

/// A token whose text is slow to come: stands for a thread the system set
/// aside between the gate and the lookup.
struct Slow<'a> {
    text: &'a str,
    mark: &'a Path,
    asked: &'a AtomicU32,
}
impl AsRef<str> for Slow<'_> {
    fn as_ref(&self) -> &str {
        if self.asked.fetch_add(1, Ordering::SeqCst) == 0 {
            let until = Instant::now() + Duration::from_secs(20);
            while self.mark.exists() && Instant::now() < until {
                std::hint::spin_loop();
            }
            // The mark goes just before auth commits are taken again.
            std::thread::sleep(Duration::from_millis(3));
        }
        self.text
    }
}

/// A call that asked the gate before the unseal and goes on after it: a
/// session revoked after the point is rotated, and no new token is good
/// after the unseal answers `Ok`.
#[test]
fn test_a_rotate_past_the_gate_before_the_unseal() {
    let t = TempDir::new("rotate");
    let m = restored(&t, 400, true);
    let db = Database::open(&m.into).unwrap();
    let mark = m.into.join("auth").join("sealed");
    let asked = AtomicU32::new(0);
    let new = std::thread::scope(|s| {
        let caller = s.spawn(|| {
            db.commit(|tx| {
                tx.auth().rotate(Slow {
                    text: &m.tokens[0],
                    mark: &mark,
                    asked: &asked,
                })
            })
        });
        while asked.load(Ordering::SeqCst) == 0 && !caller.is_finished() {
            std::thread::yield_now();
        }
        db.unseal().unwrap();
        caller.join().unwrap()
    });
    eprintln!("rotate answered {:?}", new.as_ref().map(|_| "a new token"));
    assert!(!db.is_sealed());
    assert!(!session_valid(&db, &m.tokens[0]));
    if let Ok(token) = new {
        assert!(
            !session_valid(&db, token.as_str()),
            "the revoked session lives on under its new token after the unseal"
        );
        panic!("served, though the pass ended it");
    }
}

/// The same with a password reset link used after the point.
#[test]
fn test_a_redeem_past_the_gate_before_the_unseal() {
    let t = TempDir::new("redeem");
    let m = restored(&t, 400, true);
    let db = Database::open(&m.into).unwrap();
    let mark = m.into.join("auth").join("sealed");
    let asked = AtomicU32::new(0);
    let got = std::thread::scope(|s| {
        let caller = s.spawn(|| {
            db.commit(|tx| {
                tx.auth().redeem(
                    Slow {
                        text: &m.reset,
                        mark: &mark,
                        asked: &asked,
                    },
                    Purpose::ResetPassword,
                )
            })
        });
        while asked.load(Ordering::SeqCst) == 0 && !caller.is_finished() {
            std::thread::yield_now();
        }
        db.unseal().unwrap();
        caller.join().unwrap()
    });
    assert!(
        !matches!(got, Ok(Some(_))),
        "a used reset link worked again"
    );
}

/// Plain calls beside the unseal: none is served.
#[test]
fn test_plain_calls_beside_the_unseal() {
    let t = TempDir::new("plain");
    let m = restored(&t, 3, true);
    let served = AtomicU32::new(0);
    let started = Instant::now();
    let mut rounds = 0;
    while started.elapsed() < Duration::from_secs(30) && rounds < 40 {
        rounds += 1;
        let into = t.at(&format!("r{rounds}"));
        copy_dir(&m.into, &into);
        let db = Database::open(&into).unwrap();
        let stop = AtomicBool::new(false);
        std::thread::scope(|s| {
            for _ in 0..3 {
                let _ = s.spawn(|| {
                    while !stop.load(Ordering::Relaxed) {
                        if session_valid(&db, &m.tokens[1]) || key_valid(&db, &m.key) {
                            let _ = served.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
            db.unseal().unwrap();
            stop.store(true, Ordering::Relaxed);
        });
        drop(db);
        let _ = std::fs::remove_dir_all(&into);
    }
    eprintln!(
        "{rounds} unseals, served {}",
        served.load(Ordering::Relaxed)
    );
    assert_eq!(served.load(Ordering::Relaxed), 0);
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().map(|e| e.unwrap()) {
        let at = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &at);
        } else {
            let _ = std::fs::copy(e.path(), at).unwrap();
        }
    }
}

/// A backup of a sealed restored database whose removals still wait.
#[test]
fn test_a_backup_while_sealed_with_removals_waiting() {
    let t = TempDir::new("backup-sealed");
    let m = restored(&t, 3, true);
    {
        let db = Database::open(&m.into).unwrap();
        assert!(db.is_sealed());
        if matches!(db.backup(t.at("second")), Err(Error::Invalid { .. })) {
            assert!(!t.at("second").exists());
            return;
        }
    }
    let again = t.at("again");
    let _ = nex_db::restore(t.at("second"), &again, RestorePoint::Latest).unwrap();
    assert!(!again.join("core").join("reapply").exists());
    let db = Database::open(&again).unwrap();
    db.unseal().unwrap();
    eprintln!(
        "api key valid {}, session valid {}",
        key_valid(&db, &m.key),
        session_valid(&db, &m.tokens[1])
    );
    assert!(!key_valid(&db, &m.key), "the revoked key is back");
}

/// A backup made while the pass fails: told of the error, an observer
/// backs up (any thread could in that window). The keys are held and the
/// files say unsealed. Returns the restored directory of that backup.
#[cfg(windows)]
fn backup_in_the_window(t: &TempDir) -> Option<(Arc<Database>, Made, PathBuf)> {
    let m = restored(t, 3, true);
    let to = t.at("second");
    let said = Arc::new(Mutex::new(None));
    let (s, once) = (Arc::clone(&said), AtomicBool::new(false));
    let db = observed(&m.into, move |db, what| {
        if what == "Unsealed" && !once.swap(true, Ordering::SeqCst) {
            *s.lock().unwrap() = Some(db.backup(&to).map(|b| b.position()));
        }
    });
    let held = hold(&a_file_in(&m.into.join("core").join("reapply")), 0);
    eprintln!(
        "unseal with the records unreadable: {:?}",
        db.unseal().map_err(|e| e.to_string())
    );
    drop(held);
    eprintln!("backup in the window: {:?}", said.lock().unwrap());
    if matches!(*said.lock().unwrap(), Some(Err(Error::Invalid { .. }))) {
        assert!(
            !t.at("second").exists(),
            "refused, and something was written"
        );
        return None;
    }
    let into = t.at("again");
    let _ = nex_db::restore(t.at("second"), &into, RestorePoint::Latest).unwrap();
    assert!(!into.join("auth").join("sealed").exists());
    assert!(!into.join("core").join("reapply").exists());
    Some((db, m, into))
}

#[cfg(windows)]
#[test]
fn test_a_backup_in_the_window_of_the_pass() {
    let t = TempDir::new("backup-window");
    let Some((_db, m, into)) = backup_in_the_window(&t) else {
        return;
    };
    let db = Database::open(&into).unwrap();
    let (key, session) = (key_valid(&db, &m.key), session_valid(&db, &m.tokens[1]));
    eprintln!(
        "restored, sealed {}: key valid {key}, session valid {session}",
        db.is_sealed()
    );
    assert!(!key && !session, "what was revoked is back");
}

/// The replica seeded from such a backup.
#[cfg(windows)]
#[test]
fn test_a_replica_seeded_while_removals_wait() {
    let t = TempDir::new("replica-seeded");
    let Some((db, m, dir)) = backup_in_the_window(&t) else {
        return;
    };
    let replica = Database::builder(&dir).open_replica().unwrap();
    let valid = || {
        matches!(
            replica.auth().validate_api_key(&m.key),
            Ok(ApiKeyCheck::Valid { .. })
        )
    };
    let before = valid();
    let _ = db.unseal();
    eprintln!("primary sealed {}", db.is_sealed());
    let mut shipment = Vec::new();
    let _ = db.ship(replica.position(), &mut shipment).unwrap();
    let _ = replica.receive(&mut shipment.as_slice()).unwrap();
    let after = valid();
    eprintln!("replica: revoked key valid before the pass is shipped {before}, after {after}");
    assert!(!after);
    assert!(!before, "the replica serves a revoked key");
}

/// The setup is not empty: with the pass's records taken away, both the
/// revoked key and the ended session are served after the unseal.
#[test]
fn test_the_setup_would_serve_them() {
    let t = TempDir::new("setup");
    let m = restored(&t, 3, true);
    std::fs::remove_dir_all(m.into.join("core").join("reapply")).unwrap();
    let db = Database::open(&m.into).unwrap();
    db.unseal().unwrap();
    assert!(key_valid(&db, &m.key));
    assert!(session_valid(&db, &m.tokens[1]) && session_valid(&db, &m.tokens[0]));
}

/// Without a hand-made mark: a pass that fails leaves the mark, so what
/// the database itself does leads to the same backup.
#[test]
fn test_can_a_sealed_base_carry_removals_by_the_api_alone() {
    let t = TempDir::new("api-alone");
    let db = Database::open(t.at("db")).unwrap();
    let id = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let k = db.auth().create_api_key(id, &["a"], None).unwrap();
    db.seal().unwrap();
    let _ = db.backup(t.at("backup")).unwrap();
    db.unseal().unwrap();
    assert!(db.auth().revoke_api_key(k.id()).unwrap());
    let later = db.backup(t.at("backup"));
    eprintln!("later backup over a sealed base: {later:?}");
    assert!(later.is_err());
}

struct Calls<F: Fn(&Database, &str) + Send + Sync>(Arc<OnceLock<Weak<Database>>>, F);
impl<F: Fn(&Database, &str) + Send + Sync + 'static> Calls<F> {
    fn call(&self, what: &str) {
        if let Some(db) = self.0.get().and_then(Weak::upgrade) {
            (self.1)(&db, what);
        }
    }
}
impl<F: Fn(&Database, &str) + Send + Sync + 'static> Observer for Calls<F> {
    fn on_commit(&self, _: &nex_db::CommitInfo) {
        self.call("commit");
    }
    fn on_error(&self, _: &Error) {
        self.call("error");
    }
    fn on_security_event(&self, e: &SecurityEvent) {
        self.call(&format!("{e:?}"));
    }
}

fn observed<F: Fn(&Database, &str) + Send + Sync + 'static>(dir: &Path, f: F) -> Arc<Database> {
    let slot = Arc::new(OnceLock::new());
    let db = Arc::new(
        Database::builder(dir)
            .observer(Calls(Arc::clone(&slot), f))
            .open()
            .unwrap(),
    );
    slot.set(Arc::downgrade(&db)).unwrap();
    db
}

/// An observer that panics when told of the pass's commit.
#[test]
fn test_an_observer_that_panics_in_the_pass() {
    let t = TempDir::new("panic");
    let m = restored(&t, 3, true);
    let once = Arc::new(AtomicBool::new(false));
    let o = Arc::clone(&once);
    let db = observed(&m.into, move |_, what| {
        if what == "commit" && !o.swap(true, Ordering::SeqCst) {
            panic!("the observer");
        }
    });
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| db.unseal()));
    assert!(caught.is_err());
    assert!(!session_valid(&db, &m.tokens[1]) && !key_valid(&db, &m.key));
    eprintln!("after the panic: is_sealed {}", db.is_sealed());
    db.unseal().unwrap();
    assert!(!db.is_sealed());
    assert!(!session_valid(&db, &m.tokens[1]) && !key_valid(&db, &m.key));
    let _ = db.auth().sign_up("new@example.com", PASSWORD).unwrap();
}

/// An observer that unseals, seals and defines a realm when told.
#[test]
fn test_an_observer_that_unseals_and_defines_realms_in_the_pass() {
    let t = TempDir::new("nested");
    let m = restored(&t, 3, true);
    let said = Arc::new(Mutex::new(Vec::new()));
    let s = Arc::clone(&said);
    let (token, key) = (m.tokens[1].clone(), m.key.clone());
    let depth = Arc::new(AtomicU32::new(0));
    let db = observed(&m.into, move |db, what| {
        if depth.fetch_add(1, Ordering::SeqCst) == 0 {
            let served = session_valid(db, &token) || key_valid(db, &key);
            let sealed = db.is_sealed();
            let realm = db.define_realm("staff", nex_db::RealmPolicy::new()).is_ok();
            let unsealed = db.unseal().map_err(|e| e.to_string());
            let served2 = session_valid(db, &token) || key_valid(db, &key);
            s.lock().unwrap().push(format!(
                "{what}: sealed {sealed}, realm {realm}, unseal {unsealed:?}"
            ));
            assert!(!served && !served2);
        }
        let _ = depth.fetch_sub(1, Ordering::SeqCst);
    });
    db.unseal().unwrap();
    eprintln!("{:#?}", said.lock().unwrap());
    assert!(!db.is_sealed());
    assert!(!session_valid(&db, &m.tokens[1]) && !key_valid(&db, &m.key));
}

#[cfg(windows)]
fn hold(path: &Path, share: u32) -> std::fs::File {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(share)
        .open(path)
        .unwrap()
}

#[cfg(windows)]
fn a_file_in(dir: &Path) -> PathBuf {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p.is_file())
        .unwrap()
}

/// An unseal called from inside a commit while another program holds one
/// of the files of the removals: whether its pass ends well (the held file
/// only keeps their removal for later) or fails and drops the keys,
/// nothing removed is served, then, after content writes and checkpoints,
/// or after the database is opened again.
#[cfg(windows)]
#[test]
fn test_keys_dropped_without_a_checkpoint_then_a_restart() {
    let t = TempDir::new("dropped");
    let m = restored(&t, 3, true);
    {
        let db = Database::open(&m.into).unwrap();
        let held = hold(&a_file_in(&m.into.join("core").join("reapply")), 1 | 2);
        let inner = db.commit(|_| Ok(db.unseal().map_err(|e| e.to_string())));
        eprintln!(
            "unseal inside a commit: {inner:?}, sealed {}",
            db.is_sealed()
        );
        assert!(!session_valid(&db, &m.tokens[1]) && !key_valid(&db, &m.key));
        for n in 0..50 {
            let _ = db
                .content()
                .create(Entity::new("page").path(format!("/p{n}")))
                .unwrap();
        }
        eprintln!("compact {:?}", db.compact());
        assert!(!session_valid(&db, &m.tokens[1]) && !key_valid(&db, &m.key));
        drop(held);
    }
    let db = Database::open(&m.into).unwrap();
    eprintln!("opened again, sealed {}", db.is_sealed());
    let _ = db.unseal();
    assert!(!session_valid(&db, &m.tokens[1]) && !key_valid(&db, &m.key));
}

/// Seal, unseal, re-key on several threads, while the pass and the mark
/// fail now and then. At the end nothing removed is served, and after an
/// `Ok` with everything quiet the database serves or says it is sealed.
#[cfg(windows)]
#[test]
fn test_seal_unseal_rekey_and_drop_on_threads() {
    use std::os::windows::fs::OpenOptionsExt;
    for round in 0..12 {
        let t = TempDir::new(&format!("threads-{round}"));
        let m = restored(&t, 20, true);
        let db = Database::open(&m.into).unwrap();
        let reapply = m.into.join("core").join("reapply");
        let mark_block = m.into.join("auth").join("sealed.next");
        let stop = AtomicBool::new(false);
        let served = AtomicU32::new(0);
        let oks = AtomicU32::new(0);
        std::thread::scope(|s| {
            let _ = s.spawn(|| {
                // The disk: refuses, then lets go.
                for _ in 0..15 {
                    let held = std::fs::read_dir(&reapply)
                        .ok()
                        .and_then(|mut d| d.next())
                        .and_then(|e| e.ok())
                        .map(|e| hold_opt(&e.path()));
                    // A file under the mark's next name that nobody else
                    // may touch: neither the mark nor its removal works.
                    let mark = std::fs::OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(false)
                        .share_mode(0)
                        .open(&mark_block)
                        .ok();
                    std::thread::sleep(Duration::from_millis(60));
                    drop(held);
                    drop(mark);
                    std::thread::sleep(Duration::from_millis(5));
                }
                stop.store(true, Ordering::Relaxed);
            });
            for n in 0..2 {
                let (db, stop, oks, m, t) = (&db, &stop, &oks, &m, &t);
                let _ = s.spawn(move || {
                    let mut i = 0;
                    while !stop.load(Ordering::Relaxed) {
                        i += 1;
                        oks.fetch_add(u32::from(db.unseal().is_ok()), Ordering::Relaxed);
                        if n == 1 && i % 3 == 0 {
                            let _ = db.seal();
                        }
                        if n == 1 && i % 5 == 0 {
                            let _ = db.rekey(nex_db::Keys::file(t.at(&format!("k{i}"))));
                        }
                        let _ = m;
                    }
                });
            }
            let _ = s.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    if session_valid(&db, &m.tokens[1]) || key_valid(&db, &m.key) {
                        let _ = served.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        });
        let last = db.unseal().map_err(|e| e.to_string());
        let sealed = db.is_sealed();
        let answers = db.auth().validate("not a token").map(|_| ()).is_ok()
            && !matches!(db.auth().validate(&m.tokens[1]), Err(Error::Sealed));
        eprintln!(
            "round {round}: oks {}, last unseal {last:?}, sealed {sealed}, serves {answers}, health {:?}, reapply left {}",
            oks.load(Ordering::Relaxed),
            db.health(),
            reapply.exists()
        );
        assert_eq!(served.load(Ordering::Relaxed), 0);
        if last.is_ok() {
            assert!(!sealed && answers, "Ok, and auth is not served");
        }
        assert!(!session_valid(&db, &m.tokens[1]) && !key_valid(&db, &m.key));
        let _ = db.content().create(Entity::new("page").path("/end"));
        let compact = db.compact().map_err(|e| e.to_string());
        let keys = db.auth().create_account(
            "late@example.com",
            &match db.auth().hash_password(PASSWORD) {
                Ok(h) => h,
                Err(e) => {
                    eprintln!("  not served: {e}");
                    continue;
                }
            },
        );
        eprintln!("  compact {compact:?}, sign-up {:?}", keys.map(|_| ()));
    }
}

#[cfg(windows)]
fn hold_opt(path: &Path) -> Option<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(path)
        .ok()
}

/// A replica's re-key beside receives that follow each other without a
/// pause (none of them stalls).
#[test]
fn test_a_rekey_beside_receives_without_a_pause() {
    let t = TempDir::new("starve");
    let keys = |n: &str| {
        std::fs::create_dir_all(t.at("keys")).unwrap();
        nex_db::Keys::file(t.at("keys").join(n))
    };
    let primary = Database::builder(t.at("db"))
        .keys(keys("a"))
        .open()
        .unwrap();
    let _ = primary.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let _ = primary.backup(t.at("backup")).unwrap();
    let _ = nex_db::restore(t.at("backup"), t.at("replica"), RestorePoint::Latest).unwrap();
    let replica = Database::builder(t.at("replica"))
        .keys(keys("a"))
        .open_replica()
        .unwrap();
    let mut shipment = Vec::new();
    let _ = primary.ship(replica.position(), &mut shipment).unwrap();
    let stop = AtomicBool::new(false);
    let mut busy = 0;
    std::thread::scope(|s| {
        for _ in 0..2 {
            let _ = s.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    let _ = replica.receive(&mut shipment.as_slice());
                }
            });
        }
        for n in 0..4 {
            let started = Instant::now();
            let done = replica.rekey(keys(&format!("k{n}")));
            eprintln!(
                "rekey {n}: {:?} after {:?}",
                done.as_ref().map_err(|e| e.to_string()),
                started.elapsed()
            );
            busy += u32::from(matches!(done, Err(Error::Busy { .. })));
        }
        stop.store(true, Ordering::Relaxed);
    });
    eprintln!("busy {busy} of 4");
}

/// Two unseals. The first one's pass fails; while its error is told, the
/// second succeeds and the database serves. The first then seals, the mark
/// cannot be written, and it drops the keys of a database that serves:
/// with no wait for the commits under way and no checkpoint. Is anything
/// acknowledged lost?
#[cfg(windows)]
#[test]
fn test_a_late_drop_on_a_database_that_serves() {
    use std::os::windows::fs::OpenOptionsExt;
    let mut bad = Vec::new();
    for round in 0..8 {
        let t = TempDir::new(&format!("late-{round}"));
        let m = restored(&t, 3, true);
        let held = Arc::new(Mutex::new(Some(hold(
            &a_file_in(&m.into.join("core").join("reapply")),
            0,
        ))));
        let next = m.into.join("auth").join("sealed.next");
        let mark: Arc<Mutex<Option<std::fs::File>>> = Arc::default();
        let (h, k, n) = (Arc::clone(&held), Arc::clone(&mark), next.clone());
        let once = AtomicBool::new(false);
        let nested = Arc::new(Mutex::new(String::new()));
        let said = Arc::clone(&nested);
        let db = observed(&m.into, move |db, what| {
            if what == "Unsealed" && !once.swap(true, Ordering::SeqCst) {
                drop(h.lock().unwrap().take());
                *said.lock().unwrap() = format!("{:?}", db.unseal().map_err(|e| e.to_string()));
                std::thread::sleep(Duration::from_millis(150));
                *k.lock().unwrap() = std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .share_mode(0)
                    .open(&n)
                    .ok();
            }
        });
        let stop = AtomicBool::new(false);
        let (revoked, live, first) = std::thread::scope(|s| {
            let w = s.spawn(|| {
                let (mut revoked, mut live) = (Vec::new(), Vec::new());
                let mut early = Vec::new();
                while !stop.load(Ordering::Relaxed) {
                    if early.len() < 60 {
                        if let Ok(a) = db.auth().issue_session(m.ids[2], SessionSpec::web()) {
                            early.push(a.as_str().to_owned());
                        }
                        continue;
                    }
                    let Some(a) = early.get(revoked.len()) else {
                        break;
                    };
                    if matches!(db.auth().revoke(a), Ok(true)) {
                        revoked.push(a.clone());
                    }
                    if let Ok(b) = db.auth().issue_session(m.ids[1], SessionSpec::web()) {
                        live.push(b.as_str().to_owned());
                    }
                    // A write to the account store moves its mark past them.
                    let _ = db.auth().create_api_key(m.ids[2], &["b"], None);
                }
                (revoked, live)
            });
            let first = db.unseal().map_err(|e| e.to_string());
            stop.store(true, Ordering::Relaxed);
            let (r, l) = w.join().unwrap();
            (r, l, first)
        });
        let sealed = db.is_sealed();
        let mut content = Ok(());
        for n in 0..20 {
            content = content.and_then(|()| {
                db.content()
                    .create(Entity::new("page").path(format!("/q{n}")))
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            });
        }
        let compact = db.compact().map_err(|e| e.to_string());
        let health = db.health();
        drop(mark.lock().unwrap().take());
        drop(db);
        let _ = std::fs::remove_file(&next);
        let sync_failed = m.into.join("core").join("SYNC_FAILED").exists();
        eprintln!(
            "round {round}: first is_err {}, nested {}, sealed {sealed}, revoked {}, content {content:?}, compact {compact:?}, {health:?}, SYNC_FAILED {sync_failed}",
            first.is_err(),
            nested.lock().unwrap(),
            revoked.len()
        );
        match Database::open(&m.into) {
            Err(e) => bad.push(format!("round {round}: the open is refused: {e}")),
            Ok(db) => {
                let back = revoked.iter().filter(|a| session_valid(&db, a)).count();
                let lost = live.iter().filter(|a| !session_valid(&db, a)).count();
                eprintln!(
                    "  opened again, sealed {}: {back} revoked are back, {lost} of {} live lost",
                    db.is_sealed(),
                    live.len()
                );
                if back + lost > 0 {
                    bad.push(format!("round {round}: {back} back, {lost} lost"));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// The files of `dir`, by name, in order.
fn files_of(dir: &Path) -> Vec<String> {
    let mut files: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    files
}

/// `files` of `saved` put into a new folder `to`, those whose bit is set
/// in `left`; with the mark that the removals are applied when `marked`.
fn put_back(saved: &Path, files: &[String], left: u32, to: &Path, marked: bool) -> Vec<String> {
    let _ = std::fs::remove_dir_all(to);
    std::fs::create_dir(to).unwrap();
    let kept: Vec<String> = files
        .iter()
        .enumerate()
        .filter(|(n, _)| left & (1 << n) != 0)
        .map(|(_, f)| f.clone())
        .collect();
    for f in &kept {
        let _ = std::fs::copy(saved.join(f), to.join(f)).unwrap();
    }
    if marked {
        std::fs::write(to.join("DONE"), b"applied\n").unwrap();
    }
    kept
}

/// What is left of removals already applied, after a stop part way
/// through their removal: whatever files are left, under either name, the
/// database opens, nothing removed is back, and the leftovers are gone.
#[test]
fn test_what_is_left_of_applied_removals_is_never_read() {
    let t = TempDir::new("halfway");
    let m = restored(&t, 3, false);
    let core = m.into.join("core");
    let saved = t.at("saved");
    copy_dir(&core.join("reapply"), &saved);
    drop(Database::open(&m.into).unwrap());
    assert!(!core.join("reapply").exists());
    let files = files_of(&saved);
    for left in 0..(1u32 << files.len()) {
        for (name, marked) in [("reapply.done", false), ("reapply", true)] {
            let kept = put_back(&saved, &files, left, &core.join(name), marked);
            let db = Database::open(&m.into)
                .unwrap_or_else(|e| panic!("{name} with {kept:?}: refused: {e}"));
            assert!(!session_valid(&db, &m.tokens[1]) && !key_valid(&db, &m.key));
            assert!(!core.join("reapply").exists() && !core.join("reapply.done").exists());
        }
    }
}

/// The folder of removals applied comes back whole, with its mark, after
/// the database served (a removal that did not reach the disk): it is not
/// applied again, and what users did since stays.
#[test]
fn test_applied_removals_back_after_the_database_served_are_not_applied_again() {
    let t = TempDir::new("back");
    let (dir, backup, into) = (t.at("db"), t.at("backup"), t.at("restored"));
    let point = {
        let db = Database::open(&dir).unwrap();
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let point = db.backup(&backup).unwrap().position();
        let hash = db.auth().hash_password("the second long password").unwrap();
        db.auth().set_password(ann, &hash).unwrap();
        let _ = db.backup(&backup).unwrap();
        point
    };
    let _ = nex_db::restore(&backup, &into, RestorePoint::Position(point)).unwrap();
    let core = into.join("core");
    let saved = t.at("saved");
    copy_dir(&core.join("reapply"), &saved);
    {
        let db = Database::open(&into).unwrap();
        let Ok(nex_db::PasswordCheck::Verified(ann)) = db
            .auth()
            .verify_password("ann@example.com", "the second long password")
        else {
            panic!("the pass applies the second password");
        };
        let hash = db.auth().hash_password("the third long password").unwrap();
        db.auth().set_password(ann, &hash).unwrap();
    }
    let files = files_of(&saved);
    let all = (1u32 << files.len()) - 1;
    for (name, marked) in [("reapply", true), ("reapply.done", false)] {
        let _ = put_back(&saved, &files, all, &core.join(name), marked);
        let db = Database::open(&into).unwrap();
        let works = |p: &str| {
            matches!(
                db.auth().verify_password("ann@example.com", p),
                Ok(nex_db::PasswordCheck::Verified(_))
            )
        };
        assert!(works("the third long password"), "{name}");
        assert!(!works("the second long password"), "{name}");
        assert!(!core.join("reapply").exists() && !core.join("reapply.done").exists());
    }
}

/// A backup directory an earlier version made from a sealed restore (made
/// here with the folder moved aside for the time of the backup). Later
/// backups into it, then restores to the latest and to its first position:
/// taken sealed, the directory never gets the removals, so the upgrade
/// steps say to take a new one.
#[test]
fn test_a_backup_directory_an_earlier_version_made_of_a_restore() {
    for sealed_base in [true, false] {
        let t = TempDir::new("old-dir");
        let m = restored(&t, 3, sealed_base);
        let folder = m.into.join("core").join("reapply");
        let aside = t.at("aside");
        let to = t.at("second");
        let first;
        if sealed_base {
            let db = Database::open(&m.into).unwrap();
            std::fs::rename(&folder, &aside).unwrap();
            first = db.backup(&to).unwrap().position();
            std::fs::rename(&aside, &folder).unwrap();
            db.unseal().unwrap();
            assert!(db.backup(&to).is_err());
        } else {
            // As a backup the pass had not reached: the files say unsealed.
            std::fs::rename(&folder, &aside).unwrap();
            {
                let db = Database::open(&m.into).unwrap();
                first = db.backup(&to).unwrap().position();
            }
            std::fs::rename(&aside, &folder).unwrap();
            let db = Database::open(&m.into).unwrap();
            let _ = db.backup(&to).unwrap();
        }
        for (name, point) in [
            ("latest", RestorePoint::Latest),
            ("first", RestorePoint::Position(first)),
        ] {
            let into = t.at(name);
            let _ = nex_db::restore(&to, &into, point).unwrap();
            let db = Database::open(&into).unwrap();
            db.unseal().unwrap();
            if !sealed_base {
                assert!(!key_valid(&db, &m.key) && !session_valid(&db, &m.tokens[1]));
            }
        }
    }
}

/// `core/reapply` cannot be looked at (here: no right to pass through
/// `core`) on a sealed restore: the backup and the unseal fail, nothing is
/// served, and the folder is left as it is.
#[cfg(unix)]
#[test]
fn test_removals_that_cannot_be_looked_at_count_as_waiting() {
    use std::os::unix::fs::PermissionsExt;
    let t = TempDir::new("eacces");
    let m = restored(&t, 3, true);
    let core = m.into.join("core");
    let db = Database::open(&m.into).unwrap();
    std::fs::set_permissions(&core, std::fs::Permissions::from_mode(0o600)).unwrap();
    let backup = db.backup(t.at("second"));
    let unsealed = db.unseal();
    let (sealed, key, session) = (
        db.is_sealed(),
        key_valid(&db, &m.key),
        session_valid(&db, &m.tokens[1]),
    );
    std::fs::set_permissions(&core, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(backup.is_err() && unsealed.is_err() && sealed);
    assert!(core.join("reapply").exists());
    assert!(!key && !session, "served with the removals waiting");
}

/// `len` bytes of letters that do not repeat in any short pattern, a
/// different run for each `seed`.
fn filler(seed: u64, len: usize) -> String {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            char::from(b'a' + (x % 26) as u8)
        })
        .collect()
}

/// A restore whose records fill two segment files, the password of each
/// account changed a few times after the point. Each change commits with
/// a page of 2 MiB, so the records fill the files while the pass applies
/// few: its time stays far below the limit on a slow machine. Returns the
/// restored directory.
fn two_segments(t: &TempDir) -> PathBuf {
    let (dir, backup, into) = (t.at("db"), t.at("backup"), t.at("restored"));
    let point = {
        let db = Database::builder(&dir).open().unwrap();
        let hash = db.auth().hash_password(PASSWORD).unwrap();
        let ids: Vec<AccountId> = db
            .commit(|tx| {
                (0..1000)
                    .map(|n| tx.auth().create_account(&format!("u{n}"), &hash))
                    .collect()
            })
            .unwrap();
        let point = db.backup(&backup).unwrap().position();
        let old = db.auth().hash_password("a password given up").unwrap();
        let last = db.auth().hash_password("the last long password").unwrap();
        const ROUNDS: u64 = 12;
        for round in 0..ROUNDS {
            let to = if round + 1 < ROUNDS { &old } else { &last };
            db.commit(|tx| {
                for id in &ids {
                    tx.auth().set_password(*id, to)?;
                }
                let _ = tx.content().create(
                    Entity::new("page")
                        .path(format!("/fill/{round}"))
                        .field("a", filler(2 * round, 1 << 20))
                        .field("b", filler(2 * round + 1, 1 << 20)),
                )?;
                Ok(())
            })
            .unwrap();
        }
        let _ = db.backup(&backup).unwrap();
        point
    };
    let _ = nex_db::restore(&backup, &into, RestorePoint::Position(point)).unwrap();
    into
}

/// Whether `password` signs `u7` in.
fn u7_signs_in_with(db: &Database, password: &str) -> bool {
    matches!(
        db.auth().verify_password("u7", password),
        Ok(nex_db::PasswordCheck::Verified(_))
    )
}

/// As `test_what_is_left_of_applied_removals_is_never_read`, with records
/// enough for several segment files (16 MiB each), and a password changed
/// after the database served: never undone by what is left.
#[test]
fn test_what_is_left_of_applied_removals_in_several_segments_is_never_read() {
    let t = TempDir::new("segments");
    let into = two_segments(&t);
    let saved = t.at("saved");
    copy_dir(&into.join("core").join("reapply"), &saved);
    {
        let db = Database::open(&into).unwrap();
        assert!(u7_signs_in_with(&db, "the last long password"));
        assert!(!u7_signs_in_with(&db, "a password given up"));
        let Ok(nex_db::PasswordCheck::Verified(u7)) =
            db.auth().verify_password("u7", "the last long password")
        else {
            panic!("u7 signs in");
        };
        let hash = db
            .auth()
            .hash_password("a password after the open")
            .unwrap();
        db.auth().set_password(u7, &hash).unwrap();
    }
    let files = files_of(&saved);
    assert!(
        files.iter().filter(|f| f.ends_with(".wal")).count() >= 2,
        "{files:?}"
    );
    let core = into.join("core");
    let mut bad = Vec::new();
    for left in 0..(1u32 << files.len()) {
        for (name, marked) in [("reapply.done", false), ("reapply", true)] {
            let kept = put_back(&saved, &files, left, &core.join(name), marked);
            let said = match Database::open(&into) {
                Ok(db) => {
                    if u7_signs_in_with(&db, "a password after the open")
                        && !u7_signs_in_with(&db, "the last long password")
                    {
                        "right".to_owned()
                    } else {
                        "a password changed after the open is undone".to_owned()
                    }
                }
                Err(e) => format!("refused: {e}"),
            };
            if said != "right"
                || core.join("reapply").exists()
                || core.join("reapply.done").exists()
            {
                bad.push(format!("{name} with {kept:?}: {said}"));
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Another program holds one segment file while the first open ends the
/// pass, then lets go (no crash). The first open is not refused, and the
/// next one is right and removes what is left.
#[cfg(windows)]
#[test]
fn test_a_segment_held_while_applied_removals_are_removed() {
    use std::os::windows::fs::OpenOptionsExt;
    let t = TempDir::new("held-segment");
    let into = two_segments(&t);
    for which in ["00000000000000000000.wal", "00000000000000000001.wal"] {
        let one = t.at("one");
        let _ = std::fs::remove_dir_all(&one);
        copy_dir(&into, &one);
        let core = one.join("core");
        // Read and write shared, delete not: as a scanner or a copy tool.
        let held = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(3)
            .open(core.join("reapply").join(which))
            .unwrap();
        let first = Database::open(&one).map(|_| ());
        drop(held);
        assert!(first.is_ok(), "{which}: {first:?}");
        let db = Database::open(&one).unwrap();
        assert!(u7_signs_in_with(&db, "the last long password"), "{which}");
        assert!(!u7_signs_in_with(&db, "a password given up"), "{which}");
        assert!(!core.join("reapply").exists() && !core.join("reapply.done").exists());
    }
}

/// The process that opens the restored database first is killed (no power
/// cut) while it removes the removals it has applied, as soon as one
/// segment file is gone. The next open is right.
#[cfg(unix)]
#[test]
fn test_killed_while_applied_removals_are_removed() {
    if let Some(dir) = std::env::var_os("NEX_TEST_OPEN") {
        drop(Database::open(dir).unwrap());
        return;
    }
    let t = TempDir::new("killed");
    let into = two_segments(&t);
    let mut bad = Vec::new();
    for _ in 0..6 {
        let one = t.at("one");
        let _ = std::fs::remove_dir_all(&one);
        copy_dir(&into, &one);
        let core = one.join("core");
        let names = ["00000000000000000000.wal", "00000000000000000001.wal"];
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "test_killed_while_applied_removals_are_removed"])
            .env("NEX_TEST_OPEN", &one)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        // Until a segment file is gone from either name of the folder.
        while names.iter().all(|f| {
            core.join("reapply").join(f).exists() || core.join("reapply.done").join(f).exists()
        }) && child.try_wait().unwrap().is_none()
        {}
        let _ = child.kill();
        let _ = child.wait();
        match Database::open(&one) {
            Ok(db) => {
                if !u7_signs_in_with(&db, "the last long password")
                    || u7_signs_in_with(&db, "a password given up")
                {
                    bad.push("the password given up works, the last one does not".to_owned());
                }
            }
            Err(e) => bad.push(format!("refused: {e}")),
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}
