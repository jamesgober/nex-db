//! Online re-keying: a new root key and new encryption keys while the
//! database serves calls.

use std::{
    io::Write,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use nex_db::{
    ApiKeyCheck, Database, Entity, Error, Keys, Observer, RestorePoint, SecurityEvent, SessionSpec,
    SignIn, Validation,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = TempDir(std::env::temp_dir().join(format!(
            "nex-db-rekey-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )));
        std::fs::create_dir_all(dir.at("keys")).unwrap();
        dir
    }

    fn at(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// A key file outside the database directory.
    fn key(&self, name: &str) -> Keys {
        Keys::file(self.at("keys").join(name))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const PASSWORD: &str = "correct horse battery staple";

/// The number of re-keys and whether the last is finishing.
fn generation(db: &Database) -> Option<(u32, bool)> {
    db.key_status().map(|s| (s.generation(), s.finishing()))
}

fn sign_in(db: &Database, identifier: &str) -> Option<String> {
    match db
        .auth()
        .sign_in(identifier, PASSWORD, SessionSpec::web())
        .unwrap()
    {
        SignIn::Success { token, .. } => Some(token.as_str().to_owned()),
        _ => None,
    }
}

fn valid(db: &Database, token: &str) -> bool {
    matches!(db.auth().validate(token).unwrap(), Validation::Valid(_))
}

#[derive(Clone, Default)]
struct Events(Arc<Mutex<Vec<SecurityEvent>>>);

impl Observer for Events {
    fn on_security_event(&self, event: &SecurityEvent) {
        self.0.lock().unwrap().push(*event);
    }
}

#[test]
fn test_a_rekey_keeps_everything_readable_under_the_new_key_only() {
    let t = TempDir::new("readable");
    let db_dir = t.at("db");
    let events = Events::default();
    let db = Database::builder(&db_dir)
        .keys(t.key("a"))
        .observer(events.clone())
        .open()
        .unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let bo = db.auth().sign_up("bo@example.com", PASSWORD).unwrap();
    let token = sign_in(&db, "ann@example.com").unwrap();
    let api_key = db
        .auth()
        .create_api_key(ann, &["posts:read"], None)
        .unwrap();
    let codes = db.auth().new_recovery_codes(ann).unwrap();
    let codes: Vec<String> = codes.codes().map(str::to_owned).collect();
    let page = db.content().create(Entity::new("page").path("/a")).unwrap();
    #[cfg(feature = "audit-export")]
    let audit_key = db.auth().audit_public_key().unwrap();
    assert_eq!(generation(&db), Some((0, false)));

    db.rekey(t.key("b")).unwrap();
    // The pass and the checkpoint ran: the previous keys are gone.
    assert_eq!(generation(&db), Some((1, false)));
    assert!(events.0.lock().unwrap().contains(&SecurityEvent::Rekeyed));

    let check = |db: &Database| {
        assert!(valid(db, &token));
        assert!(sign_in(db, "ann@example.com").is_some());
        assert!(matches!(
            db.auth().validate_api_key(api_key.as_str()).unwrap(),
            ApiKeyCheck::Valid { account, .. } if account == ann
        ));
        assert!(db.auth().account(bo).unwrap().is_some());
        assert!(db.content().draft(page).unwrap().is_some());
        #[cfg(feature = "audit-export")]
        assert_eq!(db.auth().audit_public_key().unwrap(), audit_key);
    };
    check(&db);
    assert!(db.auth().use_recovery_code(ann, &codes[0]).unwrap());
    // New work under the new keys.
    let cy = db.auth().sign_up("cy@example.com", PASSWORD).unwrap();
    assert!(sign_in(&db, "cy@example.com").is_some());
    // The audit chain goes on and records the re-key.
    #[cfg(feature = "audit-export")]
    {
        let export = db.auth().audit_export(..).unwrap();
        let checked = nex_db::AuditExport::from_bytes(&export.to_bytes(), &audit_key).unwrap();
        let rekeyed: Vec<_> = checked
            .events()
            .iter()
            .filter(|e| e.action() == "keys.rekeyed")
            .collect();
        assert_eq!(rekeyed.len(), 1);
        assert_eq!(rekeyed[0].target(), "generation 1");
    }
    drop(db);

    // Only the new key opens it.
    assert!(matches!(
        Database::builder(&db_dir).keys(t.key("a")).open(),
        Err(Error::KeyUnavailable)
    ));
    let db = Database::builder(&db_dir).keys(t.key("b")).open().unwrap();
    assert_eq!(generation(&db), Some((1, false)));
    check(&db);
    assert!(!db.auth().use_recovery_code(ann, &codes[0]).unwrap());
    assert!(db.auth().use_recovery_code(ann, &codes[1]).unwrap());
    assert!(db.auth().account(cy).unwrap().is_some());
    // Erasure works on accounts sealed before and after.
    db.auth().erase_account(bo).unwrap();
    db.auth().erase_account(cy).unwrap();
    assert!(sign_in(&db, "bo@example.com").is_none());
    assert!(sign_in(&db, "cy@example.com").is_none());
}

#[test]
fn test_rekeys_follow_one_another() {
    let t = TempDir::new("again");
    let db_dir = t.at("db");
    let db = Database::builder(&db_dir).keys(t.key("a")).open().unwrap();
    let _ = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let token = sign_in(&db, "ann@example.com").unwrap();
    db.rekey(t.key("b")).unwrap();
    let _ = db.auth().sign_up("bo@example.com", PASSWORD).unwrap();
    db.rekey(t.key("c")).unwrap();
    assert_eq!(generation(&db), Some((2, false)));
    assert!(valid(&db, &token));
    drop(db);
    for old in ["a", "b"] {
        assert!(Database::builder(&db_dir).keys(t.key(old)).open().is_err());
    }
    let db = Database::builder(&db_dir).keys(t.key("c")).open().unwrap();
    assert!(valid(&db, &token));
    assert!(sign_in(&db, "ann@example.com").is_some());
    assert!(sign_in(&db, "bo@example.com").is_some());
}

/// Aborts the test binary when it is not dropped within `limit`, after
/// writing what `phase` last said straight to stderr (libtest captures
/// only the print macros): a stuck test then fails in minutes and says
/// where it stopped, in place of holding a CI job until its own timeout.
struct Watchdog {
    done: Arc<std::sync::atomic::AtomicBool>,
}

impl Watchdog {
    fn new(name: &'static str, limit: Duration, phase: Arc<Mutex<String>>) -> Self {
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let watching = Arc::clone(&done);
        let _ = std::thread::spawn(move || {
            let started = Instant::now();
            while started.elapsed() < limit {
                if watching.load(Ordering::Acquire) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let at = phase.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let _ = writeln!(
                std::io::stderr(),
                "{name}: no progress for {limit:?}; last phase: {at}"
            );
            std::process::abort();
        });
        Watchdog { done }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
    }
}

#[test]
fn test_a_rekey_under_steady_writes_finishes_at_its_checkpoint() {
    // Sessions change nothing in the account store: a commit staged under
    // the previous keys and applied after the switch must still let the
    // previous keys go at the checkpoint the call ends with.
    let phase = Arc::new(Mutex::new(String::from("opening")));
    let note = |text: String| *phase.lock().unwrap() = text;
    let _watchdog = Watchdog::new(
        "test_a_rekey_under_steady_writes_finishes_at_its_checkpoint",
        Duration::from_secs(120),
        Arc::clone(&phase),
    );
    let t = TempDir::new("writes");
    let db = Arc::new(
        Database::builder(t.at("db"))
            .keys(t.key("a"))
            .open()
            .unwrap(),
    );
    let account = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let issued = Arc::new(AtomicUsize::new(0));
    // The writer returns its first error in place of panicking, so a
    // failure is reported, and the loop below stops waiting for it.
    let writer = {
        let (db, stop, issued) = (Arc::clone(&db), Arc::clone(&stop), Arc::clone(&issued));
        std::thread::spawn(move || -> Result<usize, String> {
            while !stop.load(Ordering::Relaxed) {
                let n = issued.load(Ordering::Relaxed);
                let token = db
                    .auth()
                    .issue_session(account, SessionSpec::web())
                    .map_err(|e| format!("issue {n}: {e}"))?;
                if !db
                    .auth()
                    .revoke(token.as_str())
                    .map_err(|e| format!("revoke {n}: {e}"))?
                {
                    return Err(format!("revoke {n}: the session was not live"));
                }
                let _ = issued.fetch_add(1, Ordering::Relaxed);
            }
            Ok(issued.load(Ordering::Relaxed))
        })
    };
    for (n, key) in ["b", "c", "d"].into_iter().enumerate() {
        let before = issued.load(Ordering::Relaxed);
        note(format!("re-key {n}: waiting for writes past {before}"));
        while issued.load(Ordering::Relaxed) < before + 3 && !writer.is_finished() {
            std::thread::yield_now();
        }
        if writer.is_finished() {
            break;
        }
        note(format!(
            "re-key {n}: in rekey, writes at {}",
            issued.load(Ordering::Relaxed)
        ));
        db.rekey(t.key(key)).unwrap();
        assert_eq!(generation(&db), Some((n as u32 + 1, false)));
    }
    note(format!(
        "stopping the writer, writes at {}",
        issued.load(Ordering::Relaxed)
    ));
    stop.store(true, Ordering::Relaxed);
    let writes = writer.join().unwrap().unwrap();
    assert!(writes >= 9);
}

/// The same under device writes: the writer binds a device, issues a
/// session bound to it, proves it, revokes it, and removes the device, while
/// devices bound before stay; each re-key seals their records again, ends
/// at its checkpoint, and leaves every device readable and provable.
#[cfg(feature = "device")]
#[test]
fn test_a_rekey_under_device_writes_finishes_at_its_checkpoint() {
    use crypt_io::sign::Ed25519SigningKey;
    use nex_db::{DeviceKey, Token};

    let phase = Arc::new(Mutex::new(String::from("opening")));
    let note = |text: String| *phase.lock().unwrap() = text;
    let _watchdog = Watchdog::new(
        "test_a_rekey_under_device_writes_finishes_at_its_checkpoint",
        Duration::from_secs(120),
        Arc::clone(&phase),
    );
    let signer = Arc::new(Ed25519SigningKey::from_seed(&[5; 32]).unwrap());
    let key = DeviceKey::ed25519(&signer.public_key()).unwrap();
    let prove = |db: &Database, token: &Token| -> Validation {
        let challenge = db.auth().device_challenge(token).unwrap().unwrap();
        db.auth()
            .prove_device(
                token,
                challenge.as_bytes(),
                &signer.sign(challenge.as_bytes()),
            )
            .unwrap()
    };
    let t = TempDir::new("device-writes");
    let db = Arc::new(
        Database::builder(t.at("db"))
            .keys(t.key("a"))
            .open()
            .unwrap(),
    );
    let account = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    // Devices bound before the first re-key, under the first keys.
    let kept: Vec<_> = (0..8)
        .map(|_| db.auth().bind_device(account, &key).unwrap())
        .collect();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let rounds = Arc::new(AtomicUsize::new(0));
    let writer = {
        let (db, stop, rounds, key) = (
            Arc::clone(&db),
            Arc::clone(&stop),
            Arc::clone(&rounds),
            key.clone(),
        );
        let signer = Arc::clone(&signer);
        std::thread::spawn(move || -> Result<usize, String> {
            while !stop.load(Ordering::Relaxed) {
                let n = rounds.load(Ordering::Relaxed);
                let at = |step: &str, e: Error| format!("round {n}, {step}: {e}");
                let device = db
                    .auth()
                    .bind_device(account, &key)
                    .map_err(|e| at("bind", e))?;
                let token = db
                    .auth()
                    .issue_session(account, SessionSpec::web().device(device))
                    .map_err(|e| at("issue", e))?;
                let challenge = db
                    .auth()
                    .device_challenge(&token)
                    .map_err(|e| at("challenge", e))?
                    .ok_or_else(|| format!("round {n}: no challenge"))?;
                let proved = db
                    .auth()
                    .prove_device(
                        &token,
                        challenge.as_bytes(),
                        &signer.sign(challenge.as_bytes()),
                    )
                    .map_err(|e| at("prove", e))?;
                if proved.session().is_none() {
                    return Err(format!("round {n}: the proof gave {proved:?}"));
                }
                if !db.auth().revoke(&token).map_err(|e| at("revoke", e))? {
                    return Err(format!("round {n}: the session was not live"));
                }
                if !db
                    .auth()
                    .remove_device(account, device)
                    .map_err(|e| at("remove", e))?
                {
                    return Err(format!("round {n}: the device was gone"));
                }
                let _ = rounds.fetch_add(1, Ordering::Relaxed);
            }
            Ok(rounds.load(Ordering::Relaxed))
        })
    };
    for (n, next) in ["b", "c", "d"].into_iter().enumerate() {
        let before = rounds.load(Ordering::Relaxed);
        note(format!("re-key {n}: waiting for rounds past {before}"));
        while rounds.load(Ordering::Relaxed) < before + 3 && !writer.is_finished() {
            std::thread::yield_now();
        }
        if writer.is_finished() {
            break;
        }
        note(format!(
            "re-key {n}: in rekey, rounds at {}",
            rounds.load(Ordering::Relaxed)
        ));
        db.rekey(t.key(next)).unwrap();
        assert_eq!(generation(&db), Some((n as u32 + 1, false)));
        note(format!("re-key {n}: checking the kept devices"));
        let listed: Vec<_> = db
            .auth()
            .devices(account)
            .unwrap()
            .into_iter()
            .map(|d| d.id())
            .collect();
        for device in &kept {
            assert!(listed.contains(device));
        }
        let token = db
            .auth()
            .issue_session(account, SessionSpec::web().device(kept[n]))
            .unwrap();
        assert!(prove(&db, &token).session().is_some());
    }
    note(format!(
        "stopping the writer, rounds at {}",
        rounds.load(Ordering::Relaxed)
    ));
    stop.store(true, Ordering::Relaxed);
    let rounds = writer.join().unwrap().unwrap();
    assert!(rounds >= 9);
    // Reopened under the last key: every kept device is still there.
    drop(db);
    let db = Database::builder(t.at("db"))
        .keys(t.key("d"))
        .open()
        .unwrap();
    assert_eq!(db.auth().devices(account).unwrap().len(), kept.len());
}

#[test]
fn test_moving_off_the_directory_key_deletes_it() {
    let t = TempDir::new("move");
    let db_dir = t.at("db");
    let db = Database::open(&db_dir).unwrap();
    let _ = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    assert!(db_dir.join("auth").join("keys").exists());
    // The new key needs a source of its own.
    assert!(matches!(
        db.rekey(Keys::in_directory()),
        Err(Error::Invalid { .. })
    ));
    db.rekey(t.key("b")).unwrap();
    assert!(!db_dir.join("auth").join("keys").exists());
    assert!(sign_in(&db, "ann@example.com").is_some());
    drop(db);
    // Opening with the directory key now finds none: it stays closed and
    // does not make a new one.
    assert!(Database::open(&db_dir).is_err());
    assert!(!db_dir.join("auth").join("keys").exists());
    let db = Database::builder(&db_dir).keys(t.key("b")).open().unwrap();
    assert!(sign_in(&db, "ann@example.com").is_some());
}

#[test]
fn test_a_rekey_is_refused_with_the_same_key_or_while_sealed() {
    let t = TempDir::new("refused");
    let db = Database::builder(t.at("db"))
        .keys(t.key("a"))
        .open()
        .unwrap();
    let _ = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    assert!(matches!(db.rekey(t.key("a")), Err(Error::Invalid { .. })));
    // A key file that cannot be read.
    std::fs::write(t.at("keys").join("short"), [1u8; 7]).unwrap();
    assert!(db.rekey(t.key("short")).is_err());
    db.seal().unwrap();
    assert!(matches!(db.rekey(t.key("b")), Err(Error::Sealed)));
    db.unseal().unwrap();
    assert_eq!(generation(&db), Some((0, false)));
    assert!(sign_in(&db, "ann@example.com").is_some());
    // Inside a commit's closure.
    let inside = db.commit(|_| Ok(db.rekey(t.key("b"))));
    assert!(matches!(inside, Ok(Err(Error::Invalid { .. }))));
    db.rekey(t.key("b")).unwrap();
}

#[test]
fn test_work_begun_before_a_rekey_runs_again_after_it() {
    let t = TempDir::new("straddle");
    let db = Database::builder(t.at("db"))
        .keys(t.key("a"))
        .open()
        .unwrap();
    let hashed = db.auth().hash_password(PASSWORD).unwrap();
    let attempts = AtomicUsize::new(0);
    let ann = db
        .commit(|tx| {
            let account = tx.auth().create_account("ann@example.com", &hashed)?;
            if attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                std::thread::scope(|s| {
                    s.spawn(|| db.rekey(t.key("b")).unwrap()).join().unwrap();
                });
            }
            Ok(account)
        })
        .unwrap();
    // The first attempt was staged under the previous keys and committed
    // after the re-key: it ran again under the new ones.
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert!(db.auth().account(ann).unwrap().is_some());
    assert!(sign_in(&db, "ann@example.com").is_some());
    let dir = db.path().to_owned();
    drop(db);
    let db = Database::builder(dir).keys(t.key("b")).open().unwrap();
    assert!(sign_in(&db, "ann@example.com").is_some());
}

/// A primary under key `a` and a replica of it.
fn primary_and_replica(t: &TempDir) -> (Database, nex_db::Replica) {
    let primary = Database::builder(t.at("primary"))
        .keys(t.key("a"))
        .open()
        .unwrap();
    let _ = primary.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let _ = primary.backup(t.at("backup")).unwrap();
    let _ = nex_db::restore(t.at("backup"), t.at("replica"), RestorePoint::Latest).unwrap();
    let replica = Database::builder(t.at("replica"))
        .keys(t.key("a"))
        .open_replica()
        .unwrap();
    // The primary keeps what it commits from the first shipment on; ship
    // one such commit, so the replica's position stays in that buffer
    // past the primary's checkpoints.
    let _ = ship(&primary, &replica).unwrap();
    let _ = sign_in(&primary, "ann@example.com").unwrap();
    let _ = ship(&primary, &replica).unwrap();
    (primary, replica)
}

fn ship(primary: &Database, replica: &nex_db::Replica) -> nex_db::Result<nex_db::Position> {
    let mut shipment = Vec::new();
    let _ = primary.ship(replica.position(), &mut shipment).unwrap();
    replica.receive(&mut shipment.as_slice())
}

fn valid_on(replica: &nex_db::Replica, token: &str) -> bool {
    matches!(
        replica.auth().validate(token).unwrap(),
        Validation::Valid(_)
    )
}

#[test]
fn test_a_replica_refuses_new_keys_until_it_is_rekeyed() {
    let t = TempDir::new("replica");
    let (primary, replica) = primary_and_replica(&t);
    let old = sign_in(&primary, "ann@example.com").unwrap();
    let page = primary
        .content()
        .create(Entity::new("page").path("/a"))
        .unwrap();
    // Made after the replica's seed, under the keys the re-key drops: the
    // shipment still carries its data key once the re-key has finished.
    let bob = primary.auth().sign_up("bob@example.com", PASSWORD).unwrap();
    primary.rekey(t.key("b")).unwrap();
    assert!(!primary.key_status().unwrap().finishing());
    let new = sign_in(&primary, "ann@example.com").unwrap();
    let cy = primary.auth().sign_up("cy@example.com", PASSWORD).unwrap();
    // The primary's shipments are sealed under the shipment key its re-key
    // took: refused before anything of them is written (since 0.9.59; the
    // commits before the re-key arrived first before).
    let before = replica.position();
    assert!(matches!(
        ship(&primary, &replica),
        Err(Error::KeyUnavailable)
    ));
    assert_eq!(replica.position(), before);
    assert!(!valid_on(&replica, &old));
    assert!(replica.content().draft(page).unwrap().is_none());
    assert!(!valid_on(&replica, &new));
    assert!(matches!(
        ship(&primary, &replica),
        Err(Error::KeyUnavailable)
    ));
    // Re-keyed with the primary's new key, it follows again.
    replica.rekey(t.key("b")).unwrap();
    assert_eq!(ship(&primary, &replica).unwrap(), primary.position());
    assert!(valid_on(&replica, &old));
    assert!(valid_on(&replica, &new));
    assert!(replica.content().draft(page).unwrap().is_some());
    assert!(replica.auth().account(bob).unwrap().is_some());
    assert!(replica.auth().account(cy).unwrap().is_some());
    let _ = primary.auth().revoke(&old).unwrap();
    let _ = ship(&primary, &replica).unwrap();
    assert!(!valid_on(&replica, &old));
    drop(replica);
    assert!(
        Database::builder(t.at("replica"))
            .keys(t.key("a"))
            .open_replica()
            .is_err()
    );
    let replica = Database::builder(t.at("replica"))
        .keys(t.key("b"))
        .open_replica()
        .unwrap();
    assert!(valid_on(&replica, &new));
    assert!(!valid_on(&replica, &old));
    assert!(replica.auth().account(bob).unwrap().is_some());
    assert!(replica.auth().account(cy).unwrap().is_some());
}

#[test]
fn test_a_replica_rekeyed_first_keeps_following() {
    let t = TempDir::new("replica-first");
    let (primary, replica) = primary_and_replica(&t);
    replica.rekey(t.key("b")).unwrap();
    // It keeps the previous keys: the primary has not been re-keyed yet.
    let status = replica.key_status().unwrap();
    assert_eq!(status.generation(), 1);
    assert!(status.finishing());
    // The primary still commits under its previous keys, through several
    // of the replica's checkpoints and a restart.
    let mut tokens = Vec::new();
    for _ in 0..20 {
        tokens.push(sign_in(&primary, "ann@example.com").unwrap());
        let _ = ship(&primary, &replica).unwrap();
    }
    drop(replica);
    let replica = Database::builder(t.at("replica"))
        .keys(t.key("b"))
        .open_replica()
        .unwrap();
    tokens.push(sign_in(&primary, "ann@example.com").unwrap());
    let _ = ship(&primary, &replica).unwrap();
    // A shipment under the primary's first shipment key, taken while the
    // replica still takes that key.
    let mut stale = Vec::new();
    let _ = primary.ship(replica.position(), &mut stale).unwrap();
    primary.rekey(t.key("b")).unwrap();
    tokens.push(sign_in(&primary, "ann@example.com").unwrap());
    assert_eq!(ship(&primary, &replica).unwrap(), primary.position());
    for token in &tokens {
        assert!(valid_on(&replica, token));
    }
    assert_eq!(replica.key_status().unwrap().generation(), 1);
    // The primary's re-key took a new shipment key, and the first shipment
    // under it made it the replica's only one: the first key opens nothing
    // there any more, after a restart too.
    let refused = |replica: &nex_db::Replica| {
        matches!(
            replica.receive(&mut stale.as_slice()),
            Err(Error::Invalid { reason, .. }) if reason.contains("another key")
        )
    };
    assert!(refused(&replica));
    drop(replica);
    let replica = Database::builder(t.at("replica"))
        .keys(t.key("b"))
        .open_replica()
        .unwrap();
    assert!(refused(&replica));
    tokens.push(sign_in(&primary, "ann@example.com").unwrap());
    assert_eq!(ship(&primary, &replica).unwrap(), primary.position());
    for token in &tokens {
        assert!(valid_on(&replica, token));
    }
}

/// A re-key while the previous one is still finishing (here a replica's,
/// which finishes only once its primary's commits under the new key
/// arrive) is refused and changes nothing: the key ring, the generation,
/// and the key that opens the directory stay as the first re-key left
/// them. Once that one has finished, the next goes through.
#[test]
fn test_a_second_rekey_is_refused_while_the_first_finishes() {
    let t = TempDir::new("second-while-finishing");
    let (primary, replica) = primary_and_replica(&t);
    replica.rekey(t.key("b")).unwrap();
    assert!(replica.key_status().unwrap().finishing());
    let ring = std::fs::read(t.at("replica").join("auth").join("keyring")).unwrap();
    for _ in 0..2 {
        assert!(matches!(
            replica.rekey(t.key("c")),
            Err(Error::Invalid { reason, .. }) if reason.contains("still finishing")
        ));
    }
    assert_eq!(
        std::fs::read(t.at("replica").join("auth").join("keyring")).unwrap(),
        ring
    );
    let status = replica.key_status().unwrap();
    assert_eq!((status.generation(), status.finishing()), (1, true));
    // The primary's re-key reaches it, and its own finishes.
    primary.rekey(t.key("b")).unwrap();
    let token = sign_in(&primary, "ann@example.com").unwrap();
    assert_eq!(ship(&primary, &replica).unwrap(), primary.position());
    assert!(!replica.key_status().unwrap().finishing());
    replica.rekey(t.key("c")).unwrap();
    assert_eq!(replica.key_status().unwrap().generation(), 2);
    assert!(valid_on(&replica, &token));
}

#[test]
fn test_a_backup_holds_the_key_ring() {
    let t = TempDir::new("backup");
    let db = Database::builder(t.at("db"))
        .keys(t.key("a"))
        .open()
        .unwrap();
    let _ = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let _ = db.backup(t.at("before")).unwrap();
    db.rekey(t.key("b")).unwrap();
    let _ = db.auth().sign_up("bo@example.com", PASSWORD).unwrap();
    // The backup from before goes on only in a new directory.
    assert!(matches!(
        db.backup(t.at("before")),
        Err(Error::Invalid { .. })
    ));
    let _ = db.backup(t.at("after")).unwrap();
    let _ = nex_db::restore(t.at("after"), t.at("restored"), RestorePoint::Latest).unwrap();
    assert!(
        Database::builder(t.at("restored"))
            .keys(t.key("a"))
            .open()
            .is_err()
    );
    let restored = Database::builder(t.at("restored"))
        .keys(t.key("b"))
        .open()
        .unwrap();
    assert!(sign_in(&restored, "ann@example.com").is_some());
    assert!(sign_in(&restored, "bo@example.com").is_some());
    drop(restored);
    // The backup from before still opens with the key it was taken under.
    let _ = nex_db::restore(t.at("before"), t.at("old"), RestorePoint::Latest).unwrap();
    let old = Database::builder(t.at("old"))
        .keys(t.key("a"))
        .open()
        .unwrap();
    assert!(sign_in(&old, "ann@example.com").is_some());
}

/// Copy the files of `from` into `to`.
fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else if entry.file_name() != "LOCK" {
            let _ = std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

#[test]
fn test_a_stolen_previous_key_opens_nothing_after_a_rekey() {
    let t = TempDir::new("stolen");
    let db = Database::builder(t.at("db"))
        .keys(t.key("a"))
        .open()
        .unwrap();
    let _ = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    db.rekey(t.key("b")).unwrap();
    let _ = db.auth().sign_up("bo@example.com", PASSWORD).unwrap();
    drop(db);
    // An attacker with a copy of the directory and the previous key: with
    // the ring and the key check as they are, and with both removed so the
    // directory looks never re-keyed.
    copy_dir(&t.at("db"), &t.at("copy"));
    assert!(matches!(
        Database::builder(t.at("copy")).keys(t.key("a")).open(),
        Err(Error::KeyUnavailable)
    ));
    std::fs::remove_file(t.at("copy").join("auth").join("keyring")).unwrap();
    std::fs::remove_file(t.at("copy").join("auth").join("key.check")).unwrap();
    assert!(matches!(
        Database::builder(t.at("copy")).keys(t.key("a")).open(),
        Err(Error::KeyUnavailable)
    ));
}

/// The name a file the database writes whole has while it is new.
fn next_name(path: &std::path::Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".next");
    PathBuf::from(name)
}

/// Where a rename over a file takes two steps (FAT and exFAT remove the old
/// file first), a crash between them leaves the new file only under its
/// `.next` name. The catalog, the key ring, the key check, and the session
/// checkpoint are taken from there, and the database opens whole.
#[test]
fn test_files_a_crash_left_under_their_next_names_are_taken() {
    let t = TempDir::new("next-names");
    let db_dir = t.at("db");
    let db = Database::builder(&db_dir).keys(t.key("a")).open().unwrap();
    let _ = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let token = sign_in(&db, "ann@example.com").unwrap();
    let page = db.content().create(Entity::new("page").path("/a")).unwrap();
    db.rekey(t.key("b")).unwrap();
    drop(db);
    let files = [
        "core/catalog.ckpt",
        "auth/keyring",
        "auth/key.check",
        "auth/sessions.ckpt",
    ];
    for rel in files {
        let path = db_dir.join(rel);
        assert!(path.exists(), "{rel}");
        std::fs::rename(&path, next_name(&path)).unwrap();
    }
    let db = Database::builder(&db_dir).keys(t.key("b")).open().unwrap();
    assert_eq!(generation(&db), Some((1, false)));
    assert!(valid(&db, &token));
    assert!(sign_in(&db, "ann@example.com").is_some());
    assert!(db.content().draft(page).unwrap().is_some());
    for rel in files {
        let path = db_dir.join(rel);
        assert!(path.exists(), "{rel}");
        assert!(!next_name(&path).exists(), "{rel}");
    }
    drop(db);
    // The ring taken from there still refuses the previous key.
    assert!(matches!(
        Database::builder(&db_dir).keys(t.key("a")).open(),
        Err(Error::KeyUnavailable)
    ));
}

/// A replica that received nothing between two re-keys of its primary.
/// Re-keyed with the first new key it cannot open what the primary ships
/// under the second, and it cannot take the second while its own re-key is
/// unfinished, which only the primary's commits finish. It has to be seeded
/// again. This pins the limit; 0.9.58 followed here, as the shipment key
/// stayed the same.
#[test]
fn test_a_replica_that_missed_a_whole_rekey_must_be_seeded_again() {
    let t = TempDir::new("two-rekeys");
    let (primary, replica) = primary_and_replica(&t);
    for key in ["b", "c"] {
        primary.rekey(t.key(key)).unwrap();
        let _ = sign_in(&primary, "ann@example.com").unwrap();
        primary.compact().unwrap();
        assert!(!primary.key_status().unwrap().finishing());
    }
    let before = replica.position();
    replica.rekey(t.key("b")).unwrap();
    assert!(matches!(
        ship(&primary, &replica),
        Err(Error::KeyUnavailable)
    ));
    assert!(matches!(
        replica.rekey(t.key("c")),
        Err(Error::Invalid { reason, .. }) if reason.contains("still finishing")
    ));
    assert_eq!(replica.position(), before);
}

/// The same primary, with one shipment received between the re-keys: the
/// replica follows through both.
#[test]
fn test_a_replica_that_received_between_two_rekeys_follows() {
    let t = TempDir::new("two-rekeys-between");
    let (primary, replica) = primary_and_replica(&t);
    for key in ["b", "c"] {
        primary.rekey(t.key(key)).unwrap();
        replica.rekey(t.key(key)).unwrap();
        let token = sign_in(&primary, "ann@example.com").unwrap();
        assert_eq!(ship(&primary, &replica).unwrap(), primary.position());
        assert!(valid_on(&replica, &token));
        assert!(!replica.key_status().unwrap().finishing());
    }
    assert_eq!(replica.key_status().unwrap().generation(), 2);
}

/// An observer of a replica that calls back into every public method of
/// the replica, re-key and receive included, whatever it is told.
struct CallsBack {
    replica: Arc<std::sync::OnceLock<std::sync::Weak<nex_db::Replica>>>,
    shipment: Arc<Mutex<Vec<u8>>>,
    keys: Keys,
    answered: Arc<Mutex<Vec<String>>>,
}

impl CallsBack {
    fn call_back(&self, why: &str) {
        let Some(replica) = self.replica.get().and_then(std::sync::Weak::upgrade) else {
            return;
        };
        let bytes = self.shipment.lock().unwrap().clone();
        let received = replica.receive(&mut bytes.as_slice()).map(|_| ());
        let position = replica.position();
        let _ = replica.auth().validate("not a token");
        let _ = replica.content().resolve(nex_db::DEFAULT_SITE, "/none");
        let read = replica.read(|_| Ok(()));
        let feed = replica.feed(position).map(|_| ());
        let _ = (replica.health(), replica.path(), replica.key_status());
        let rekeyed = replica.rekey(self.keys.clone());
        self.answered.lock().unwrap().push(format!(
            "{why}: receive {received:?}, read {read:?}, feed {feed:?}, rekey {rekeyed:?}"
        ));
    }
}

impl Observer for CallsBack {
    fn on_commit(&self, _: &nex_db::CommitInfo) {
        self.call_back("commit");
    }
    fn on_security_event(&self, event: &SecurityEvent) {
        self.call_back(&format!("{event:?}"));
    }
    fn on_storage_event(&self, event: &nex_db::StorageEvent) {
        self.call_back(&format!("{event:?}"));
    }
}

/// A replica's observer may call back into the replica, while it is
/// re-keyed and while it receives: nothing waits on itself.
#[test]
fn test_an_observer_that_calls_back_into_the_replica_waits_on_nothing() {
    let t = TempDir::new("replica-calls-back");
    let (primary, replica) = primary_and_replica(&t);
    drop(replica);
    let slot = Arc::new(std::sync::OnceLock::new());
    let (shipment, answered) = (
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(Mutex::new(Vec::new())),
    );
    let replica = Arc::new(
        Database::builder(t.at("replica"))
            .keys(t.key("a"))
            .checkpoint_every(1)
            .observer(CallsBack {
                replica: Arc::clone(&slot),
                shipment: Arc::clone(&shipment),
                keys: t.key("b"),
                answered: Arc::clone(&answered),
            })
            .open_replica()
            .unwrap(),
    );
    slot.set(Arc::downgrade(&replica)).unwrap();
    let _ = sign_in(&primary, "ann@example.com").unwrap();
    let _ = primary
        .ship(replica.position(), &mut *shipment.lock().unwrap())
        .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let (mine, key, bytes) = (
        Arc::clone(&replica),
        t.key("b"),
        shipment.lock().unwrap().clone(),
    );
    let _ = std::thread::spawn(move || {
        let rekeyed = mine.rekey(key).map_err(|e| e.to_string());
        let received = mine
            .receive(&mut bytes.as_slice())
            .map_err(|e| e.to_string());
        let _ = tx.send((rekeyed, received));
    });
    let Ok((rekeyed, received)) = rx.recv_timeout(Duration::from_secs(60)) else {
        panic!(
            "a call back from the observer waits on itself: {:?}",
            answered.lock().unwrap()
        );
    };
    assert_eq!(rekeyed, Ok(()));
    // The observer received the shipment when told of the re-key, so this
    // one continues from a position the replica has passed.
    let _ = received;
    assert_eq!(replica.position(), primary.position());
    assert!(!answered.lock().unwrap().is_empty());
}

fn generation_of(replica: &nex_db::Replica) -> u32 {
    replica.key_status().unwrap().generation()
}

/// A reader that blocks until told to end.
struct Stalls(std::sync::mpsc::Receiver<()>);

impl std::io::Read for Stalls {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        let _ = self.0.recv();
        Ok(0)
    }
}

/// A re-key of a replica whose receive stalls in the middle of a shipment
/// (its sender stopped sending) gives up with `Busy`, and the replica's
/// other calls go on meanwhile.
#[test]
fn test_a_rekey_beside_a_stalled_receive_gives_up_busy() {
    let t = TempDir::new("rekey-stall");
    let (_primary, replica) = primary_and_replica(&t);
    let replica = Arc::new(replica);
    let (go, wait) = std::sync::mpsc::channel();
    let other = Arc::clone(&replica);
    let reader = std::thread::spawn(move || {
        let _ = other.receive(&mut Stalls(wait));
    });
    std::thread::sleep(Duration::from_millis(300));
    let before = generation_of(&replica);
    let started = Instant::now();
    let rekeyed = replica.rekey(t.key("b"));
    assert!(started.elapsed() < Duration::from_secs(30));
    assert!(matches!(rekeyed, Err(Error::Busy { .. })), "{rekeyed:?}");
    let _ = (replica.position(), replica.health(), replica.key_status());
    assert_eq!(generation_of(&replica), before);
    drop(go);
    reader.join().unwrap();
    // Once the receive has ended, the re-key goes through.
    replica.rekey(t.key("b")).unwrap();
}
