//! Attacks that must fail: what a stolen disk, a timing probe, a guessing
//! attacker, an application bug, or an intruder in the process can get out
//! of the database.
//!
//! Each test states the attack and what stops it. Other attacks are tested
//! where the defence lives: tampered log and checkpoint bytes (`recovery`),
//! the audit chain, sealed-section sizes, revocations on every path
//! (`commit`, `backup`, `split`), erasure (`erasure`), and realms (`realms`).

use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use nex_db::{Database, Entity, Error, Keys, SessionSpec, SignIn, Validation};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-attacks-{name}-{}-{}",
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

fn files_under(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files_under(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// A stolen disk or backup without the key: no file holds an identifier,
/// a password, or a session token (or its random part in base64). The key
/// lives outside the directory here, as in production.
#[test]
fn test_files_without_the_key_hold_no_identifier_password_or_token() {
    let dir = TempDir::new("disk");
    let key_dir = TempDir::new("key");
    std::fs::create_dir_all(&key_dir.0).unwrap();
    let identifier = "alice.secret.identifier@example.com";
    let password = "correct horse battery staple 9417";
    let token_text;
    {
        let db = Database::builder(&dir.0)
            .keys(Keys::file(key_dir.0.join("root.key")))
            .open()
            .unwrap();
        let hashed = db.auth().hash_password(password).unwrap();
        let account = db.auth().create_account(identifier, &hashed).unwrap();
        let token = db
            .auth()
            .issue_session(account, SessionSpec::web())
            .unwrap();
        token_text = token.as_str().to_owned();
        // A failed sign-in and a sign-in, so counters and sessions are
        // written too.
        assert!(matches!(
            db.auth()
                .sign_in(identifier, "wrong password", SessionSpec::web())
                .unwrap(),
            SignIn::Failed
        ));
        assert!(matches!(
            db.auth()
                .sign_in(identifier, password, SessionSpec::web())
                .unwrap(),
            SignIn::Success { .. }
        ));
        let backup = dir.0.with_extension("backup");
        let _ = db.backup(&backup).unwrap();
        // The directory and the backup both count as the stolen disk.
        let mut files = Vec::new();
        files_under(&backup, &mut files);
        assert!(!files.is_empty());
        for file in &files {
            let bytes = std::fs::read(file).unwrap();
            assert!(!contains(&bytes, identifier.as_bytes()), "{file:?}");
            assert!(!contains(&bytes, password.as_bytes()), "{file:?}");
            assert!(!contains(&bytes, token_text.as_bytes()), "{file:?}");
        }
        let _ = std::fs::remove_dir_all(&backup);
    }
    let mut files = Vec::new();
    files_under(&dir.0, &mut files);
    assert!(files.len() > 3);
    for file in &files {
        let bytes = std::fs::read(file).unwrap();
        assert!(!contains(&bytes, identifier.as_bytes()), "{file:?}");
        assert!(!contains(&bytes, password.as_bytes()), "{file:?}");
        assert!(!contains(&bytes, token_text.as_bytes()), "{file:?}");
        // The random part of a token is its last 44 characters.
        assert!(!contains(&bytes, &token_text.as_bytes()[4..]), "{file:?}");
    }
    // And without the key the database does not open.
    std::fs::remove_file(key_dir.0.join("root.key")).unwrap();
    assert!(
        Database::builder(&dir.0)
            .keys(Keys::file(key_dir.0.join("root.key")))
            .open()
            .is_err()
    );
}

/// No call hands out a password hash, not even through `Debug`.
#[test]
fn test_no_call_shows_a_password_hash() {
    let dir = TempDir::new("hash");
    let db = Database::open(&dir.0).unwrap();
    let hashed = db.auth().hash_password("a password to hide").unwrap();
    let shown = format!("{hashed:?}");
    assert!(!shown.contains("argon2"), "{shown}");
    assert!(!shown.contains('$'), "{shown}");
    let account = db
        .auth()
        .create_account("hash@example.com", &hashed)
        .unwrap();
    let view = format!("{:?}", db.auth().account(account).unwrap());
    assert!(!view.contains("argon2"), "{view}");
    assert!(!view.contains("hash@example.com"), "{view}");
}

/// Account enumeration by timing: a wrong password for an identifier that
/// exists costs the same Argon2id hash as an identifier that does not.
///
/// Measured in pairs: each round times a sign-in of a known and of an
/// unknown identifier back to back, in alternating order, and keeps the
/// ratio of the two. Other tests of this binary hash at the same time, so
/// one sign-in can be slow for reasons of its own; a slow stretch of the
/// machine slows both halves of a pair alike. The test fails when the
/// median ratio is off by more than `LEAK` either way. One hash more on
/// either side doubles its time and a missing hash divides it by a hundred:
/// a gap every round shows, which noise does not put in the median.
#[test]
fn test_known_and_unknown_identifiers_take_the_same_time() {
    // Enough rounds that a shared runner's slow stretches do not move the
    // median: 15 were seen to give 0.64 on a macOS runner with no leak.
    const ROUNDS: usize = 31;
    const LEAK: f64 = 1.5;
    let dir = TempDir::new("timing");
    let db = Database::open(&dir.0).unwrap();
    let hashed = db.auth().hash_password("the right password").unwrap();
    // A known account per round: ten failures lock one out.
    for i in 0..=ROUNDS {
        let _ = db
            .auth()
            .create_account(&format!("known{i}@example.com"), &hashed)
            .unwrap();
    }
    let time = |identifier: &str| {
        let started = Instant::now();
        let outcome = db
            .auth()
            .sign_in(identifier, "a wrong password", SessionSpec::web())
            .unwrap();
        assert!(matches!(outcome, SignIn::Failed));
        started.elapsed()
    };
    // Warm both paths (the first unknown identifier builds the dummy hash).
    let _ = time(&format!("known{ROUNDS}@example.com"));
    let _ = time("nobody@example.com");
    let mut ratios = Vec::with_capacity(ROUNDS);
    for i in 0..ROUNDS {
        let (known, unknown) = (
            format!("known{i}@example.com"),
            format!("nobody{i}@example.com"),
        );
        let (k, u) = if i % 2 == 0 {
            let k = time(&known);
            (k, time(&unknown))
        } else {
            let u = time(&unknown);
            (time(&known), u)
        };
        // Both are one Argon2id hash: tens of milliseconds.
        assert!(k > Duration::from_millis(2) && u > Duration::from_millis(2));
        ratios.push(k.as_secs_f64() / u.as_secs_f64());
    }
    ratios.sort_by(f64::total_cmp);
    let median = ratios[ROUNDS / 2];
    assert!(
        (1.0 / LEAK..LEAK).contains(&median),
        "known/unknown median {median:.2} over {ROUNDS} rounds: {ratios:.2?}"
    );
}

/// Credential stuffing: repeated failures lock the account, and the lock
/// survives a restart (the counter is durable).
#[test]
fn test_a_lock_out_survives_a_restart() {
    let dir = TempDir::new("lockout");
    {
        let db = Database::open(&dir.0).unwrap();
        let hashed = db.auth().hash_password("the right password").unwrap();
        let _ = db
            .auth()
            .create_account("stuffed@example.com", &hashed)
            .unwrap();
        for _ in 0..20 {
            let _ = db
                .auth()
                .sign_in("stuffed@example.com", "guess", SessionSpec::web())
                .unwrap();
        }
    }
    let db = Database::open(&dir.0).unwrap();
    assert!(matches!(
        db.auth()
            .sign_in(
                "stuffed@example.com",
                "the right password",
                SessionSpec::web()
            )
            .unwrap(),
        SignIn::LockedOut { .. }
    ));
}

/// Guessed tokens: a well-formed token that was never issued is `Unknown`,
/// and a malformed one is `Malformed`, whatever its shape.
#[test]
fn test_guessed_tokens_are_never_accepted() {
    let dir = TempDir::new("guess");
    let db = Database::open(&dir.0).unwrap();
    let hashed = db.auth().hash_password("pw for guessing").unwrap();
    let account = db
        .auth()
        .create_account("guess@example.com", &hashed)
        .unwrap();
    let real = db
        .auth()
        .issue_session(account, SessionSpec::web())
        .unwrap();
    let text = real.as_str().to_owned();
    // The same token with one character changed. Characters 5 on carry
    // the random part: any change is a token never issued. Characters 1 to
    // 4 carry only the routing prefix, which is never trusted and names no
    // session, so the session is the same one.
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let changed = |i: usize| {
        let mut bytes = text.clone().into_bytes();
        let c = bytes[i];
        bytes[i] = alphabet[(alphabet.iter().position(|a| *a == c).unwrap() + 1) % 64];
        String::from_utf8(bytes).unwrap()
    };
    for i in 5..text.len() {
        assert!(
            matches!(db.auth().validate(changed(i)).unwrap(), Validation::Unknown),
            "position {i}"
        );
    }
    for i in 1..5 {
        match db.auth().validate(changed(i)).unwrap() {
            Validation::Valid(s) => assert_eq!(s.account(), account, "position {i}"),
            other => panic!("position {i}: {other:?}"),
        }
    }
    for junk in ["", "x", &"A".repeat(48), &format!("{text}A"), &text[1..]] {
        assert!(!matches!(
            db.auth().validate(junk).unwrap(),
            Validation::Valid(_)
        ));
    }
    assert!(matches!(
        db.auth().validate(&text).unwrap(),
        Validation::Valid(_)
    ));
}

/// An application bug cannot read auth data through content: the content
/// engine's code never names the auth engine, and the auth engine's never
/// names content. Checked on the source, so a change that adds such a path
/// fails here.
#[test]
fn test_engines_never_reach_each_other() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let check = |dir: &str, forbidden: &[&str]| {
        let mut files = Vec::new();
        files_under(&root.join(dir), &mut files);
        assert!(!files.is_empty());
        for file in files {
            let text = std::fs::read_to_string(&file).unwrap();
            for word in forbidden {
                assert!(!text.contains(word), "{file:?} names {word}");
            }
        }
    };
    check("content", &["crate::auth", "super::auth", "AuthEngine"]);
    check("auth", &["crate::content", "ContentEngine"]);
}

/// Counts decoy events.
struct Decoys(std::sync::Arc<std::sync::atomic::AtomicU32>);

impl nex_db::Observer for Decoys {
    fn on_security_event(&self, event: &nex_db::SecurityEvent) {
        if *event == nex_db::SecurityEvent::DecoyPresented {
            let _ = self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Probing with a stolen or planted token: a decoy is answered `Unknown`,
/// as any token never issued, and raises an event. It survives a restart
/// (from the log, and from the checkpoint written at close), is never
/// listed as a session, and `revoke` retires it (then it raises nothing).
#[test]
fn test_a_decoy_answers_unknown_and_raises_an_event() {
    use std::sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    };
    let dir = TempDir::new("decoy");
    let hits = Arc::new(AtomicU32::new(0));
    let open = || {
        Database::builder(&dir.0)
            .observer(Decoys(Arc::clone(&hits)))
            .open()
            .unwrap()
    };
    let decoy;
    {
        let db = open();
        let hashed = db.auth().hash_password("pw for decoys").unwrap();
        let account = db
            .auth()
            .create_account("decoy@example.com", &hashed)
            .unwrap();
        let _ = db
            .auth()
            .issue_session(account, SessionSpec::web())
            .unwrap();
        decoy = db.auth().plant_decoy().unwrap();
        assert_eq!(decoy.as_str().len(), 48);
        assert!(matches!(
            db.auth().validate(decoy.as_str()).unwrap(),
            Validation::Unknown
        ));
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        // A token never issued raises nothing.
        let other = format!("AQAA{}", "B".repeat(44));
        assert!(matches!(
            db.auth().validate(&other).unwrap(),
            Validation::Unknown
        ));
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        // At a snapshot too.
        let seen = db.read(|r| r.auth().validate(decoy.as_str())).unwrap();
        assert!(matches!(seen, Validation::Unknown));
        assert_eq!(hits.load(Ordering::Relaxed), 2);
        // Not a session of anyone.
        assert_eq!(db.auth().sessions(account).unwrap().len(), 1);
    }
    let db = open();
    assert!(matches!(
        db.auth().validate(decoy.as_str()).unwrap(),
        Validation::Unknown
    ));
    assert_eq!(hits.load(Ordering::Relaxed), 3);
    // Since 0.8 `revoke` raises the alarm too and leaves the decoy planted;
    // `retire_decoy` removes it.
    assert!(!db.auth().revoke(&decoy).unwrap());
    assert_eq!(hits.load(Ordering::Relaxed), 4);
    assert!(db.auth().retire_decoy(&decoy).unwrap());
    assert!(matches!(
        db.auth().validate(decoy.as_str()).unwrap(),
        Validation::Unknown
    ));
    assert_eq!(hits.load(Ordering::Relaxed), 4);
    drop(db);
    let db = open();
    assert!(matches!(
        db.auth().validate(decoy.as_str()).unwrap(),
        Validation::Unknown
    ));
    assert_eq!(
        hits.load(Ordering::Relaxed),
        4,
        "a retired decoy stays gone"
    );
}

/// Attack: an application issues a session straight to an account an
/// administrator has suspended, banned, or erased (a forgotten check in its
/// own sign-in path). `issue_session` reads the standing itself and refuses,
/// including a suspension staged earlier in the same transaction.
#[test]
fn test_no_session_for_an_account_that_may_not_sign_in() {
    use nex_db::{Error, Standing};
    let t = TempDir::new("standing");
    let db = Database::open(&t.0).unwrap();
    let ann = db
        .auth()
        .sign_up("ann@example.com", "a long password")
        .unwrap();
    let refused = |r: nex_db::Result<nex_db::Token>| {
        matches!(
            r,
            Err(Error::Invalid {
                field: "account",
                reason: "may not sign in"
            })
        )
    };
    let later = std::time::SystemTime::now() + Duration::from_secs(3600);
    for standing in [
        Standing::Suspended {
            until: None,
            reason: 1,
        },
        Standing::Suspended {
            until: Some(later),
            reason: 1,
        },
        Standing::Banned { reason: 2 },
        Standing::LockedOut { until: later },
    ] {
        db.auth().set_standing(ann, standing, None).unwrap();
        assert!(
            refused(db.auth().issue_session(ann, SessionSpec::web())),
            "{standing:?}"
        );
    }
    // Lifted: sessions again.
    db.auth().set_standing(ann, Standing::Active, None).unwrap();
    assert!(db.auth().issue_session(ann, SessionSpec::web()).is_ok());
    // A suspension earlier in the same transaction counts.
    let r: nex_db::Result<nex_db::Token> = db.commit(|tx| {
        tx.auth().set_standing(
            ann,
            Standing::Suspended {
                until: None,
                reason: 3,
            },
            None,
        )?;
        tx.auth().issue_session(ann, SessionSpec::web())
    });
    assert!(refused(r));
    // An expired suspension no longer blocks.
    let past = std::time::SystemTime::now() - Duration::from_secs(1);
    db.auth()
        .set_standing(
            ann,
            Standing::Suspended {
                until: Some(past),
                reason: 4,
            },
            None,
        )
        .unwrap();
    assert!(db.auth().issue_session(ann, SessionSpec::web()).is_ok());
    // Erased: no such account.
    db.auth().erase_account(ann).unwrap();
    assert!(matches!(
        db.auth().issue_session(ann, SessionSpec::web()),
        Err(Error::Invalid {
            reason: "no such account",
            ..
        })
    ));
}

/// An intruder running code in the process, after the operator sealed the
/// database and took the key file away: the keys are out of memory, so the
/// intruder can neither check nor issue a token, nor read an account; an
/// unseal fails without the key, and so does a restart. Content still
/// serves. Stops it: the seal drops every auth key and refuses every auth
/// call; the key is fetched again only from its source.
#[test]
fn test_an_intruder_after_a_seal_gets_no_auth_key_back() {
    let dir = TempDir::new("sealed");
    let key_dir = TempDir::new("sealed-key");
    std::fs::create_dir_all(&key_dir.0).unwrap();
    let key = key_dir.0.join("root.key");
    let offline = key_dir.0.join("offline.key");
    let open = || Database::builder(&dir.0).keys(Keys::file(&key)).open();
    let db = open().unwrap();
    let account = db
        .auth()
        .sign_up("ann@example.com", "a long password")
        .unwrap();
    let token = db
        .auth()
        .issue_session(account, SessionSpec::web())
        .unwrap();
    let page = db.content().create(Entity::new("page").path("/a")).unwrap();

    // The operator seals and takes the key offline.
    db.seal().unwrap();
    std::fs::rename(&key, &offline).unwrap();

    // The intruder, with the database handle.
    assert!(matches!(db.auth().validate(&token), Err(Error::Sealed)));
    assert!(matches!(
        db.auth().issue_session(account, SessionSpec::web()),
        Err(Error::Sealed)
    ));
    assert!(matches!(db.auth().account(account), Err(Error::Sealed)));
    assert!(matches!(
        db.auth()
            .sign_in("ann@example.com", "a long password", SessionSpec::web()),
        Err(Error::Sealed)
    ));
    assert!(matches!(db.unseal(), Err(Error::KeyUnavailable)));
    assert!(db.is_sealed());
    assert!(db.content().draft(page).unwrap().is_some());
    // A restart does not help: the database does not open without its key.
    drop(db);
    assert!(open().is_err());

    // The operator brings the key back and unseals.
    std::fs::rename(&offline, &key).unwrap();
    let db = open().unwrap();
    assert!(db.is_sealed());
    db.unseal().unwrap();
    assert!(matches!(
        db.auth().validate(&token).unwrap(),
        Validation::Valid(_)
    ));
}

/// Counts refused admin listings.
struct Exhausted(std::sync::Arc<std::sync::atomic::AtomicU32>);

impl nex_db::Observer for Exhausted {
    fn on_security_event(&self, event: &nex_db::SecurityEvent) {
        if *event == nex_db::SecurityEvent::ListingBudgetExhausted {
            let _ = self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// A compromised application walks every account and lists its sessions
/// and API keys, to copy them out through ordinary typed calls. The realm's
/// listing budget, which lets as many accounts be listed a minute as it
/// has items, stops the walk within the minute, every refusal raises an
/// event, and sign-in and session checks keep working for everyone else.
#[test]
fn test_a_walk_over_every_account_is_stopped_by_the_listing_budget() {
    use std::sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    };
    let dir = TempDir::new("listing-walk");
    let hits = Arc::new(AtomicU32::new(0));
    let db = Database::builder(&dir.0)
        .observer(Exhausted(Arc::clone(&hits)))
        .open()
        .unwrap();
    db.set_realm_policy("users", nex_db::RealmPolicy::new().listing_budget(20))
        .unwrap();
    let password = db.auth().hash_password("a long password").unwrap();
    let mut accounts = Vec::new();
    for n in 0..100 {
        let account = db
            .auth()
            .create_account(&format!("user{n}@example.com"), &password)
            .unwrap();
        let _ = db
            .auth()
            .issue_session(account, SessionSpec::web())
            .unwrap();
        accounts.push(account);
    }
    let token = db
        .auth()
        .issue_session(accounts[0], SessionSpec::web())
        .unwrap();

    let into = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        % 60_000;
    if into > 45_000 {
        std::thread::sleep(Duration::from_millis(60_100 - into as u64));
    }
    let mut listed = 0;
    let mut answered = 0;
    let mut refused = 0;
    for &account in &accounts {
        for result in [
            db.auth().sessions(account).map(|s| s.len()),
            db.auth().api_keys(account).map(|k| k.len()),
        ] {
            match result {
                Ok(items) => {
                    listed += items.max(1);
                    answered += 1;
                }
                Err(Error::Busy { .. }) => refused += 1,
                Err(other) => panic!("{other}"),
            }
        }
    }
    // The walk got as many accounts as the budget, both listings of each
    // (the first has two sessions), and then nothing.
    assert_eq!(listed, 41);
    assert_eq!(answered, 40);
    assert_eq!(refused, 200 - answered);
    assert_eq!(hits.load(Ordering::Relaxed), refused);
    assert!(matches!(
        db.auth().validate(&token).unwrap(),
        Validation::Valid(_)
    ));
    assert!(matches!(
        db.auth()
            .sign_in("user7@example.com", "a long password", SessionSpec::web())
            .unwrap(),
        SignIn::Success { .. }
    ));
}

/// An identifier row (kept in the clear) that names an account whose sealed
/// record does not list it is refused as `Unreadable` on every lookup: a
/// sign-in, a single-use token, and a sign-in through a linked identity.
#[test]
fn test_an_identifier_row_pointed_at_another_account_is_refused() {
    let dir = TempDir::new("moved-identifier");
    let db_dir = dir.0.join("db");
    let keys = || Keys::file(dir.0.join("elsewhere.key"));
    let mismatches = Mismatches::default();
    let open = || {
        Database::builder(&db_dir)
            .keys(keys())
            .observer(mismatches.clone())
            .open()
            .unwrap()
    };
    let password = "a long enough password";
    let (admin, mallory, carol) = {
        let db = open();
        let admin = db.auth().sign_up("admin@example.com", password).unwrap();
        let mallory = db.auth().sign_up("mallory@example.com", password).unwrap();
        let carol = db.auth().sign_up("carol@example.com", password).unwrap();
        db.auth()
            .link_external(mallory, "https://idp.example.com", "mallory-1")
            .unwrap();
        db.compact().unwrap();
        (admin, mallory, carol)
    };
    {
        let store = lsm_db::Lsm::open(db_dir.join("auth").join("accounts")).unwrap();
        let rows: Vec<(Vec<u8>, Vec<u8>)> = store.scan(vec![0u8]..vec![0xffu8]).unwrap().collect();
        let moved: Vec<_> = rows
            .iter()
            .filter(|(k, v)| k.get(4) == Some(&b'i') && v.as_slice() == mallory.as_bytes())
            .collect();
        assert_eq!(moved.len(), 2, "the address and the linked identity");
        for (key, _) in moved {
            store.put(key.clone(), admin.as_bytes()).unwrap();
        }
        store.flush().unwrap();
    }
    // The store's state row keeps the database closed (0.9.57). Accepted as
    // it is, the rows are still checked on every lookup.
    assert!(matches!(
        Database::builder(&db_dir).keys(keys()).open(),
        Err(Error::WrittenByOlderVersion { .. })
    ));
    let _ = nex_db::reauthenticate(&db_dir, keys()).unwrap();
    let db = open();
    let refused = |result: Result<String, Error>| match result {
        Err(Error::Unreadable { .. }) => {}
        other => panic!("refused as corrupt, got {other:?}"),
    };
    refused(
        db.auth()
            .verify_password("mallory@example.com", password)
            .map(|c| format!("{c:?}")),
    );
    refused(
        db.auth()
            .single_use_token_for(
                "mallory@example.com",
                nex_db::Purpose::ResetPassword,
                Duration::from_secs(600),
            )
            .map(|t| format!("{:?}", t.is_some())),
    );
    refused(
        db.auth()
            .find_external("https://idp.example.com", "mallory-1")
            .map(|a| format!("{a:?}")),
    );
    // Each refusal told the owner, not only the caller.
    assert_eq!(mismatches.0.load(std::sync::atomic::Ordering::Relaxed), 3);
    // The administrator's own identifier still works, and so does every
    // other account: one bad row stops no one else's sign-in or listing.
    for (who, account) in [("admin@example.com", admin), ("carol@example.com", carol)] {
        assert!(matches!(
            db.auth().verify_password(who, password).unwrap(),
            nex_db::PasswordCheck::Verified(found) if found == account
        ));
        let _ = db
            .auth()
            .sign_in(who, password, SessionSpec::web())
            .unwrap();
    }
    for account in [admin, mallory, carol] {
        assert!(db.auth().account(account).unwrap().is_some());
        let _ = db.auth().sessions(account).unwrap();
    }
    assert_eq!(mismatches.0.load(std::sync::atomic::Ordering::Relaxed), 3);
}

/// Counts [`nex_db::SecurityEvent::IdentifierMismatch`].
#[derive(Clone, Default)]
struct Mismatches(std::sync::Arc<std::sync::atomic::AtomicUsize>);

impl nex_db::Observer for Mismatches {
    fn on_security_event(&self, event: &nex_db::SecurityEvent) {
        if matches!(event, nex_db::SecurityEvent::IdentifierMismatch) {
            let _ = self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// A copy of the directory tree `from` at `to`, replacing what is there.
fn put_tree(from: &Path, to: &Path) {
    let _ = std::fs::remove_dir_all(to);
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let to = to.join(entry.file_name());
        if entry.path().is_dir() {
            put_tree(&entry.path(), &to);
        } else {
            let _ = std::fs::copy(entry.path(), to).unwrap();
        }
    }
}

#[test]
fn test_an_older_account_store_and_log_put_back_keep_the_database_closed() {
    let dir = TempDir::new("older-store");
    let saved = TempDir::new("older-store-saved");
    let password = "correct horse battery staple";
    {
        let db = Database::open(&dir.0).unwrap();
        let hash = db.auth().hash_password(password).unwrap();
        let _ = db.auth().create_account("ann@example.com", &hash).unwrap();
    }
    for part in ["auth/accounts", "core/log"] {
        put_tree(&dir.0.join(part), &saved.0.join(part));
    }
    {
        let db = Database::open(&dir.0).unwrap();
        let hash = db.auth().hash_password(password).unwrap();
        let bob = db.auth().create_account("bob@example.com", &hash).unwrap();
        db.auth().erase_account(bob).unwrap();
    }
    for part in ["auth/accounts", "core/log"] {
        put_tree(&saved.0.join(part), &dir.0.join(part));
    }
    match Database::open(&dir.0) {
        Err(Error::Corrupt { what, .. }) => assert!(what.contains("behind"), "{what}"),
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("opened with the older account store"),
    }
}
