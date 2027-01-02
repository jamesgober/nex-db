//! Split auth: the auth engines in a process of their own.
//!
//! This binary is also the auth process: `main` hands over to
//! `serve_auth_process` when the database started it as one. Tests run one
//! after another; each failure is reported and the run fails at the end.

use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
    time::Duration,
};

use nex_db::{
    ApiKeyCheck, AuthMode, Change, DEFAULT_SITE, Database, Entity, Error, Health, Keys,
    PasswordCheck, Purpose, RealmPolicy, RestorePoint, RevokeReason, Role, SessionSpec, SignIn,
    Standing, Validation, Value,
};

const PASSWORD: &str = "correct horse battery staple";

/// The number of re-keys and whether the last is finishing.
fn generation(db: &Database) -> Option<(u32, bool)> {
    db.key_status().map(|s| (s.generation(), s.finishing()))
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-split-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )))
    }

    fn at(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn split(dir: &Path) -> Database {
    Database::builder(dir)
        .auth(AuthMode::separate_process())
        .open()
        .unwrap()
}

fn embedded(dir: &Path) -> Database {
    Database::open(dir).unwrap()
}

#[path = "support/random_restore.rs"]
mod random_restore;

/// Random account operations before and after a restore point, then a
/// restore to every third point, each opened with split auth (see
/// `support/random_restore.rs`). Two fixed seeds; `NEX_RESTORE_SEEDS` adds
/// more.
fn test_restores_of_random_account_operations_while_split() {
    for seed in random_restore::seeds(&[11, 5]) {
        let t = TempDir::new(&format!("random-restore-{seed}"));
        random_restore::run(&t.0, seed, 15, 3, &|dir, events| {
            Database::builder(dir)
                .auth(AuthMode::separate_process())
                .observer(events)
                .open()
        });
    }
}

fn sign_up(db: &Database, who: &str) -> nex_db::AccountId {
    let hash = db.auth().hash_password(PASSWORD).unwrap();
    db.auth().create_account(who, &hash).unwrap()
}

fn sign_in(db: &Database, who: &str) -> SignIn {
    db.auth()
        .sign_in(who, PASSWORD, SessionSpec::web())
        .unwrap()
}

fn token_of(sign_in: SignIn) -> nex_db::Token {
    match sign_in {
        SignIn::Success { token, .. } => token,
        other => panic!("not signed in: {other:?}"),
    }
}

fn test_sign_up_across_engines_reopens_in_either_mode() {
    let t = TempDir::new("signup");
    let dir = t.at("db");
    let (account, rid, token) = {
        let db = split(&dir);
        assert!(db.auth_process_id().is_some());
        let hash = db.auth().hash_password(PASSWORD).unwrap();
        let (account, rid) = db
            .commit(|tx| {
                let account = tx.auth().create_account("ann@example.com", &hash)?;
                let rid = tx.content().create(
                    Entity::new("profile")
                        .field("account", account)
                        .path("/u/ann"),
                )?;
                Ok((account, rid))
            })
            .unwrap();
        let token = token_of(sign_in(&db, "ann@example.com"));
        assert!(
            matches!(db.auth().validate(&token).unwrap(), Validation::Valid(s) if s.account() == account)
        );
        (account, rid, token)
    };
    // Split again: everything is back.
    {
        let db = split(&dir);
        assert!(db.auth().account(account).unwrap().is_some());
        assert!(db.content().draft(rid).unwrap().is_some());
        assert!(
            matches!(db.auth().validate(&token).unwrap(), Validation::Valid(s) if s.account() == account)
        );
        let _ = db.auth().create_account(
            "bo@example.com",
            &db.auth().hash_password(PASSWORD).unwrap(),
        );
    }
    // Embedded: the same directory opens, with the same accounts and
    // sessions.
    {
        let db = embedded(&dir);
        assert!(db.auth_process_id().is_none());
        assert!(
            matches!(db.auth().validate(&token).unwrap(), Validation::Valid(s) if s.account() == account)
        );
        assert!(matches!(
            sign_in(&db, "bo@example.com"),
            SignIn::Success { .. }
        ));
        assert!(db.content().draft(rid).unwrap().is_some());
        let _ = sign_up(&db, "cy@example.com");
    }
    // And split once more, after embedded commits.
    let db = split(&dir);
    assert!(matches!(
        sign_in(&db, "cy@example.com"),
        SignIn::Success { .. }
    ));
    assert!(matches!(
        db.auth()
            .sign_in("cy@example.com", "wrong", SessionSpec::web())
            .unwrap(),
        SignIn::Failed
    ));
}

/// A session issued with its id in a commit, through the auth process:
/// the same id `validate` and `sessions` give, here and after the
/// database reopens embedded.
fn test_session_ids_on_issue_while_split() {
    let t = TempDir::new("session-id");
    let dir = t.at("db");
    let (account, token, id) = {
        let db = split(&dir);
        let hash = db.auth().hash_password(PASSWORD).unwrap();
        let (account, token, id) = db
            .commit(|tx| {
                let account = tx.auth().create_account("ann@example.com", &hash)?;
                let (token, id) = tx
                    .auth()
                    .issue_session_with_id(account, SessionSpec::web())?;
                let _ = tx
                    .content()
                    .create(Entity::new("session").path(format!("/s/{id}")))?;
                Ok((account, token, id))
            })
            .unwrap();
        assert!(
            matches!(db.auth().validate(&token).unwrap(), Validation::Valid(s) if s.id() == id)
        );
        let listed: Vec<_> = db
            .auth()
            .sessions(account)
            .unwrap()
            .iter()
            .map(nex_db::SessionInfo::id)
            .collect();
        assert_eq!(listed, [id]);
        (account, token, id)
    };
    let db = embedded(&dir);
    assert!(matches!(db.auth().validate(&token).unwrap(), Validation::Valid(s) if s.id() == id));
    assert!(db.auth().revoke_session(account, id).unwrap());
}

/// The name a copy of this program runs under to act as an auth program of
/// 0.9.54, which speaks auth messages 3.
const PROTOCOL_3_PROGRAM: &str = "nex-db-protocol-3";

/// Answer the hello as an auth program of 0.9.54 does, naming messages 3,
/// then wait for the application to go.
fn serve_as_protocol_3() {
    use std::io::{Read, Write};
    let mut input = std::io::stdin().lock();
    let mut len = [0u8; 4];
    if input.read_exact(&mut len).is_err() {
        return;
    }
    let mut frame = vec![0u8; u32::from_le_bytes(len) as usize];
    if input.read_exact(&mut frame).is_err() || frame.len() < 10 {
        return;
    }
    // The reply: the request's id, OK, the hello reply's mark, messages 3,
    // and the version.
    let mut body = frame[..8].to_vec();
    body.push(0);
    body.extend_from_slice(b"NXDBAUTH");
    body.extend_from_slice(&3u32.to_le_bytes());
    body.extend_from_slice(&6u32.to_le_bytes());
    body.extend_from_slice(b"0.9.54");
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(&u32::try_from(body.len()).unwrap().to_le_bytes());
    let _ = out.write_all(&body);
    let _ = out.flush();
    let _ = std::io::copy(&mut input, &mut std::io::sink());
}

/// Send this build's auth process the hello an application of 0.9.54
/// sends (messages 3) and return the text of the error it answers with.
fn hello_as_protocol_3(dir: &Path) -> String {
    use std::io::{Read, Write};
    let put_str = |out: &mut Vec<u8>, s: &str| {
        out.extend_from_slice(&u32::try_from(s.len()).unwrap().to_le_bytes());
        out.extend_from_slice(s.as_bytes());
    };
    let mut frame = Vec::new();
    frame.extend_from_slice(&1u64.to_le_bytes());
    frame.extend_from_slice(&1u16.to_le_bytes());
    put_str(&mut frame, dir.to_str().unwrap());
    frame.push(1); // keys in the directory
    frame.push(0); // not a new database
    frame.extend_from_slice(&100_000u64.to_le_bytes());
    frame.extend_from_slice(&3u32.to_le_bytes());
    put_str(&mut frame, "0.9.54");
    frame.extend_from_slice(&(64u64 << 20).to_le_bytes());
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .env("NEX_DB_AUTH_PROCESS", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin
        .write_all(&u32::try_from(frame.len()).unwrap().to_le_bytes())
        .unwrap();
    stdin.write_all(&frame).unwrap();
    stdin.flush().unwrap();
    let mut reply = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut reply)
        .unwrap();
    drop(stdin);
    assert!(child.wait().unwrap().success());
    // A length, the request's id, ERR, then Error::Storage: its what and
    // its source, each with a u16 length.
    assert_eq!(&reply[4..12], &1u64.to_le_bytes());
    assert_eq!(reply[12], 1, "the hello was not refused");
    assert_eq!(reply[13], 8, "not Error::Storage");
    let text = |at: usize| {
        let len = usize::from(u16::from_le_bytes([reply[at], reply[at + 1]]));
        (
            String::from_utf8(reply[at + 2..at + 2 + len].to_vec()).unwrap(),
            at + 2 + len,
        )
    };
    let (what, at) = text(14);
    let (source, _) = text(at);
    format!("{what}: {source}")
}

/// A peer of 0.9.54 (auth messages 3) is refused in the hello,
/// both ways, with an error that names both sides' messages and versions,
/// and leaves the database unlocked and as it was: it opens split and
/// serves at once.
fn test_a_protocol_3_peer_is_refused_in_the_hello_both_ways() {
    let t = TempDir::new("protocol-3");
    let dir = t.at("db");
    {
        let db = split(&dir);
        let _ = sign_up(&db, "ann@example.com");
    }
    let ours = format!("messages 7 (nex-db {})", env!("CARGO_PKG_VERSION"));
    let theirs = "messages 3 (nex-db 0.9.54)";

    // An auth program of 0.9.54 under this application.
    let program = t.at(&format!(
        "{PROTOCOL_3_PROGRAM}{}",
        std::env::consts::EXE_SUFFIX
    ));
    std::fs::copy(std::env::current_exe().unwrap(), &program).unwrap();
    for _ in 0..2 {
        let err = match Database::builder(&dir)
            .auth(AuthMode::separate_process_program(&program))
            .open()
        {
            Err(err) => err,
            Ok(_) => panic!("an auth program of messages 3 was taken"),
        };
        let text = err.to_string();
        assert!(matches!(err, Error::Storage { .. }), "{text}");
        assert!(text.contains(theirs) && text.contains(&ours), "{text}");
        let db = split(&dir);
        let _ = token_of(sign_in(&db, "ann@example.com"));
    }

    // An application of 0.9.54 to this auth program: refused before the
    // auth process opens anything.
    for n in 0..2 {
        let text = hello_as_protocol_3(&dir);
        assert!(text.contains(theirs) && text.contains(&ours), "{text}");
        let db = split(&dir);
        let _ = token_of(sign_in(&db, "ann@example.com"));
        let _ = sign_up(&db, &format!("bo{n}@example.com"));
    }
}

fn test_sessions_revoke_and_standing() {
    let t = TempDir::new("sessions");
    let db = split(&t.at("db"));
    let ann = sign_up(&db, "ann@example.com");
    let one = token_of(sign_in(&db, "ann@example.com"));
    let two = token_of(sign_in(&db, "ann@example.com"));
    assert_eq!(db.auth().sessions(ann).unwrap().len(), 2);
    // A validated session names its listed entry.
    let id = |t: &nex_db::Token| db.auth().validate(t).unwrap().session().unwrap().id();
    let listed: Vec<_> = db
        .auth()
        .sessions(ann)
        .unwrap()
        .iter()
        .map(|s| s.id())
        .collect();
    assert_ne!(id(&one), id(&two));
    assert!(listed.contains(&id(&one)) && listed.contains(&id(&two)));
    assert!(db.auth().revoke(&one).unwrap());
    assert!(!db.auth().revoke(&one).unwrap());
    assert_eq!(
        db.auth().validate(&one).unwrap(),
        Validation::Revoked {
            reason: RevokeReason::Revoked
        }
    );
    assert_eq!(
        db.auth().validate("not a token").unwrap(),
        Validation::Malformed
    );
    let rotated = db.auth().rotate(&two).unwrap();
    assert!(db.auth().validate(&rotated).unwrap().session().is_some());
    let listed = db.auth().sessions(ann).unwrap();
    assert_eq!(listed.len(), 1);
    assert!(db.auth().revoke_session(ann, listed[0].id()).unwrap());
    assert!(db.auth().validate(&rotated).unwrap().session().is_none());

    let three = token_of(sign_in(&db, "ann@example.com"));
    assert_eq!(db.auth().revoke_all(ann).unwrap(), 1);
    assert_eq!(
        db.auth().validate(&three).unwrap(),
        Validation::Revoked {
            reason: RevokeReason::SignedOutEverywhere
        }
    );
    // A limit per account crosses to the auth process.
    let capped = SessionSpec::web().max_per_account(1);
    let four = db.auth().issue_session(ann, capped).unwrap();
    let five = db.auth().issue_session(ann, capped).unwrap();
    assert_eq!(
        db.auth().validate(&four).unwrap(),
        Validation::Revoked {
            reason: RevokeReason::Displaced
        }
    );
    assert!(db.auth().validate(&five).unwrap().session().is_some());
    db.auth()
        .set_standing(ann, Standing::Banned { reason: 7 }, None)
        .unwrap();
    assert_eq!(
        db.auth().standing(ann).unwrap(),
        Some(Standing::Banned { reason: 7 })
    );
    // Every password answers as a wrong one while banned, the right one
    // too.
    assert!(matches!(sign_in(&db, "ann@example.com"), SignIn::Failed));
    assert_eq!(
        db.auth()
            .verify_password("ann@example.com", "wrong")
            .unwrap(),
        PasswordCheck::Failed
    );
    // Nor is a session issued to it directly.
    assert!(matches!(
        db.auth().issue_session(ann, nex_db::SessionSpec::web()),
        Err(nex_db::Error::Invalid {
            reason: "may not sign in",
            ..
        })
    ));
    db.auth().set_standing(ann, Standing::Active, None).unwrap();
    assert!(matches!(
        db.auth().verify_password("ann@example.com", PASSWORD).unwrap(),
        PasswordCheck::Verified(a) if a == ann
    ));

    // Single-use tokens and identifiers.
    let link = db
        .auth()
        .single_use_token(Purpose::VerifyEmail, ann, Duration::from_secs(60))
        .unwrap();
    assert_eq!(
        db.auth().redeem(&link, Purpose::ResetPassword).unwrap(),
        None
    );
    assert_eq!(
        db.auth().redeem(&link, Purpose::VerifyEmail).unwrap(),
        Some(ann)
    );
    assert_eq!(db.auth().redeem(&link, Purpose::VerifyEmail).unwrap(), None);
    db.auth().add_identifier(ann, "ann2@example.com").unwrap();
    assert!(matches!(
        db.auth()
            .sign_in("ann2@example.com", PASSWORD, SessionSpec::web())
            .unwrap(),
        SignIn::Success { .. }
    ));
    assert!(
        db.auth()
            .single_use_token_for(
                "ann2@example.com",
                Purpose::ResetPassword,
                Duration::from_secs(60)
            )
            .unwrap()
            .is_some()
    );
    assert!(
        db.auth()
            .single_use_token_for(
                "nobody@example.com",
                Purpose::ResetPassword,
                Duration::from_secs(60)
            )
            .unwrap()
            .is_none()
    );
    let new = db.auth().hash_password("a new password").unwrap();
    db.auth().set_password(ann, &new).unwrap();
    assert!(matches!(
        db.auth()
            .sign_in("ann@example.com", "a new password", SessionSpec::web())
            .unwrap(),
        SignIn::Success { .. }
    ));
    // Errors cross the channel as they are.
    assert!(matches!(
        db.auth().create_account("ann@example.com", &new),
        Err(Error::AlreadyExists { what: "identifier" })
    ));
    assert!(matches!(
        db.auth().create_account("", &new),
        Err(Error::Invalid {
            field: "identifier",
            ..
        })
    ));
}

fn test_lock_out_after_failures() {
    let t = TempDir::new("lockout");
    let dir = t.at("db");
    {
        let db = split(&dir);
        db.set_realm_policy(
            "users",
            RealmPolicy::new().lockout(2, Duration::from_secs(600), Duration::from_secs(600)),
        )
        .unwrap();
        let ann = sign_up(&db, "ann@example.com");
        let token = token_of(sign_in(&db, "ann@example.com"));
        for _ in 0..2 {
            assert_eq!(
                db.auth()
                    .verify_password("ann@example.com", "wrong")
                    .unwrap(),
                PasswordCheck::Failed
            );
        }
        // The auth process counts and holds the lock-out: every password
        // answers the same, the standing and the session are unchanged.
        assert_eq!(db.auth().standing(ann).unwrap(), Some(Standing::Active));
        assert!(db.auth().validate(&token).unwrap().session().is_some());
        assert!(matches!(
            sign_in(&db, "ann@example.com"),
            SignIn::LockedOut { until: Some(_) }
        ));
        assert!(matches!(
            db.auth()
                .verify_password("ann@example.com", "wrong")
                .unwrap(),
            PasswordCheck::LockedOut { until: Some(_) }
        ));
    }
    // The lock-out survives a restart of both processes.
    let db = split(&dir);
    assert!(matches!(
        sign_in(&db, "ann@example.com"),
        SignIn::LockedOut { until: Some(_) }
    ));
}

/// External identities through the auth process: linked, found, refused
/// when taken, unlinked, and found by the embedded mode after a reopen.
fn test_external_identities() {
    use nex_db::SecurityEvent;
    use std::sync::{Arc, Mutex};
    struct Events(Arc<Mutex<Vec<SecurityEvent>>>);
    impl nex_db::Observer for Events {
        fn on_security_event(&self, event: &SecurityEvent) {
            self.0.lock().unwrap().push(*event);
        }
    }
    let t = TempDir::new("external");
    let dir = t.at("db");
    let events = Arc::new(Mutex::new(Vec::new()));
    let db = Database::builder(&dir)
        .auth(AuthMode::separate_process())
        .observer(Events(Arc::clone(&events)))
        .open()
        .unwrap();
    let ann = sign_up(&db, "ann@example.com");
    let bob = sign_up(&db, "bob@example.com");
    db.auth().link_external(ann, "google", "1101").unwrap();
    db.auth().link_external(ann, "github", "77").unwrap();
    assert_eq!(
        db.auth().find_external("google", "1101").unwrap(),
        Some(ann)
    );
    assert_eq!(db.auth().find_external("google", "77").unwrap(), None);
    assert!(matches!(
        db.auth().link_external(bob, "google", "1101"),
        Err(Error::AlreadyExists {
            what: "external identity"
        })
    ));
    assert!(matches!(
        db.auth().find_external("", "1101"),
        Err(Error::Invalid { .. })
    ));
    assert!(db.auth().unlink_external(ann, "github", "77").unwrap());
    assert!(!db.auth().unlink_external(ann, "github", "77").unwrap());
    // Raised in the application once each commit landed; the refused link
    // and the second unlink raised nothing.
    let raised: Vec<_> = events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| {
            matches!(
                e,
                SecurityEvent::ExternalLinked { .. } | SecurityEvent::ExternalUnlinked { .. }
            )
        })
        .copied()
        .collect();
    assert_eq!(
        raised,
        [
            SecurityEvent::ExternalLinked { account: ann },
            SecurityEvent::ExternalLinked { account: ann },
            SecurityEvent::ExternalUnlinked { account: ann },
        ]
    );
    drop(db);
    let db = Database::open(&dir).unwrap();
    assert_eq!(
        db.auth().find_external("google", "1101").unwrap(),
        Some(ann)
    );
    assert_eq!(db.auth().find_external("github", "77").unwrap(), None);
}

/// Keyed commits with auth in its own process: the keys stay in the
/// application's process, and a commit of both engines under a key lands
/// once, across a reopen.
fn test_commit_keys_while_split() {
    use nex_db::{CommitOptions, Committed};
    let t = TempDir::new("commit-keys");
    let dir = t.at("db");
    let db = split(&dir);
    db.enable_commit_keys().unwrap();
    let options = CommitOptions::new().idempotency_key(b"sign-up-7");
    let sign_up = |db: &Database| {
        let hash = db.auth().hash_password(PASSWORD).unwrap();
        db.commit_with(options.clone(), |tx| {
            let account = tx.auth().create_account("kim@example.com", &hash)?;
            let _ = tx.content().put(Entity::new("page").path("/welcome"))?;
            Ok(account)
        })
        .unwrap()
    };
    let first = sign_up(&db);
    assert!(matches!(first, Committed::New(_)));
    let position = db.position();
    assert_eq!(sign_up(&db), Committed::Duplicate { position });
    drop(db);
    let db = split(&dir);
    assert_eq!(sign_up(&db), Committed::Duplicate { position });
}

/// Sealed audit records reach the auth process: records of later commits
/// show neither event nor account, in a realm hosted then and in one
/// defined after, and the choice holds across a reopen in either mode.
fn test_sealed_audit_while_split() {
    let t = TempDir::new("sealed-audit");
    let dir = t.at("db");
    let db = split(&dir);
    let _ = sign_up(&db, "ann@example.com");
    let chain = |realm: Option<&str>| {
        let path = match realm {
            None => dir.join("auth").join("audit.chain"),
            Some(_) => {
                let realms = dir.join("auth").join("realms");
                let id = std::fs::read_dir(&realms)
                    .unwrap()
                    .next()
                    .unwrap()
                    .unwrap()
                    .path();
                id.join("audit.chain")
            }
        };
        std::fs::read(path).unwrap()
    };
    let has = |bytes: &[u8], text: &str| bytes.windows(text.len()).any(|w| w == text.as_bytes());
    let before = chain(None);
    assert!(has(&before, "account.created"));
    db.enable(nex_db::Feature::SealedAudit).unwrap();
    let bob = sign_up(&db, "bob@example.com");
    db.define_realm("staff", RealmPolicy::new()).unwrap();
    let hash = db.auth().hash_password(PASSWORD).unwrap();
    let kim = db
        .auth_realm("staff")
        .unwrap()
        .create_account("kim@example.com", &hash)
        .unwrap();
    let after = chain(None);
    assert!(!has(&after[before.len()..], "account."));
    assert!(!has(&after[before.len()..], &bob.to_string()));
    let staff = chain(Some("staff"));
    assert!(has(&staff, "sealed") && !has(&staff, &kim.to_string()));
    drop(db);
    for reopen in [split, embedded] {
        let db = reopen(&dir);
        let before = chain(None);
        let cid = sign_up(&db, &format!("cid{}@example.com", before.len()));
        let after = chain(None);
        assert!(!has(&after[before.len()..], &cid.to_string()));
        assert!(has(&after[before.len()..], "sealed"));
    }
}

fn test_erase_account() {
    let t = TempDir::new("erase");
    let db = split(&t.at("db"));
    let ann = sign_up(&db, "ann@example.com");
    let token = token_of(sign_in(&db, "ann@example.com"));
    let key = db.auth().create_api_key(ann, &["read"], None).unwrap();
    db.auth().erase_account(ann).unwrap();
    assert!(db.auth().account(ann).unwrap().is_none());
    assert_eq!(
        db.auth().validate(&token).unwrap(),
        Validation::Revoked {
            reason: RevokeReason::Erased
        }
    );
    assert!(matches!(sign_in(&db, "ann@example.com"), SignIn::Failed));
    assert_eq!(
        db.auth().validate_api_key(key.as_str()).unwrap(),
        ApiKeyCheck::Unknown
    );
    // The identifier is free again.
    let _ = sign_up(&db, "ann@example.com");
}

fn test_api_keys_recovery_codes_and_roles() {
    let t = TempDir::new("extras");
    let db = split(&t.at("db"));
    let ann = sign_up(&db, "ann@example.com");
    let key = db
        .auth()
        .create_api_key(ann, &["posts:read", "posts:write"], None)
        .unwrap();
    match db.auth().validate_api_key(key.as_str()).unwrap() {
        ApiKeyCheck::Valid {
            account,
            id,
            scopes,
        } => {
            assert_eq!((account, id), (ann, key.id()));
            assert_eq!(scopes, ["posts:read", "posts:write"]);
        }
        other => panic!("{other:?}"),
    }
    let listed = db.auth().api_keys(ann).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id(), key.id());
    assert_eq!(listed[0].scopes(), ["posts:read", "posts:write"]);
    assert!(listed[0].revoked_at().is_none());
    assert!(db.auth().revoke_api_key(key.id()).unwrap());
    assert_eq!(
        db.auth().validate_api_key(key.as_str()).unwrap(),
        ApiKeyCheck::Revoked
    );
    assert!(db.auth().api_keys(ann).unwrap()[0].revoked_at().is_some());
    assert_eq!(
        db.auth().validate_api_key("short").unwrap(),
        ApiKeyCheck::Malformed
    );

    let codes = db.auth().new_recovery_codes(ann).unwrap();
    let first = codes.codes().next().unwrap().to_owned();
    assert_eq!(codes.codes().count(), 10);
    assert!(db.auth().use_recovery_code(ann, &first).unwrap());
    assert!(!db.auth().use_recovery_code(ann, &first).unwrap());

    let editor = db
        .auth()
        .define_role(Role::new("editor").permission("post.publish"))
        .unwrap();
    assert_eq!(db.auth().role_named("editor"), Some(editor));
    assert!(!db.auth().allowed(ann, "post.publish").unwrap());
    db.auth().assign_roles(ann, &[editor]).unwrap();
    assert_eq!(db.auth().roles(ann).unwrap(), [editor]);
    assert!(db.auth().allowed(ann, "post.publish").unwrap());
    // A role added later is seen: a commit that changes the roles drops
    // what this process kept of them.
    let admin = db.auth().define_role(Role::new("admin")).unwrap();
    assert_eq!(
        db.auth().role(admin).map(|r| r.name().to_owned()),
        Some("admin".to_owned())
    );
    assert!(matches!(
        db.auth().define_role(Role::new("")),
        Err(Error::Invalid { .. })
    ));
    assert_eq!(db.auth().account(ann).unwrap().unwrap().roles(), [editor]);
    // An account takes its roles and standing in the commit that creates
    // it, in the auth process too; a refused role refuses all of it.
    let hash = db.auth().hash_password(PASSWORD).unwrap();
    let bo = db
        .commit(|tx| {
            let bo = tx.auth().create_account("bo@example.com", &hash)?;
            tx.auth().assign_roles(bo, &[editor])?;
            tx.auth()
                .set_standing(bo, Standing::PendingVerification, None)?;
            Ok(bo)
        })
        .unwrap();
    let found = db.auth().account(bo).unwrap().unwrap();
    assert_eq!(found.roles(), [editor]);
    assert_eq!(found.standing(), Standing::PendingVerification);
    let refused = db.commit(|tx| {
        let cy = tx.auth().create_account("cy@example.com", &hash)?;
        tx.auth().assign_roles(cy, &[nex_db::RoleId::from_u32(99)])
    });
    assert!(matches!(refused, Err(Error::Invalid { field: "role", .. })));
    let _ = db.auth().create_account("cy@example.com", &hash).unwrap();
}

fn test_realms() {
    let t = TempDir::new("realms");
    let dir = t.at("db");
    {
        let db = split(&dir);
        db.define_realm("staff", RealmPolicy::new().pending_verification())
            .unwrap();
        let staff = db.auth_realm("staff").unwrap();
        let hash = staff.hash_password(PASSWORD).unwrap();
        let sam = staff.create_account("sam@example.com", &hash).unwrap();
        assert_eq!(
            staff.standing(sam).unwrap(),
            Some(Standing::PendingVerification)
        );
        assert!(matches!(
            staff
                .sign_in("sam@example.com", PASSWORD, SessionSpec::web())
                .unwrap(),
            SignIn::Success { .. }
        ));
        assert!(matches!(sign_in(&db, "sam@example.com"), SignIn::Failed));
        // One commit across two realms and a space.
        let ann_hash = db.auth().hash_password(PASSWORD).unwrap();
        db.commit(|tx| {
            let _ = tx.auth().create_account("ann@example.com", &ann_hash)?;
            let _ = tx
                .auth_realm("staff")?
                .create_account("ann@example.com", &ann_hash)?;
            let _ = tx.content().create(Entity::new("page").path("/a"))?;
            Ok(())
        })
        .unwrap();
    }
    let db = split(&dir);
    let staff = db.auth_realm("staff").unwrap();
    assert!(matches!(
        staff
            .sign_in("ann@example.com", PASSWORD, SessionSpec::web())
            .unwrap(),
        SignIn::Success { .. }
    ));
    assert!(matches!(
        sign_in(&db, "ann@example.com"),
        SignIn::Success { .. }
    ));
}

fn test_snapshot_reads_and_the_feed() {
    let t = TempDir::new("read");
    let db = split(&t.at("db"));
    let from = db.position();
    let ann = sign_up(&db, "ann@example.com");
    let token = token_of(sign_in(&db, "ann@example.com"));
    let (valid, standing) = db
        .read(|r| Ok((r.auth().validate(&token)?, r.auth().standing(ann)?)))
        .unwrap();
    assert!(valid.session().is_some());
    assert_eq!(standing, Some(Standing::Active));
    // A snapshot sees the standing as of its start.
    db.read(|r| {
        db.auth().set_standing(
            ann,
            Standing::Suspended {
                until: None,
                reason: 1,
            },
            None,
        )?;
        assert_eq!(r.auth().standing(ann)?, Some(Standing::Active));
        // Sessions are read-latest.
        assert!(r.auth().validate(&token)?.session().is_none());
        Ok(())
    })
    .unwrap();
    let changes: Vec<Change> = db
        .feed(from)
        .unwrap()
        .take(3)
        .map(|c| c.unwrap().1)
        .collect();
    assert!(changes.contains(&Change::AccountCreated { account: ann }));
    assert!(changes.contains(&Change::StandingChanged { account: ann }));
}

fn test_a_commit_conflict_runs_again() {
    let t = TempDir::new("conflict");
    let db = split(&t.at("db"));
    let ann = sign_up(&db, "ann@example.com");
    let attempts = AtomicU32::new(0);
    let ended = db
        .commit(|tx| {
            if attempts.fetch_add(1, Ordering::Relaxed) == 0 {
                // A commit in between raises the epoch this one raises.
                let _ = db.auth().revoke_all(ann)?;
            }
            tx.auth().revoke_all(ann)
        })
        .unwrap();
    assert_eq!(ended, 0);
    assert_eq!(attempts.load(Ordering::Relaxed), 2);

    // Serializable: an auth part that only read is checked too.
    let attempts = AtomicU32::new(0);
    db.commit_serializable(|tx| {
        let n = attempts.fetch_add(1, Ordering::Relaxed);
        let unknown = "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(!tx.auth().revoke(unknown)?);
        // Reads the account's record, and writes nothing.
        assert!(!tx.auth().remove_identifier(ann, "nobody@example.com")?);
        if n == 0 {
            // Changes what this one read.
            db.auth().set_standing(
                ann,
                Standing::Suspended {
                    until: None,
                    reason: 2,
                },
                None,
            )?;
        }
        tx.content().create(Entity::new("note"))?;
        Ok(())
    })
    .unwrap();
    assert_eq!(attempts.load(Ordering::Relaxed), 2);
}

/// A session issued on a password check only while it stands, and an API
/// key that stops with its account's standing, through the auth process.
fn test_marked_sessions_and_blocked_keys_while_split() {
    let t = TempDir::new("marked");
    let db = split(&t.at("db"));
    let ann = sign_up(&db, "ann@example.com");
    let mark = || {
        let (outcome, mark) = db
            .auth()
            .verify_password_marked("ann@example.com", PASSWORD)
            .unwrap();
        assert!(matches!(outcome, PasswordCheck::Verified(a) if a == ann));
        mark.unwrap()
    };
    let first = mark();
    let token = db
        .commit(|tx| tx.auth().issue_session_marked(&first, SessionSpec::web()))
        .unwrap()
        .unwrap();
    assert!(matches!(
        db.auth().validate(&token).unwrap(),
        Validation::Valid(_)
    ));
    let second = mark();
    let again = db.auth().hash_password(PASSWORD).unwrap();
    db.auth().set_password(ann, &again).unwrap();
    assert!(
        db.commit(|tx| tx.auth().issue_session_marked(&second, SessionSpec::web()))
            .unwrap()
            .is_none()
    );
    let key = db.auth().create_api_key(ann, &["read"], None).unwrap();
    db.auth()
        .set_standing(ann, Standing::Banned { reason: 1 }, None)
        .unwrap();
    assert_eq!(
        db.auth().validate_api_key(key.as_str()).unwrap(),
        ApiKeyCheck::Blocked
    );
    // A ban is told only to the right password.
    assert_eq!(
        db.auth()
            .verify_password("ann@example.com", "wrong")
            .unwrap(),
        PasswordCheck::Failed
    );
}

fn test_password_handles() {
    let t = TempDir::new("handles");
    let a = split(&t.at("a"));
    let b = split(&t.at("b"));
    let from_a = a.auth().hash_password(PASSWORD).unwrap();
    assert_eq!(format!("{from_a:?}"), "HashedPassword(..)");
    assert!(matches!(
        b.auth().create_account("ann@example.com", &from_a),
        Err(Error::Invalid {
            field: "password",
            ..
        })
    ));
    // A handle works for every attempt of a commit, and for later commits.
    let ann = a.auth().create_account("ann@example.com", &from_a).unwrap();
    let bo = a.auth().create_account("bo@example.com", &from_a).unwrap();
    assert_ne!(ann, bo);
    // A hash made by an embedded database is taken whole.
    let e = embedded(&t.at("e"));
    let from_e = e.auth().hash_password(PASSWORD).unwrap();
    let _ = a.auth().create_account("cy@example.com", &from_e).unwrap();
    assert!(matches!(
        sign_in(&a, "cy@example.com"),
        SignIn::Success { .. }
    ));
    // A handle from a split database means nothing to an embedded one.
    assert!(matches!(
        e.auth().create_account("ann@example.com", &from_a),
        Err(Error::Invalid {
            field: "password",
            ..
        })
    ));
}

fn test_backup_and_restore_while_split() {
    let t = TempDir::new("backup");
    let (live, backup, restored) = (t.at("live"), t.at("backup"), t.at("restored"));
    let (ann, token, cy, cy_token, cy_key, info) = {
        let db = split(&live);
        let ann = sign_up(&db, "ann@example.com");
        let token = token_of(sign_in(&db, "ann@example.com"));
        db.define_realm("staff", RealmPolicy::new()).unwrap();
        let first = db.backup(&backup).unwrap();
        assert!(!first.incremental() && first.holds_key());
        let _ = sign_up(&db, "bo@example.com");
        let cy = sign_up(&db, "cy@example.com");
        let cy_token = token_of(sign_in(&db, "cy@example.com"));
        let cy_key = db.auth().create_api_key(cy, &["posts:read"], None).unwrap();
        let later = db.backup(&backup).unwrap();
        assert!(later.incremental());
        // Taken away after the backup: stays taken away after a restore,
        // an erasure included, though the auth process's key file no
        // longer holds the erased account's data key.
        assert!(db.auth().revoke(&token).unwrap());
        db.auth().erase_account(cy).unwrap();
        let _ = db.backup(&backup).unwrap();
        (ann, token, cy, cy_token, cy_key, later)
    };
    let at = nex_db::restore(&backup, &restored, RestorePoint::Position(info.position())).unwrap();
    assert_eq!(at, info.position());
    let db = split(&restored);
    assert!(db.auth().account(ann).unwrap().is_some());
    assert!(matches!(
        sign_in(&db, "bo@example.com"),
        SignIn::Success { .. }
    ));
    assert!(db.auth().validate(&token).unwrap().session().is_none());
    assert!(db.auth().account(cy).unwrap().is_none());
    assert!(db.auth().validate(&cy_token).unwrap().session().is_none());
    assert_eq!(
        db.auth().validate_api_key(cy_key.as_str()).unwrap(),
        ApiKeyCheck::Unknown
    );
    let _ = sign_up(&db, "cy@example.com");
    assert!(db.auth_realm("staff").is_ok());
    drop(db);
    // The restored database opens embedded too.
    let db = embedded(&restored);
    assert!(matches!(
        sign_in(&db, "ann@example.com"),
        SignIn::Success { .. }
    ));
}

/// Damage where the slot of `account` was at the point, in the backup's
/// copy of the data key file: the slot names the account and does not
/// open.
fn damage_slot(copy: &Path, slot: usize, account: nex_db::AccountId) {
    let mut bytes = std::fs::read(copy).unwrap();
    bytes[16 + slot * 96..32 + slot * 96].copy_from_slice(account.as_bytes());
    bytes[16 + slot * 96 + 50] ^= 1;
    std::fs::write(copy, bytes).unwrap();
}

fn slot_of(copy: &Path, account: nex_db::AccountId) -> usize {
    let bytes = std::fs::read(copy).unwrap();
    (0..(bytes.len() - 16) / 96)
        .find(|n| bytes[16 + n * 96..32 + n * 96] == account.as_bytes()[..])
        .unwrap()
}

/// Restore `backup` into `into` at `point`. A key file a test changed is
/// refused by the backup's record; the backup is then restored without it
/// and accepted, as `docs/RECOVERY.md` describes for a copy known intact,
/// so the replay gives its own answer to the damaged slots.
fn restore_any(backup: &Path, into: &Path, point: RestorePoint) {
    match nex_db::restore(backup, into, point) {
        Ok(_) => return,
        Err(Error::Corrupt { what, .. }) if what.contains("not the one its record names") => {}
        // Its record already taken away by an earlier call.
        Err(Error::BackupBeforeAuthentication) => {}
        Err(err) => panic!("{err}"),
    }
    for file in ["AUTH", "AUTH.pending"] {
        let _ = std::fs::remove_file(backup.join(file));
    }
    let _ = nex_db::restore_unauthenticated(backup, into, point).unwrap();
    match nex_db::reauthenticate(into, Keys::default()) {
        Ok(_) | Err(Error::RestoreRefused { .. }) => {}
        Err(err) => panic!("{err}"),
    }
}

/// A restore while split, from a backup whose copy of the data key file
/// has two accounts' slots damaged, both of which changed their
/// identifiers after the point. Neither change can be applied: the open
/// is refused with the same error as embedded, naming the first of them,
/// and nothing is written. The latest point opens.
fn test_a_restore_with_damaged_slots_while_split() {
    let t = TempDir::new("restore-damaged");
    let (live, backup) = (t.at("live"), t.at("backup"));
    let copy = backup.join("base").join("auth").join("account-keys");
    let (ann, cy, point, slots) = {
        let db = split(&live);
        let ann = sign_up(&db, "ann@example.com");
        let cy = sign_up(&db, "cy@example.com");
        let _ = sign_up(&db, "bo@example.com");
        db.auth().add_identifier(ann, "shared@example.com").unwrap();
        let point = db.backup(&backup).unwrap().position();
        let slots = (slot_of(&copy, ann), slot_of(&copy, cy));
        assert!(
            db.auth()
                .remove_identifier(ann, "shared@example.com")
                .unwrap()
        );
        db.auth().add_identifier(cy, "cy2@example.com").unwrap();
        assert!(db.auth().remove_identifier(cy, "cy@example.com").unwrap());
        let _ = db.backup(&backup).unwrap();
        (ann, cy, point, slots)
    };
    damage_slot(&copy, slots.0, ann);
    damage_slot(&copy, slots.1, cy);
    let restored = t.at("restored");
    restore_any(&backup, &restored, RestorePoint::Position(point));
    // The removals are applied in the auth process.
    let refused = |open: nex_db::Result<Database>| matches!(open, Err(Error::RestoreRefused { account, .. }) if account == ann);
    for _ in 0..2 {
        assert!(refused(
            Database::builder(&restored)
                .auth(AuthMode::separate_process())
                .open()
        ));
    }
    assert!(refused(Database::open(&restored)));
    let latest = t.at("latest");
    restore_any(&backup, &latest, RestorePoint::Latest);
    let db = split(&latest);
    assert!(matches!(
        sign_in(&db, "bo@example.com"),
        SignIn::Success { .. }
    ));
}

fn test_the_application_process_loads_no_key() {
    let t = TempDir::new("keys");
    let key = t.at("key");
    let before = nex_db::root_keys_loaded();
    {
        let db = Database::builder(t.at("db"))
            .keys(Keys::file(&key))
            .auth(AuthMode::separate_process())
            .open()
            .unwrap();
        let ann = sign_up(&db, "ann@example.com");
        let token = token_of(sign_in(&db, "ann@example.com"));
        assert!(db.auth().validate(&token).unwrap().session().is_some());
        db.define_realm("staff", RealmPolicy::new()).unwrap();
        let _ = db.auth().new_recovery_codes(ann).unwrap();
        let _ = db.backup(t.at("backup")).unwrap();
    }
    assert!(key.exists());
    assert_eq!(nex_db::root_keys_loaded(), before);
    // The counter counts: an embedded open loads the key here.
    drop(
        Database::builder(t.at("db"))
            .keys(Keys::file(&key))
            .open()
            .unwrap(),
    );
    assert_eq!(nex_db::root_keys_loaded(), before + 1);
    // The auth process refuses the wrong key, and the database stays
    // closed.
    let other = t.at("other-key");
    assert!(matches!(
        Database::builder(t.at("db"))
            .keys(Keys::file(&other))
            .auth(AuthMode::separate_process())
            .open(),
        Err(Error::KeyUnavailable)
    ));
    assert_eq!(nex_db::root_keys_loaded(), before + 1);
}

/// While split and sealed, a later backup that the key copy would refuse
/// (a slot in use changed since the directory's last backup) is refused by
/// the auth process before the backup writes anything: the directory is
/// byte for byte as it was, though commits were made since, and it still
/// restores to its last commit.
fn test_a_sealed_backup_refused_while_split_changes_nothing() {
    let t = TempDir::new("sealed-backup");
    let (dir, backup) = (t.at("db"), t.at("backup"));
    let (ann, last) = {
        let db = split(&dir);
        let ann = sign_up(&db, "ann@example.com");
        let _ = db.backup(&backup).unwrap();
        db.seal().unwrap();
        (ann, db.backup(&backup).unwrap())
    };
    let path = dir.join("auth").join("account-keys");
    let mut bytes = std::fs::read(&path).unwrap();
    let n = (0..(bytes.len() - 16) / 96)
        .find(|n| bytes[16 + n * 96..32 + n * 96] == ann.as_bytes()[..])
        .unwrap();
    bytes[16 + n * 96 + 40] ^= 1;
    std::fs::write(&path, bytes).unwrap();
    let db = split(&dir);
    assert!(db.is_sealed());
    for n in 0..3 {
        let _ = db
            .content()
            .create(Entity::new("page").path(format!("/p{n}")))
            .unwrap();
    }
    assert!(db.position() > last.position());
    let before = files_of(&backup);
    match db.backup(&backup) {
        Err(Error::Invalid { reason, .. }) => assert!(reason.contains("unseal first"), "{reason}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(files_of(&backup), before);
    let at = nex_db::restore(&backup, t.at("restored"), RestorePoint::Latest).unwrap();
    assert_eq!(at, last.position());
}

/// The damage the auth process finds reaches the application's observer:
/// a damaged slot that a later backup keeps, with the backup's reply, and
/// an API key row left out of a listing, once the auth process is asked
/// for its storage events (after a checkpoint, or at `health`).
fn test_damage_found_in_the_auth_process_reaches_the_observer() {
    #[derive(Clone, Default)]
    struct Seen(std::sync::Arc<std::sync::Mutex<Vec<String>>>);
    impl nex_db::Observer for Seen {
        fn on_storage_event(&self, event: &nex_db::StorageEvent) {
            let name = match event {
                nex_db::StorageEvent::DataKeySlotDamaged { kept, .. } => format!("slot {kept}"),
                nex_db::StorageEvent::UnreadableRecord { what, .. } => format!("record {what}"),
                _ => return,
            };
            self.0.lock().unwrap().push(name);
        }
    }
    let t = TempDir::new("damage-events");
    let (dir, backup) = (t.at("db"), t.at("backup"));
    let (ann, bob) = {
        let db = split(&dir);
        let ann = sign_up(&db, "ann@example.com");
        let bob = sign_up(&db, "bob@example.com");
        let _ = db.auth().create_api_key(ann, &["read"], None).unwrap();
        db.compact().unwrap();
        let _ = db.backup(&backup).unwrap();
        (ann, bob)
    };
    let path = dir.join("auth").join("account-keys");
    let mut bytes = std::fs::read(&path).unwrap();
    let n = (0..(bytes.len() - 16) / 96)
        .find(|n| bytes[16 + n * 96..32 + n * 96] == bob.as_bytes()[..])
        .unwrap();
    bytes[16 + n * 96 + 40] ^= 1;
    std::fs::write(&path, bytes).unwrap();
    {
        let store = lsm_db::Lsm::open(dir.join("auth").join("accounts")).unwrap();
        let rows: Vec<(Vec<u8>, Vec<u8>)> = store.scan(vec![0u8]..vec![0xffu8]).unwrap().collect();
        let (key, mut value) = rows
            .into_iter()
            .find(|(k, v)| k.get(4) == Some(&b'k') && v.len() > 40)
            .unwrap();
        let last = value.len() - 1;
        value[last] ^= 1;
        store.put(key, value).unwrap();
        store.flush().unwrap();
    }
    // The store was changed without the key: accepted as it stands, as an
    // operator would after checking the directory.
    let _ = nex_db::reauthenticate(&dir, Keys::default()).unwrap();
    let seen = Seen::default();
    let db = Database::builder(&dir)
        .auth(AuthMode::separate_process())
        .observer(seen.clone())
        .open()
        .unwrap();
    let _ = db.backup(&backup).unwrap();
    assert_eq!(*seen.0.lock().unwrap(), ["slot true"]);
    assert!(db.auth().api_keys(ann).unwrap().is_empty());
    // Asked at most once a second.
    let until = std::time::Instant::now() + Duration::from_secs(5);
    while seen.0.lock().unwrap().len() < 2 && std::time::Instant::now() < until {
        let _ = db.health();
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(
        *seen.0.lock().unwrap(),
        ["slot true", "record an API key record"]
    );
}

/// Every file under `dir`, by its path, with its bytes.
fn files_of(dir: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut files = std::collections::BTreeMap::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(at) = todo.pop() {
        for entry in std::fs::read_dir(&at).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                todo.push(path);
            } else {
                let bytes = std::fs::read(&path).unwrap();
                let _ = files.insert(path, bytes);
            }
        }
    }
    files
}

fn kill(pid: u32) {
    if !cfg!(windows) {
        let status = std::process::Command::new("kill")
            .args(["-9", &pid.to_string()])
            .status();
        assert!(status.unwrap().success());
        return;
    }
    // `taskkill` goes through WMI, which on a loaded machine can refuse a
    // call ("Quota violation", "Call cancelled") and leave the process
    // running: try again. "Not found" (128) after a refused try means an
    // earlier try ended it.
    let mut last = String::new();
    for tried in 0..40 {
        let out = std::process::Command::new("taskkill")
            .args(["/F", "/PID", &pid.to_string()])
            .output()
            .unwrap();
        if out.status.success() || (tried > 0 && out.status.code() == Some(128)) {
            return;
        }
        last = format!(
            "{:?}: {}{}",
            out.status,
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
        std::thread::sleep(Duration::from_millis(250));
    }
    panic!("taskkill {pid}: {last}");
}

/// Run `f` on a thread; panic if it takes longer than `limit`.
fn within<T: Send + 'static>(limit: Duration, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    let _ = std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(limit).expect("hung")
}

fn test_a_killed_auth_process_fails_calls_and_stops_writes() {
    let t = TempDir::new("kill");
    let dir = t.at("db");
    let db = std::sync::Arc::new(split(&dir));
    let ann = sign_up(&db, "ann@example.com");
    let token = token_of(sign_in(&db, "ann@example.com"));
    let rid = db.content().create(Entity::new("page").path("/a")).unwrap();
    kill(db.auth_process_id().unwrap());
    let (d, tk) = (std::sync::Arc::clone(&db), token.as_str().to_owned());
    let validation = within(Duration::from_secs(20), move || {
        // The first call may race the kill: one of the next few fails.
        let mut last = Ok(Validation::Unknown);
        for _ in 0..50 {
            last = d.auth().validate(&tk);
            if last.is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        last
    });
    assert!(matches!(validation, Err(Error::Storage { .. })));
    let d = std::sync::Arc::clone(&db);
    let signed = within(Duration::from_secs(20), move || {
        d.auth()
            .sign_in("ann@example.com", PASSWORD, SessionSpec::web())
    });
    assert!(matches!(signed, Err(Error::Storage { .. })));
    assert!(matches!(db.health(), Health::ReadOnly { .. }));
    // Writes stop, content ones too, as after a failed sync; reads go on.
    assert!(matches!(
        db.content().create(Entity::new("page").path("/b")),
        Err(Error::Storage { .. })
    ));
    assert!(db.content().draft(rid).unwrap().is_some());
    assert!(matches!(db.auth().account(ann), Err(Error::Storage { .. })));
    drop(db);
    // A restart recovers.
    let db = split(&dir);
    assert!(db.auth().validate(&token).unwrap().session().is_some());
    assert!(db.content().draft(rid).unwrap().is_some());
}

/// The mark a failed write or sync leaves (`core/SYNC_FAILED`).
fn sync_mark(dir: &Path) -> PathBuf {
    dir.join("core").join("SYNC_FAILED")
}

/// A write of the application's own files that fails, as on a disk that
/// refuses it: a directory where the new catalog is renamed to before it
/// replaces the old one, then a realm defined, which writes the catalog.
/// The blocker, to remove later.
fn fail_a_catalog_write(db: &Database, dir: &Path) -> PathBuf {
    assert!(dir.join("core").join("catalog.ckpt").exists());
    let blocker = dir.join("core").join("catalog.ckpt.next");
    std::fs::create_dir(&blocker).unwrap();
    assert!(matches!(
        db.define_realm("staff", RealmPolicy::new()),
        Err(Error::Storage { .. })
    ));
    blocker
}

/// An auth process that ends while a commit is under way is no failure of
/// the disk: the commit fails, writes stop, no mark is left, and a restart
/// takes the database with every acknowledged commit. The process is
/// ended from inside the commit, after its changes were staged, so the
/// commit's write meets the channel closed.
fn test_an_auth_process_that_ends_during_a_commit_leaves_no_sync_mark() {
    let t = TempDir::new("gone-no-mark");
    let dir = t.at("db");
    let db = split(&dir);
    let _ = sign_up(&db, "ann@example.com");
    let token = token_of(sign_in(&db, "ann@example.com"));
    let rid = db.content().create(Entity::new("page").path("/a")).unwrap();
    let hash = db.auth().hash_password(PASSWORD).unwrap();
    let pid = db.auth_process_id().unwrap();
    let failed = db.commit(|tx| {
        let _ = tx.auth().create_account("bob@example.com", &hash)?;
        let _ = tx.content().create(Entity::new("page").path("/b"))?;
        kill(pid);
        Ok(())
    });
    assert!(
        matches!(&failed, Err(Error::Storage { what, .. }) if *what == "reaching the auth process"),
        "{failed:?}"
    );
    assert!(matches!(db.health(), Health::ReadOnly { .. }));
    assert!(!sync_mark(&dir).exists());
    // Nor at the close, whose checkpoint meets the channel closed too.
    drop(db);
    assert!(!sync_mark(&dir).exists());
    let db = split(&dir);
    assert!(db.auth().validate(&token).unwrap().session().is_some());
    assert!(db.content().draft(rid).unwrap().is_some());
}

/// A failed write of the application's own files marks the database with
/// split auth as without it: no open takes it until the mark is removed.
fn test_a_failed_write_marks_a_split_database() {
    let t = TempDir::new("disk-mark");
    let dir = t.at("db");
    let db = split(&dir);
    let ann = sign_up(&db, "ann@example.com");
    let rid = db.content().create(Entity::new("page").path("/a")).unwrap();
    let blocker = fail_a_catalog_write(&db, &dir);
    assert!(sync_mark(&dir).exists());
    assert!(matches!(db.health(), Health::ReadOnly { .. }));
    drop(db);
    std::fs::remove_dir(&blocker).unwrap();
    for _ in 0..2 {
        assert!(matches!(
            Database::builder(&dir)
                .auth(AuthMode::separate_process())
                .open(),
            Err(Error::SyncFailed)
        ));
    }
    std::fs::remove_file(sync_mark(&dir)).unwrap();
    let db = split(&dir);
    assert!(db.auth().account(ann).unwrap().is_some());
    assert!(db.content().draft(rid).unwrap().is_some());
}

/// A failed write, then the auth process ending: the mark the failed
/// write left stays, and no open takes the database until it is removed.
fn test_a_sync_mark_stays_when_the_auth_process_ends_after() {
    let t = TempDir::new("disk-then-gone");
    let dir = t.at("db");
    let db = split(&dir);
    let _ = sign_up(&db, "ann@example.com");
    let blocker = fail_a_catalog_write(&db, &dir);
    assert!(sync_mark(&dir).exists());
    kill(db.auth_process_id().unwrap());
    let started = std::time::Instant::now();
    while db.auth().hash_password(PASSWORD).is_ok() {
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "the auth process still answers"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(db.compact().is_err());
    assert!(db.content().create(Entity::new("page").path("/b")).is_err());
    assert!(sync_mark(&dir).exists());
    drop(db);
    std::fs::remove_dir(&blocker).unwrap();
    assert!(matches!(
        Database::builder(&dir)
            .auth(AuthMode::separate_process())
            .open(),
        Err(Error::SyncFailed)
    ));
    assert!(sync_mark(&dir).exists());
}

/// A failed write of the content store while the auth process is gone too:
/// the checkpoint asks the auth engine first and meets the closed channel,
/// then the store, whose flush fails. The disk's failure still marks the
/// database.
fn test_a_failed_write_behind_an_ended_auth_process_still_marks() {
    let t = TempDir::new("gone-and-disk");
    let dir = t.at("db");
    let db = split(&dir);
    let _ = sign_up(&db, "ann@example.com");
    let _ = db.content().create(Entity::new("page").path("/a")).unwrap();
    // The store's next manifest cannot be written.
    let blocker = dir.join("content").join("store").join("MANIFEST.tmp");
    std::fs::create_dir(&blocker).unwrap();
    kill(db.auth_process_id().unwrap());
    let started = std::time::Instant::now();
    while db.auth().hash_password(PASSWORD).is_ok() {
        assert!(started.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!sync_mark(&dir).exists());
    // The close runs a checkpoint.
    drop(db);
    assert!(sync_mark(&dir).exists());
}

/// A first backup whose checkpoint of the auth process's stores fails
/// stops writes and marks the database, as any failed checkpoint does: a
/// store whose flush failed may report the next one done without the data.
fn test_a_first_backup_whose_auth_checkpoint_fails_stops_writes() {
    let t = TempDir::new("first-backup-flush");
    let dir = t.at("db");
    let db = split(&dir);
    let _ = sign_up(&db, "ann@example.com");
    let _ = db.content().create(Entity::new("page").path("/a")).unwrap();
    let mut stores = Vec::new();
    let mut look = vec![dir.join("auth")];
    while let Some(at) = look.pop() {
        for e in std::fs::read_dir(&at).unwrap().map(|e| e.unwrap()) {
            if e.file_type().unwrap().is_dir() {
                look.push(e.path());
            }
            if e.file_name() == "MANIFEST" {
                stores.push(at.clone());
            }
        }
    }
    assert!(!stores.is_empty());
    for store in &stores {
        std::fs::create_dir(store.join("MANIFEST.tmp")).unwrap();
    }
    assert!(db.backup(t.at("backup")).is_err());
    assert!(db.content().create(Entity::new("page").path("/b")).is_err());
    assert!(sync_mark(&dir).exists());
}

/// A database restored with split auth to a point before `accounts`
/// accounts' sessions were revoked, opened sealed: the revocations wait
/// for the unseal. Returns the directory and the revoked tokens.
fn split_restored_sealed_before_revocations(
    t: &TempDir,
    accounts: usize,
) -> (PathBuf, Vec<String>) {
    let (dir, backup) = (t.at("db"), t.at("backup"));
    let mut tokens = Vec::new();
    let point = {
        let db = split(&dir);
        let hash = db.auth().hash_password(PASSWORD).unwrap();
        let mut ids = Vec::new();
        for n in 0..accounts {
            let id = db
                .auth()
                .create_account(&format!("u{n}@example.com"), &hash)
                .unwrap();
            tokens.push(
                db.auth()
                    .issue_session(id, SessionSpec::web())
                    .unwrap()
                    .as_str()
                    .to_owned(),
            );
            ids.push(id);
        }
        let point = db.backup(&backup).unwrap().position();
        for id in &ids {
            let _ = db.auth().revoke_all(*id).unwrap();
        }
        let _ = db.backup(&backup).unwrap();
        point
    };
    let into = t.at("restored");
    let _ = nex_db::restore(&backup, &into, RestorePoint::Position(point)).unwrap();
    std::fs::write(into.join("auth").join("sealed"), b"sealed\n").unwrap();
    (into, tokens)
}

/// While the pass of an unseal runs with split auth, another thread is
/// answered `Sealed`, never a session the pass is about to end.
fn test_nothing_is_served_while_a_split_pass_runs() {
    let t = TempDir::new("split-pass-window");
    let (into, tokens) = split_restored_sealed_before_revocations(&t, 200);
    let db = split(&into);
    let stop = std::sync::atomic::AtomicBool::new(false);
    let served = std::thread::scope(|s| {
        let other = s.spawn(|| {
            let mut served = 0u32;
            while !stop.load(Ordering::Relaxed) {
                served += u32::from(matches!(
                    db.auth().validate(tokens.last().unwrap()),
                    Ok(Validation::Valid(_))
                ));
            }
            served
        });
        db.unseal().unwrap();
        stop.store(true, Ordering::Relaxed);
        other.join().unwrap()
    });
    assert_eq!(served, 0);
    assert!(!matches!(
        db.auth().validate(&tokens[0]),
        Ok(Validation::Valid(_))
    ));
}

/// With split auth too, a pass that fails with writes stopped leaves the
/// database sealed without a write, and the next open applies it.
fn test_a_split_pass_that_fails_with_writes_stopped_drops_the_keys() {
    let t = TempDir::new("split-pass-halted");
    let (into, tokens) = split_restored_sealed_before_revocations(&t, 2);
    let db = split(&into);
    let blocker = into.join("content").join("store").join("MANIFEST.tmp");
    std::fs::create_dir(&blocker).unwrap();
    let _ = db.content().create(Entity::new("page").path("/a")).unwrap();
    assert!(db.compact().is_err());
    assert!(db.unseal().is_err());
    assert!(db.is_sealed());
    assert!(matches!(db.auth().validate(&tokens[0]), Err(Error::Sealed)));
    // Gone from the auth process too, not only held behind the gate.
    assert_eq!(db.auth_process_holds_keys(), Some(false));
    drop(db);
    // The recovery steps: the disk well again, the sync mark removed.
    std::fs::remove_dir(&blocker).unwrap();
    for name in ["SYNC_FAILED", "SYNC_FAILED.next"] {
        let _ = std::fs::remove_file(into.join("core").join(name));
    }
    let db = split(&into);
    assert!(!db.is_sealed());
    assert!(!matches!(
        db.auth().validate(&tokens[0]),
        Ok(Validation::Valid(_))
    ));
}

/// The auth process killed at different moments of an unseal whose pass
/// has removals to apply: never served, an `Ok` is right, and the next
/// open has the removals applied.
fn test_the_auth_process_killed_during_the_pass() {
    let t = TempDir::new("killed-in-pass");
    let (into, tokens) = split_with_sessions(&t, 60);
    let mut seen = Vec::new();
    for round in 0..24u64 {
        let one = t.at(&format!("one-{round}"));
        copy_tree(&into, &one);
        let db = split(&one);
        let pid = db.auth_process_id().unwrap();
        let (unsealed, served) = std::thread::scope(|s| {
            let _ = s.spawn(move || {
                kill(pid);
            });
            // The kill takes its time to land: the unseal starts later and
            // later, so it lands at another step of it each round.
            std::thread::sleep(Duration::from_millis(200 + round * 6));
            let unsealed = db.unseal();
            let served = tokens
                .iter()
                .any(|t| matches!(db.auth().validate(t), Ok(Validation::Valid(_))));
            (unsealed.is_ok(), served)
        });
        assert!(!served, "round {round}");
        seen.push(format!(
            "unseal after {}ms ok {unsealed} sealed {}",
            200 + round * 6,
            db.is_sealed()
        ));
        let again = db.unseal().is_ok();
        let served = tokens
            .iter()
            .any(|t| matches!(db.auth().validate(t), Ok(Validation::Valid(_))));
        assert!(!served, "round {round}, unseal again {again}");
        drop(db);
        let db = split(&one);
        db.unseal().unwrap();
        assert!(!db.is_sealed());
        for t in &tokens {
            assert!(matches!(
                db.auth().validate(t),
                Ok(Validation::Revoked { .. } | Validation::Unknown)
            ));
        }
        drop(db);
        let _ = std::fs::remove_dir_all(&one);
    }
    eprintln!("{seen:#?}");
}

/// The setup is not empty: without the records of the pass the sessions
/// are served.
fn test_the_split_setup_would_serve_them() {
    let t = TempDir::new("setup");
    let (into, tokens) = split_with_sessions(&t, 3);
    std::fs::remove_dir_all(into.join("core").join("reapply")).unwrap();
    let db = split(&into);
    db.unseal().unwrap();
    assert!(matches!(
        db.auth().validate(&tokens[0]),
        Ok(Validation::Valid(_))
    ));
    drop(db);
    let t = TempDir::new("setup-2");
    let (into, tokens) = split_restored_sealed_before_revocations(&t, 3);
    std::fs::remove_dir_all(into.join("core").join("reapply")).unwrap();
    let db = split(&into);
    db.unseal().unwrap();
    eprintln!(
        "the suite's own setup, without the pass: session {:?}",
        db.auth()
            .validate(&tokens[0])
            .map(|v| matches!(v, Validation::Valid(_)))
    );
}

/// Two unseals and a seal beside a pass and a mark that fail now and then.
#[cfg(windows)]
fn test_split_seal_unseal_and_drop_on_threads() {
    use std::os::windows::fs::OpenOptionsExt;
    for round in 0..8 {
        let t = TempDir::new(&format!("threads-{round}"));
        let (into, tokens) = split_with_sessions(&t, 20);
        let db = split(&into);
        let folder = into.join("core").join("reapply");
        let next = into.join("auth").join("sealed.next");
        let stop = std::sync::atomic::AtomicBool::new(false);
        let (served, oks) = (
            std::sync::atomic::AtomicU32::new(0),
            std::sync::atomic::AtomicU32::new(0),
        );
        std::thread::scope(|s| {
            let _ = s.spawn(|| {
                for _ in 0..15 {
                    let held = std::fs::read_dir(&folder)
                        .ok()
                        .and_then(|mut d| d.next())
                        .and_then(|e| e.ok())
                        .and_then(|e| {
                            std::fs::OpenOptions::new()
                                .read(true)
                                .share_mode(1)
                                .open(e.path())
                                .ok()
                        });
                    let mark = std::fs::OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(false)
                        .share_mode(0)
                        .open(&next)
                        .ok();
                    std::thread::sleep(Duration::from_millis(60));
                    drop(held);
                    drop(mark);
                    std::thread::sleep(Duration::from_millis(5));
                }
                stop.store(true, Ordering::Relaxed);
            });
            for n in 0..2 {
                let (db, stop, oks) = (&db, &stop, &oks);
                let _ = s.spawn(move || {
                    let mut i = 0;
                    while !stop.load(Ordering::Relaxed) {
                        i += 1;
                        let _ = oks.fetch_add(u32::from(db.unseal().is_ok()), Ordering::Relaxed);
                        if n == 1 && i % 3 == 0 {
                            let _ = db.seal();
                        }
                    }
                });
            }
            let _ = s.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    if matches!(db.auth().validate(&tokens[0]), Ok(Validation::Valid(_))) {
                        let _ = served.fetch_add(1, Ordering::Relaxed);
                    }
                }
            });
        });
        assert_eq!(served.load(Ordering::Relaxed), 0);
        let last = db.unseal().map_err(|e| e.to_string());
        let answer = db.auth().validate(&tokens[0]);
        eprintln!(
            "round {round}: oks {}, last {last:?}, sealed {}, answer {answer:?}, folder {}",
            oks.load(Ordering::Relaxed),
            db.is_sealed(),
            folder.exists()
        );
        if last.is_ok() {
            assert!(
                !db.is_sealed() && answer.is_ok(),
                "Ok, and auth is not served"
            );
        }
    }
}

fn split_with_sessions(t: &TempDir, accounts: usize) -> (PathBuf, Vec<String>) {
    let (dir, backup) = (t.at("db"), t.at("backup"));
    let mut tokens = Vec::new();
    let mut ids = Vec::new();
    {
        let db = split(&dir);
        let hash = db.auth().hash_password(PASSWORD).unwrap();
        for n in 0..accounts {
            let id = db
                .auth()
                .create_account(&format!("u{n}@example.com"), &hash)
                .unwrap();
            let token = db.auth().issue_session(id, SessionSpec::web()).unwrap();
            tokens.push(token.as_str().to_owned());
            ids.push(id);
        }
    }
    // Opened again, so the session checkpoint the backup copies holds them.
    let db = split(&dir);
    let _ = db.auth().create_api_key(ids[0], &["a"], None).unwrap();
    let point = db.backup(&backup).unwrap().position();
    for id in &ids {
        let _ = db.auth().revoke_all(*id).unwrap();
    }
    let _ = db.backup(&backup).unwrap();
    let into = t.at("restored");
    let _ = nex_db::restore(&backup, &into, RestorePoint::Position(point)).unwrap();
    std::fs::write(into.join("auth").join("sealed"), b"sealed\n").unwrap();
    (into, tokens)
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().map(|e| e.unwrap()) {
        let at = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_tree(&e.path(), &at);
        } else {
            let _ = std::fs::copy(e.path(), at).unwrap();
        }
    }
}

/// Before 0.8 split auth accepted `Keys::env`, so the root key sat in the
/// application's own environment (the auth process inherits it from there).
fn test_split_auth_refuses_a_key_from_the_environment() {
    let t = TempDir::new("env");
    let opened = Database::builder(t.at("db"))
        .keys(Keys::env("NEX_DB_SPLIT_KEY_FOR_THIS_TEST"))
        .auth(AuthMode::separate_process())
        .open();
    assert!(matches!(opened, Err(Error::Invalid { field: "keys", .. })));
    // Key bytes the application holds, likewise (0.9.17).
    let opened = Database::builder(t.at("db"))
        .keys(Keys::secret(&mut [7; 32]))
        .auth(AuthMode::separate_process())
        .open();
    assert!(matches!(opened, Err(Error::Invalid { field: "keys", .. })));
}

/// The auth process takes a quarter of the memory budget: the application
/// keeps the rest, reports the whole figure, and the auth process divides
/// its part again when a realm is hosted.
fn test_the_auth_process_takes_its_part_of_the_budget() {
    let t = TempDir::new("budget");
    let budget = 64 << 20;
    let db = Database::builder(t.at("split"))
        .auth(AuthMode::separate_process())
        .memory_budget(budget)
        .open()
        .unwrap();
    let whole = Database::builder(t.at("embedded"))
        .memory_budget(budget)
        .open()
        .unwrap();
    assert_eq!(db.memory().budget_bytes(), budget);
    // The application's shared block cache is three eighths of the budget
    // instead of half, and it holds no auth store.
    assert!(db.memory().store_buffer_bytes() + (8 << 20) <= whole.memory().store_buffer_bytes());
    db.define_realm("staff", RealmPolicy::new()).unwrap();
    let hash = db.auth().hash_password(PASSWORD).unwrap();
    let staff = db.auth_realm("staff").unwrap();
    let _ = staff.create_account("kim@example.com", &hash).unwrap();
    assert!(matches!(
        staff
            .sign_in("kim@example.com", PASSWORD, SessionSpec::web())
            .unwrap(),
        SignIn::Success { .. }
    ));
    let _ = sign_up(&db, "ann@example.com");
    let _ = token_of(sign_in(&db, "ann@example.com"));
}

/// With split auth the auth process makes and signs an audit export; the
/// application checks it, and it is the export an embedded open makes.
#[cfg(feature = "audit-export")]
fn test_audit_export_while_split() {
    let t = TempDir::new("audit-export");
    let dir = t.at("db");
    let db = split(&dir);
    let _ = sign_up(&db, "ann@example.com");
    let _ = sign_up(&db, "bob@example.com");
    db.define_realm("staff", RealmPolicy::new()).unwrap();
    let hash = db.auth().hash_password(PASSWORD).unwrap();
    let _ = db
        .auth_realm("staff")
        .unwrap()
        .create_account("kim@example.com", &hash)
        .unwrap();
    let key = db.auth().audit_public_key().unwrap();
    let all = db.auth().audit_export(..).unwrap();
    assert_eq!(all.events().len(), 2);
    assert!(all.events().iter().all(|e| e.action() == "account.created"));
    let checked = nex_db::AuditExport::from_bytes(&all.to_bytes(), &key).unwrap();
    assert_eq!(checked.events().len(), 2);
    // Ranges as embedded: the second record alone, and nothing past the end.
    let second = db.auth().audit_export(1..=1).unwrap();
    assert_eq!(second.events().len(), 1);
    assert_eq!(second.events()[0].id(), 1);
    assert!(db.auth().audit_export(5..).unwrap().events().is_empty());
    // A named realm signs under its own key.
    let staff = db.auth_realm("staff").unwrap();
    let staff_key = staff.audit_public_key().unwrap();
    assert_ne!(staff_key, key);
    let staff_bytes = staff.audit_export(..).unwrap().to_bytes();
    assert!(nex_db::AuditExport::from_bytes(&staff_bytes, &staff_key).is_ok());
    assert!(nex_db::AuditExport::from_bytes(&staff_bytes, &key).is_err());
    drop(db);
    // The same directory embedded: the same key and the same records.
    let db = embedded(&dir);
    assert_eq!(db.auth().audit_public_key().unwrap(), key);
    let again = db.auth().audit_export(..).unwrap();
    assert_eq!(again.to_bytes(), all.to_bytes());
}

fn test_threads_share_the_channel() {
    let t = TempDir::new("threads");
    let db = split(&t.at("db"));
    let _ = sign_up(&db, "ann@example.com");
    let token = token_of(sign_in(&db, "ann@example.com"));
    std::thread::scope(|s| {
        for i in 0..8 {
            let (db, token) = (&db, &token);
            let _ = s.spawn(move || {
                for n in 0..200 {
                    assert!(db.auth().validate(token).unwrap().session().is_some());
                    if n % 50 == 0 {
                        let path = format!("/t{i}/{n}");
                        let _ = db
                            .content()
                            .create(Entity::new("page").path(&path))
                            .unwrap();
                    }
                }
            });
        }
        // A slow hash in the meantime holds no check up.
        let _ = s.spawn(|| db.auth().hash_password(PASSWORD).unwrap());
    });
}

/// Many requests at once, long ones (values of the longest lengths
/// allowed, and commits whose changes go to the auth process whole) and
/// replies longer than a pipe holds: every thread keeps getting answers.
/// The pipes fill both ways, so the request that reads must be one whose
/// request is written whole. `NEX_SPLIT_CROWD_SECS` sets how long it runs,
/// and `NEX_SPLIT_CROWD_CHECKS`, `_SIGNS`, `_LISTS` and `_COMMITS` how many
/// threads send each kind.
fn test_a_crowd_of_long_requests_keeps_getting_answers() {
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use std::time::Instant;
    let crowd = |name: &str, default: u64| {
        std::env::var(format!("NEX_SPLIT_CROWD_{name}"))
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    };
    let secs = crowd("SECS", 15);
    let t = TempDir::new("crowd");
    let db = split(&t.at("db"));
    // The lists here are the application's own, many a second.
    db.set_realm_policy("users", RealmPolicy::new().unlimited_listings())
        .unwrap();
    let ann = sign_up(&db, "ann@example.com");
    let token = token_of(sign_in(&db, "ann@example.com"));
    // 120 keys of 32 scopes: a list of about 250 KiB.
    let scopes: Vec<String> = (0..32)
        .map(|i| format!("{i:02}{}", "x".repeat(60)))
        .collect();
    let scopes: Vec<&str> = scopes.iter().map(String::as_str).collect();
    for _ in 0..12 {
        db.commit(|tx| {
            for _ in 0..10 {
                let _ = tx.auth().create_api_key(ann, &scopes, None)?;
            }
            Ok(())
        })
        .unwrap();
    }
    let committers: Vec<nex_db::AccountId> = (0..crowd("COMMITS", 4))
        .map(|i| sign_up(&db, &format!("bo{i}@example.com")))
        .collect();
    // An identifier and a password of the longest lengths allowed.
    let stranger = format!("{}@example.com", "s".repeat(320 - 12));
    let long = "p".repeat(1024);
    let started = Instant::now();
    let last = AtomicU64::new(0);
    let stop = AtomicBool::new(false);
    let calls = AtomicU64::new(0);
    let answered = || {
        last.store(started.elapsed().as_millis() as u64, Ordering::SeqCst);
        let _ = calls.fetch_add(1, Ordering::Relaxed);
    };
    let mut longest = 0;
    std::thread::scope(|s| {
        for _ in 0..crowd("CHECKS", 48) {
            let _ = s.spawn(|| {
                while !stop.load(Ordering::SeqCst) {
                    assert!(db.auth().validate(&token).unwrap().session().is_some());
                    answered();
                }
            });
        }
        for _ in 0..crowd("SIGNS", 64) {
            let _ = s.spawn(|| {
                while !stop.load(Ordering::SeqCst) {
                    // Failed, locked out after ten failures, or Busy once
                    // every hashing slot is taken.
                    match db.auth().sign_in(&stranger, &long, SessionSpec::web()) {
                        Ok(SignIn::Failed | SignIn::LockedOut { .. }) | Err(Error::Busy { .. }) => {
                        }
                        other => panic!("{other:?}"),
                    }
                    answered();
                }
            });
        }
        for _ in 0..crowd("LISTS", 4) {
            let _ = s.spawn(|| {
                while !stop.load(Ordering::SeqCst) {
                    assert_eq!(db.auth().api_keys(ann).unwrap().len(), 120);
                    answered();
                }
            });
        }
        // Commits of 30 keys each, staged at once: requests of 2 KiB, and
        // about 64 KiB of changes to apply.
        // Each on an account of its own; a conflict is an answer too.
        for &bo in &committers {
            let (db, scopes, stop, answered) = (&db, &scopes, &stop, &answered);
            let _ = s.spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    match db.commit(|tx| {
                        for _ in 0..30 {
                            let _ = tx.auth().create_api_key(bo, scopes, None)?;
                        }
                        Ok(())
                    }) {
                        Ok(()) | Err(Error::Conflict) => {}
                        Err(err) => panic!("{err:?}"),
                    }
                    answered();
                }
            });
        }
        while started.elapsed() < Duration::from_secs(secs) {
            std::thread::sleep(Duration::from_millis(50));
            let idle =
                (started.elapsed().as_millis() as u64).saturating_sub(last.load(Ordering::SeqCst));
            longest = longest.max(idle);
            if idle > 10_000 {
                break;
            }
        }
        stop.store(true, Ordering::SeqCst);
    });
    eprintln!(
        "  {} calls in {:.1?}, longest wait for any answer {longest} ms",
        calls.load(Ordering::Relaxed),
        started.elapsed()
    );
    assert!(longest <= 10_000, "no answer for {longest} ms");
    assert!(matches!(db.health(), Health::Ready), "{:?}", db.health());
}

/// Values longer than allowed get the answers an embedded database
/// gives: refused, not found, or (an identifier padded with spaces, a
/// recovery code with many dashes) taken as the value they hold. A split
/// database sends none of them whole: in place of a value too long it
/// sends one the auth process answers the same way.
fn test_values_too_long_get_the_answers_embedded_gives() {
    fn answers(db: &Database) -> Vec<String> {
        fn say<T: std::fmt::Debug>(result: nex_db::Result<T>) -> String {
            match result {
                Ok(value) => format!("ok {value:?}"),
                Err(err) => format!("err {err}"),
            }
        }
        let auth = db.auth();
        let ann = sign_up(db, "ann@example.com");
        let hash = auth.hash_password(PASSWORD).unwrap();
        let huge = 1 << 20;
        let long_password = "p".repeat(huge);
        let long_identifier = format!("{}@example.com", "a".repeat(huge));
        let padded = format!("{0}ann@example.com{0}", " ".repeat(huge));
        let long_token = "t".repeat(huge);
        let long_scope = "s".repeat(huge);
        let many_scopes = vec!["s"; 100_000];
        let code = auth
            .new_recovery_codes(ann)
            .unwrap()
            .codes()
            .next()
            .unwrap()
            .to_owned();
        let dashed: String = code
            .chars()
            .flat_map(|c| std::iter::once(c).chain(std::iter::repeat_n('-', 10_000)))
            .collect();
        let outcome = |s: SignIn| match s {
            SignIn::Success { .. } => "signed in".to_owned(),
            other => format!("{other:?}"),
        };
        #[cfg_attr(not(feature = "totp"), allow(unused_mut))]
        let mut said = vec![
            say(auth.hash_password(&long_password).map(|_| ())),
            say(auth
                .sign_in("ann@example.com", &long_password, SessionSpec::web())
                .map(outcome)),
            say(auth
                .sign_in(&long_identifier, PASSWORD, SessionSpec::web())
                .map(outcome)),
            say(auth
                .sign_in(&padded, PASSWORD, SessionSpec::web())
                .map(outcome)),
            say(auth.verify_password(&padded, &long_password).map(|_| ())),
            say(auth.create_account(&long_identifier, &hash)),
            say(auth.add_identifier(ann, &long_identifier)),
            say(auth.remove_identifier(ann, &long_identifier)),
            say(auth.validate(&long_token).map(|v| format!("{v:?}"))),
            say(auth.validate_api_key(&long_token).map(|c| format!("{c:?}"))),
            say(auth.rotate(&long_token).map(|_| ())),
            say(auth.revoke(&long_token)),
            say(auth.redeem(&long_token, Purpose::ResetPassword)),
            say(auth.link_external(ann, &long_scope, "subject")),
            say(auth.link_external(ann, "provider", &long_scope)),
            say(auth.find_external(&long_scope, "subject")),
            say(auth.create_api_key(ann, &[&long_scope], None).map(|_| ())),
            say(auth.create_api_key(ann, &many_scopes, None).map(|_| ())),
            say(auth.use_recovery_code(ann, &long_token)),
            say(auth.use_recovery_code(ann, &dashed)),
            say(auth.use_recovery_code(ann, &code)),
        ];
        #[cfg(feature = "totp")]
        {
            let _ = auth.add_totp(ann).unwrap();
            said.push(say(auth.confirm_totp(ann, &"1".repeat(huge))));
            said.push(say(auth.check_totp(ann, &"1".repeat(huge))));
        }
        said
    }
    let t = TempDir::new("too-long");
    let embedded_says = answers(&embedded(&t.at("embedded")));
    let split_says = answers(&split(&t.at("split")));
    assert_eq!(split_says, embedded_says);
    // The padded identifier signs in, the dashed code works once.
    assert_eq!(embedded_says[3], "ok \"signed in\"");
    assert_eq!(embedded_says[19], "ok true");
    assert_eq!(embedded_says[20], "ok false");
}

#[cfg(feature = "totp")]
fn base32_decode(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => panic!("not base32"),
        };
        buffer = (buffer << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    out
}

/// Every reply reaches the request that asked for it, whichever request
/// read it off the pipe: sixteen threads, each checking its own session,
/// so a reply handed to the wrong request names the wrong account.
fn test_replies_reach_their_own_requests() {
    let t = TempDir::new("replies");
    let db = split(&t.at("db"));
    let people: Vec<(nex_db::AccountId, nex_db::Token)> = (0..16)
        .map(|i| {
            let who = format!("user{i}@example.com");
            let account = sign_up(&db, &who);
            let token = db
                .auth()
                .issue_session(account, SessionSpec::web())
                .unwrap();
            (account, token)
        })
        .collect();
    std::thread::scope(|s| {
        for (account, token) in &people {
            let db = &db;
            let _ = s.spawn(move || {
                for n in 0..500 {
                    let session = db.auth().validate(token).unwrap().session();
                    assert_eq!(session.map(|s| s.account()), Some(*account), "round {n}");
                    if n % 100 == 0 {
                        // Another kind of request in between.
                        let _ = db.auth().standing(*account).unwrap();
                    }
                }
            });
        }
    });
}

/// An auth process that ends while no request is waiting still stops
/// writes: the watchdog sees it within its interval.
fn test_an_idle_auth_process_that_ends_stops_writes() {
    let t = TempDir::new("idle");
    let db = split(&t.at("db"));
    let _ = sign_up(&db, "ann@example.com");
    kill(db.auth_process_id().unwrap());
    let started = std::time::Instant::now();
    while !matches!(db.health(), Health::ReadOnly { .. }) {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "writes did not stop after the auth process ended"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(matches!(
        db.content().create(Entity::new("page").path("/b")),
        Err(Error::Storage { .. })
    ));
}

/// A restore to an earlier point removes again, through the auth process,
/// a TOTP secret removed after the point, and the application raises
/// `RestoreRemovedSecondFactor` for that account at the first open: the
/// auth process names it in its reply.
#[cfg(feature = "totp")]
fn test_a_restore_names_a_removed_second_factor_while_split() {
    use nex_db::SecurityEvent;
    use std::sync::{Arc, Mutex};
    struct Events(Arc<Mutex<Vec<SecurityEvent>>>);
    impl nex_db::Observer for Events {
        fn on_security_event(&self, event: &SecurityEvent) {
            self.0.lock().unwrap().push(*event);
        }
    }
    fn enrol(db: &Database, account: nex_db::AccountId) {
        let enrollment = db.auth().add_totp(account).unwrap();
        let secret = base32_decode(&enrollment.secret());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let code = format!("{:06}", crypt_io::otp::totp(&secret, now, 6).unwrap());
        assert!(db.auth().confirm_totp(account, &code).unwrap());
    }
    let t = TempDir::new("factor-restored");
    let (live, backup, restored) = (t.at("live"), t.at("backup"), t.at("restored"));
    let (point, ann) = {
        let db = split(&live);
        let ann = sign_up(&db, "ann@example.com");
        enrol(&db, ann);
        let point = db.backup(&backup).unwrap().position();
        assert!(db.auth().remove_totp(ann).unwrap());
        enrol(&db, ann);
        let _ = db.backup(&backup).unwrap();
        (point, ann)
    };
    let _ = nex_db::restore(&backup, &restored, RestorePoint::Position(point)).unwrap();
    let events = Arc::new(Mutex::new(Vec::new()));
    let db = Database::builder(&restored)
        .auth(AuthMode::separate_process())
        .observer(Events(Arc::clone(&events)))
        .open()
        .unwrap();
    assert!(matches!(
        sign_in(&db, "ann@example.com"),
        SignIn::Success { .. }
    ));
    let removed: Vec<_> = events
        .lock()
        .unwrap()
        .iter()
        .filter_map(|e| match e {
            SecurityEvent::RestoreRemovedSecondFactor { account } => Some(*account),
            _ => None,
        })
        .collect();
    assert_eq!(removed, vec![ann]);
}

#[cfg(all(feature = "totp", feature = "passkey"))]
fn test_totp_and_passkey_challenges() {
    let t = TempDir::new("mfa");
    let db = split(&t.at("db"));
    let ann = sign_up(&db, "ann@example.com");
    let enrollment = db.auth().add_totp(ann).unwrap();
    let secret = base32_decode(&enrollment.secret());
    let code = |at: u64| format!("{:06}", crypt_io::otp::totp(&secret, at, 6).unwrap());
    let t0 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(db.auth().confirm_totp(ann, &code(t0)).unwrap());
    assert_eq!(
        db.auth()
            .verify_password("ann@example.com", PASSWORD)
            .unwrap(),
        PasswordCheck::NeedsSecondFactor { account: ann }
    );
    let SignIn::NeedsSecondFactor { challenge } = sign_in(&db, "ann@example.com") else {
        panic!("needs a second factor");
    };
    let SignIn::Success { account, token } = db
        .auth()
        .verify_totp(&challenge, &code(t0 + 30), SessionSpec::web())
        .unwrap()
    else {
        panic!("signed in");
    };
    assert_eq!(account, ann);
    assert!(db.auth().validate(&token).unwrap().session().is_some());
    assert!(db.auth().remove_totp(ann).unwrap());
    // Passkeys: challenges, an empty list, a malformed assertion refused.
    let challenge = db.auth().passkey_registration(ann).unwrap();
    assert_eq!(challenge.as_bytes().len(), 32);
    assert!(db.auth().passkeys(ann).unwrap().is_empty());
    let rp = nex_db::RelyingParty::new("example.com", "https://example.com");
    let _ = db.auth().passkey_sign_in().unwrap();
    assert!(matches!(
        db.auth()
            .verify_passkey(
                &rp,
                &nex_db::PasskeyAssertion::new(b"id", b"{}", b"", b""),
                SessionSpec::web()
            )
            .unwrap(),
        SignIn::Failed
    ));
    assert!(matches!(
        db.auth()
            .add_passkey(ann, &rp, &nex_db::PasskeyRegistration::new(b"{}", b"")),
        Err(Error::Invalid { .. })
    ));
}

fn test_a_decoy_raises_its_event_in_the_application() {
    use std::sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    };
    struct Count(Arc<AtomicU32>);
    impl nex_db::Observer for Count {
        fn on_security_event(&self, event: &nex_db::SecurityEvent) {
            if *event == nex_db::SecurityEvent::DecoyPresented {
                let _ = self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    let dir = TempDir::new("decoy");
    let hits = Arc::new(AtomicU32::new(0));
    let decoy;
    {
        let db = Database::builder(&dir.0)
            .auth(AuthMode::separate_process())
            .observer(Count(Arc::clone(&hits)))
            .open()
            .unwrap();
        decoy = db.auth().plant_decoy().unwrap();
        assert!(matches!(
            db.auth().validate(decoy.as_str()).unwrap(),
            nex_db::Validation::Unknown
        ));
        assert_eq!(hits.load(Ordering::Relaxed), 1);
    }
    // The same decoy, the database opened embedded.
    let db = Database::builder(&dir.0)
        .observer(Count(Arc::clone(&hits)))
        .open()
        .unwrap();
    assert!(matches!(
        db.auth().validate(decoy.as_str()).unwrap(),
        nex_db::Validation::Unknown
    ));
    assert_eq!(hits.load(Ordering::Relaxed), 2);
}

fn test_the_auth_process_holds_the_listing_budget() {
    use std::sync::{Arc, atomic::AtomicU32};
    struct Count(Arc<AtomicU32>);
    impl nex_db::Observer for Count {
        fn on_security_event(&self, event: &nex_db::SecurityEvent) {
            if *event == nex_db::SecurityEvent::ListingBudgetExhausted {
                let _ = self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    let dir = TempDir::new("listing-budget");
    let hits = Arc::new(AtomicU32::new(0));
    let db = Database::builder(&dir.0)
        .auth(AuthMode::separate_process())
        .observer(Count(Arc::clone(&hits)))
        .open()
        .unwrap();
    db.set_realm_policy("users", RealmPolicy::new().listing_budget(2))
        .unwrap();
    let ann = sign_up(&db, "ann@example.com");
    let into = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        % 60_000;
    if into > 45_000 {
        std::thread::sleep(Duration::from_millis(60_100 - into as u64));
    }
    assert!(db.auth().sessions(ann).unwrap().is_empty());
    assert!(db.auth().api_keys(ann).unwrap().is_empty());
    // The refusal comes from the auth process; the event is raised in the
    // application.
    assert!(matches!(
        db.auth().sessions(ann),
        Err(Error::Busy { what }) if what == "the admin listing budget"
    ));
    assert_eq!(hits.load(Ordering::Relaxed), 1);
}

type Test = (&'static str, fn());

fn test_seal_and_unseal_while_split() {
    let t = TempDir::new("sealed");
    let dir = t.at("db");
    let (token, staff_token) = {
        let db = split(&dir);
        db.define_realm("staff", RealmPolicy::new()).unwrap();
        let _ = sign_up(&db, "ann@example.com");
        let staff = db.auth_realm("staff").unwrap();
        let hash = staff.hash_password(PASSWORD).unwrap();
        let _ = staff.create_account("ann@example.com", &hash).unwrap();
        let staff_token = token_of(
            staff
                .sign_in("ann@example.com", PASSWORD, SessionSpec::web())
                .unwrap(),
        );
        let token = token_of(sign_in(&db, "ann@example.com"));
        let ann = db.auth().validate(&token).unwrap();
        let Validation::Valid(ann) = ann else {
            panic!("valid");
        };
        // A seal while an auth commit is under way waits for it; the
        // commit is refused.
        let staged = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            let committer = s.spawn(|| {
                db.commit(|tx| {
                    let _ = tx.auth().revoke_all(ann.account())?;
                    staged.store(true, Ordering::Release);
                    std::thread::sleep(Duration::from_millis(200));
                    Ok(())
                })
            });
            while !staged.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            db.seal().unwrap();
            assert!(matches!(committer.join().unwrap(), Err(Error::Sealed)));
        });
        assert!(db.is_sealed());
        assert!(matches!(db.auth().validate(&token), Err(Error::Sealed)));
        assert!(matches!(staff.validate(&staff_token), Err(Error::Sealed)));
        assert!(matches!(
            db.auth().hash_password(PASSWORD),
            Err(Error::Sealed)
        ));
        assert!(matches!(
            db.auth().sign_up("bo@example.com", PASSWORD),
            Err(Error::Sealed)
        ));
        let _ = db.content().create(Entity::new("page").path("/a")).unwrap();
        (token, staff_token)
    };
    // The auth process opens sealed, in either mode.
    {
        let db = embedded(&dir);
        assert!(db.is_sealed());
        assert!(matches!(db.auth().validate(&token), Err(Error::Sealed)));
    }
    let db = split(&dir);
    assert!(db.is_sealed());
    assert!(matches!(db.auth().validate(&token), Err(Error::Sealed)));
    db.unseal().unwrap();
    assert!(!db.is_sealed());
    assert!(matches!(
        db.auth().validate(&token).unwrap(),
        Validation::Valid(_)
    ));
    assert!(matches!(
        db.auth_realm("staff")
            .unwrap()
            .validate(&staff_token)
            .unwrap(),
        Validation::Valid(_)
    ));
    let _ = sign_up(&db, "bo@example.com");
    drop(db);
    let db = embedded(&dir);
    assert!(!db.is_sealed());
    assert!(matches!(
        db.auth().validate(&token).unwrap(),
        Validation::Valid(_)
    ));
}

/// A backup of a sealed database, taken while split once checkpoints and a
/// compaction have cut the log, restores to a database that opens sealed in either mode
/// and gives its sessions back once unsealed.
fn test_a_backup_taken_sealed_while_split_restores_sealed() {
    let t = TempDir::new("sealed-backup");
    let dir = t.at("db");
    let db = Database::builder(&dir)
        .auth(AuthMode::separate_process())
        .checkpoint_every(16 * 1024)
        .open()
        .unwrap();
    let _ = sign_up(&db, "ann@example.com");
    let token = token_of(sign_in(&db, "ann@example.com"));
    db.seal().unwrap();
    let body = "x".repeat(2000);
    for round in 0..3 {
        for i in 0..40 {
            let _ = db
                .content()
                .put(
                    Entity::new("page")
                        .field("body", body.as_str())
                        .path(format!("/p{round}/{i}")),
                )
                .unwrap();
        }
    }
    // Ordinary checkpoints have cut the log; a compaction cuts it again.
    db.compact().unwrap();
    let info = db.backup(t.at("backup")).unwrap();
    drop(db);
    let restored = t.at("restored");
    assert_eq!(
        nex_db::restore(t.at("backup"), &restored, nex_db::RestorePoint::Latest).unwrap(),
        info.position()
    );
    {
        let db = embedded(&restored);
        assert!(db.is_sealed());
        assert!(matches!(db.auth().validate(&token), Err(Error::Sealed)));
    }
    let db = split(&restored);
    assert!(db.is_sealed());
    db.unseal().unwrap();
    assert!(matches!(
        db.auth().validate(&token).unwrap(),
        Validation::Valid(_)
    ));
    assert!(
        db.content()
            .resolve(nex_db::DEFAULT_SITE, "/p2/39")
            .unwrap()
            .is_some()
    );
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

/// The application process keeps the mark of the auth process's stores
/// in its state record: an older account store and log put back together
/// keep the database closed, as embedded.
fn test_an_older_account_store_and_log_put_back_keep_a_split_database_closed() {
    let t = TempDir::new("older-store");
    let saved = TempDir::new("older-store-saved");
    let dir = t.at("db");
    {
        let db = split(&dir);
        let _ = sign_up(&db, "ann@example.com");
    }
    for part in ["auth/accounts", "core/log"] {
        put_tree(&dir.join(part), &saved.0.join(part));
    }
    {
        let db = split(&dir);
        let bob = sign_up(&db, "bob@example.com");
        db.auth().erase_account(bob).unwrap();
    }
    for part in ["auth/accounts", "core/log"] {
        put_tree(&saved.0.join(part), &dir.join(part));
    }
    let opened = Database::builder(&dir)
        .auth(AuthMode::separate_process())
        .open();
    match opened {
        Err(Error::Corrupt { what, .. }) => assert!(what.contains("behind"), "{what}"),
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("opened with the older account store"),
    }
}

/// A fixture directory copied to `to`.
fn fixture_to(name: &str, to: &Path) {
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
        &Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
        to,
    );
}

/// The key file (format 1) of the secret `[2; 32]` a fixture was written
/// under, in `dir/auth/keys`, so split auth opens it with its directory
/// keys.
fn put_key_file(dir: &Path) {
    let mut file = Vec::from(1u16.to_le_bytes());
    file.extend_from_slice(&[2u8; 32]);
    let sum = crypt_io::hash::blake3(&file);
    file.extend_from_slice(&sum[..]);
    std::fs::create_dir_all(dir.join("auth")).unwrap();
    std::fs::write(dir.join("auth").join("keys"), file).unwrap();
}

/// With split auth the auth process refuses a re-key a version before
/// 0.9.57 began, as the application process does without it: directories
/// 0.9.56 and 0.9.55 left, and one 0.9.57 restored that 0.9.56 re-keyed.
/// A re-key 0.9.57 began, restored from its own backup without a check, is
/// taken by `reauthenticate` and finishes while split.
fn test_whose_rekey_it_is_is_told_while_split() {
    for name in [
        "rekey-0.9.56-switched",
        "rekey-0.9.55-pass",
        "restored-0.9.57-then-0.9.56-rekey-switched",
    ] {
        let t = TempDir::new("whose-rekey");
        let dir = t.at("db");
        fixture_to(name, &dir);
        put_key_file(&dir);
        match Database::builder(&dir)
            .auth(AuthMode::separate_process())
            .open()
        {
            Err(Error::RekeyUnfinished { replica: false }) => {}
            Err(other) => panic!("{name}: {other}"),
            Ok(_) => panic!("{name}: opened"),
        }
    }
    let t = TempDir::new("own-rekey");
    let backup = t.at("backup");
    fixture_to("backup-0.9.57-rekey-switched", &backup);
    let dir = t.at("db");
    let _ = nex_db::restore_unauthenticated(&backup, &dir, RestorePoint::Latest).unwrap();
    put_key_file(&dir);
    let _ = nex_db::reauthenticate(&dir, Keys::secret(&mut [2u8; 32])).unwrap();
    {
        let db = split(&dir);
        db.encrypt_content().unwrap();
        assert!(matches!(
            db.auth()
                .verify_password("ann@example.com", "the account's own password"),
            Ok(PasswordCheck::Verified(_))
        ));
    }
    assert_eq!(generation(&embedded(&dir)).map(|(_, f)| f), Some(false));
}

/// A read replica's directory in its own re-key still holds the previous
/// keys that open the log: with split auth, too, it opens as a primary only
/// once `reauthenticate` made it one.
/// A database whose state record is gone beside an account store that
/// holds authenticated state gives the same answer with split auth as
/// without (before 0.9.59 split auth answered `Unauthenticated`), and opens
/// again after `reauthenticate`.
fn test_a_missing_state_record_gives_the_same_error_while_split() {
    let t = TempDir::new("no-record");
    let dir = t.at("db");
    let ann = sign_up(&split(&dir), "ann@example.com");
    std::fs::remove_file(dir.join("auth").join("state")).unwrap();
    let missing = |r: nex_db::Result<Database>| {
        matches!(r, Err(Error::WrittenByOlderVersion { what })
            if what.contains("state record (missing"))
    };
    let opened = Database::builder(&dir)
        .auth(AuthMode::separate_process())
        .open();
    assert!(missing(opened), "split");
    assert!(missing(Database::open(&dir)), "embedded");
    let _ = nex_db::reauthenticate(&dir, Keys::default()).unwrap();
    let db = split(&dir);
    assert!(matches!(
        db.auth().verify_password("ann@example.com", PASSWORD).unwrap(),
        PasswordCheck::Verified(a) if a == ann
    ));
}

fn test_a_replicas_directory_in_its_rekey_is_refused_while_split() {
    let t = TempDir::new("replica-rekey");
    std::fs::create_dir_all(t.at("keys")).unwrap();
    let key = |name: &str| Keys::file(t.at("keys").join(name));
    let replica = t.at("replica");
    {
        let db = Database::builder(t.at("db"))
            .auth(AuthMode::separate_process())
            .keys(key("a"))
            .open()
            .unwrap();
        let _ = sign_up(&db, "ann@example.com");
        let _ = db.backup(t.at("backup")).unwrap();
    }
    let _ = nex_db::restore(t.at("backup"), &replica, RestorePoint::Latest).unwrap();
    {
        let replica = Database::builder(&replica)
            .keys(key("a"))
            .open_replica()
            .unwrap();
        replica.rekey(key("b")).unwrap();
    }
    let open = || {
        Database::builder(&replica)
            .auth(AuthMode::separate_process())
            .keys(key("b"))
            .open()
    };
    match open() {
        Err(Error::RekeyUnfinished { replica: true }) => {}
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("opened as a primary"),
    }
    let _ = nex_db::reauthenticate(&replica, key("b")).unwrap();
    let _ = token_of(sign_in(&open().unwrap(), "ann@example.com"));
}

fn test_rekey_while_split() {
    let t = TempDir::new("rekey");
    let dir = t.at("db");
    std::fs::create_dir_all(t.at("keys")).unwrap();
    let key = |name: &str| Keys::file(t.at("keys").join(name));
    let open = |name: &str| {
        Database::builder(&dir)
            .auth(AuthMode::separate_process())
            .keys(key(name))
            .open()
    };
    let db = open("a").unwrap();
    db.define_realm("staff", RealmPolicy::new()).unwrap();
    let _ = sign_up(&db, "ann@example.com");
    let staff = db.auth_realm("staff").unwrap();
    let hash = staff.hash_password(PASSWORD).unwrap();
    let _ = staff.create_account("bo@example.com", &hash).unwrap();
    let token = token_of(sign_in(&db, "ann@example.com"));
    // The auth process reads the key; an environment variable is refused
    // as for any key with split auth.
    assert!(db.rekey(Keys::env("NEX_DB_SPLIT_REKEY_UNSET")).is_err());
    assert!(db.rekey(Keys::secret(&mut [7; 32])).is_err());
    db.rekey(key("b")).unwrap();
    assert!(matches!(
        db.auth().validate(&token).unwrap(),
        Validation::Valid(_)
    ));
    let _ = token_of(sign_in(&db, "ann@example.com"));
    let staff = db.auth_realm("staff").unwrap();
    let _ = token_of(
        staff
            .sign_in("bo@example.com", PASSWORD, SessionSpec::web())
            .unwrap(),
    );
    let _ = sign_up(&db, "cy@example.com");
    drop(db);
    assert!(open("a").is_err());
    let db = open("b").unwrap();
    assert!(matches!(
        db.auth().validate(&token).unwrap(),
        Validation::Valid(_)
    ));
    let _ = token_of(sign_in(&db, "cy@example.com"));
    drop(db);
    // The same directory opens embedded with the new key.
    let db = Database::builder(&dir).keys(key("b")).open().unwrap();
    assert_eq!(generation(&db), Some((1, false)));
    let _ = token_of(sign_in(&db, "ann@example.com"));
    // The audit chain of each realm records the re-key.
    #[cfg(feature = "audit-export")]
    for realm in [db.auth(), db.auth_realm("staff").unwrap()] {
        let export = realm.audit_export(..).unwrap();
        assert!(export.events().iter().any(|e| e.action() == "keys.rekeyed"));
    }
}

/// True when a file under `dir` (or `dir` itself) holds `needle`. Lock
/// files hold nothing and an open database keeps them from being read.
fn holds(dir: &Path, needle: &[u8]) -> bool {
    if dir.is_file() {
        if dir.file_name().is_some_and(|name| name == "LOCK") {
            return false;
        }
        return std::fs::read(dir)
            .unwrap()
            .windows(needle.len())
            .any(|w| w == needle);
    }
    std::fs::read_dir(dir)
        .unwrap()
        .any(|entry| holds(&entry.unwrap().path(), needle))
}

/// A page body no other test writes, so a scan finds only this one.
const BODY: &str = "a body only the split content test stores, 9d1e44";

fn page(db: &Database, path: &str, n: usize) {
    let rid = db
        .content()
        .create(
            Entity::new("page")
                .field("body", format!("{BODY} {n}"))
                .path(path),
        )
        .unwrap();
    let _ = db.content().publish(rid).unwrap();
}

fn body(db: &Database, path: &str) -> Option<String> {
    let route = db.content().resolve(DEFAULT_SITE, path).unwrap()?;
    db.content()
        .get(route.entity())
        .unwrap()?
        .field("body")
        .and_then(Value::as_text)
        .map(str::to_owned)
}

/// The auth process hands the application process the content keys:
/// content is sealed with split auth as embedded, goes on while sealed, and
/// a re-key seals it again; the directory opens in either mode.
fn test_content_is_sealed_while_split() {
    let t = TempDir::new("content");
    let dir = t.at("db");
    std::fs::create_dir_all(t.at("keys")).unwrap();
    let key = |name: &str| Keys::file(t.at("keys").join(name));
    let open = |name: &str| {
        Database::builder(&dir)
            .auth(AuthMode::separate_process())
            .keys(key(name))
            .open()
    };
    let db = open("a").unwrap();
    for n in 0..20 {
        page(&db, &format!("/page-{n}"), n);
    }
    db.encrypt_content().unwrap();
    assert!(!holds(&dir, BODY.as_bytes()));
    db.seal().unwrap();
    page(&db, "/sealed", 20);
    db.unseal().unwrap();
    db.rekey(key("b")).unwrap();
    page(&db, "/after", 21);
    db.encrypt_content().unwrap();
    assert_eq!(body(&db, "/page-7").unwrap(), format!("{BODY} 7"));
    drop(db);
    assert!(!holds(&dir, BODY.as_bytes()));
    // Paths are under keyed digests (the index key crossed the channel and
    // the re-key), while the store's marks, whose keys are plaintext, are
    // found: the scan reads the files.
    assert!(!holds(&dir, b"/page-7"));
    assert!(holds(&dir, b"\0meta/keyed"));
    assert!(open("a").is_err());
    let db = open("b").unwrap();
    assert_eq!(body(&db, "/sealed").unwrap(), format!("{BODY} 20"));
    page(&db, "/split-again", 22);
    drop(db);
    let db = Database::builder(&dir).keys(key("b")).open().unwrap();
    let status = db.key_status().unwrap();
    assert_eq!((status.generation(), status.finishing()), (1, false));
    assert!(!status.content_sealing());
    for (path, n) in [("/page-19", 19), ("/after", 21), ("/split-again", 22)] {
        assert_eq!(body(&db, path).unwrap(), format!("{BODY} {n}"));
    }
}

/// The store files (runs) in `dir`.
fn runs(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .filter(|entry| {
            entry
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".sst")
        })
        .count()
}

/// `compact` reaches the auth process: its store is merged into one file,
/// and what it holds still reads.
fn test_compact_reaches_the_auth_process() {
    let t = TempDir::new("compact");
    let dir = t.at("db");
    // Each close flushes the store into a run of its own: two runs, below
    // the four at which a background merge would join them.
    let ann = sign_up(&split(&dir), "ann@example.com");
    let bob = sign_up(&split(&dir), "bob@example.com");
    let accounts = dir.join("auth").join("accounts");
    assert_eq!(runs(&accounts), 2);
    let db = split(&dir);
    db.auth().erase_account(ann).unwrap();
    db.compact().unwrap();
    assert_eq!(runs(&accounts), 1);
    assert!(db.auth().account(ann).unwrap().is_none());
    assert!(db.auth().account(bob).unwrap().is_some());
    assert!(matches!(
        sign_in(&db, "bob@example.com"),
        SignIn::Success { .. }
    ));
}

/// Device-bound sessions across the channel: binding, issuing, a proof,
/// rotation, and removal; a failed proof raises its event in the
/// application, whose observer sees it.
#[cfg(feature = "device")]
fn test_device_bound_sessions_while_split() {
    use nex_db::{DeviceAlgorithm, DeviceKey, SecurityEvent};
    use std::sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    };
    struct Count(Arc<AtomicU32>);
    impl nex_db::Observer for Count {
        fn on_security_event(&self, event: &SecurityEvent) {
            if *event == SecurityEvent::DeviceProofFailed {
                let _ = self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    let t = TempDir::new("device");
    let dir = t.at("db");
    let failed = Arc::new(AtomicU32::new(0));
    let signer = crypt_io::sign::Ed25519SigningKey::from_seed(&[9; 32]).unwrap();
    let db = Database::builder(&dir)
        .auth(AuthMode::separate_process())
        .observer(Count(Arc::clone(&failed)))
        .open()
        .unwrap();
    let ann = sign_up(&db, "ann@example.com");
    let device = db
        .auth()
        .bind_device(ann, &DeviceKey::ed25519(&signer.public_key()).unwrap())
        .unwrap();
    let devices = db.auth().devices(ann).unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].id(), device);
    assert_eq!(devices[0].algorithm(), DeviceAlgorithm::Ed25519);
    let spec = SessionSpec::web()
        .device(device)
        .prove_every(Duration::from_secs(120))
        .unwrap();
    let token = db.auth().issue_session(ann, spec).unwrap();
    assert_eq!(db.auth().validate(&token).unwrap(), Validation::ProofNeeded);

    // A wrong signature: refused, and the application sees the event.
    let challenge = db.auth().device_challenge(&token).unwrap().unwrap();
    assert_eq!(
        db.auth()
            .prove_device(&token, challenge.as_bytes(), &[0; 64])
            .unwrap(),
        Validation::ProofNeeded
    );
    assert_eq!(failed.load(Ordering::Relaxed), 1);

    // The right one.
    let signature = signer.sign(challenge.as_bytes());
    assert!(matches!(
        db.auth().prove_device(&token, challenge.as_bytes(), &signature).unwrap(),
        Validation::Valid(s) if s.device() == Some(device) && s.account() == ann
    ));
    assert!(matches!(
        db.auth().validate(&token).unwrap(),
        Validation::Valid(s) if s.device() == Some(device)
    ));
    // The same challenge again: refused.
    assert_eq!(
        db.auth()
            .prove_device(&token, challenge.as_bytes(), &signature)
            .unwrap(),
        Validation::ProofNeeded
    );
    assert_eq!(failed.load(Ordering::Relaxed), 2);

    // Rotation keeps the binding and the proof.
    let rotated = db.auth().rotate(&token).unwrap();
    assert!(matches!(
        db.auth().validate(&rotated).unwrap(),
        Validation::Valid(s) if s.device() == Some(device)
    ));

    // Removing the device ends the session.
    assert!(db.auth().remove_device(ann, device).unwrap());
    assert!(!db.auth().remove_device(ann, device).unwrap());
    assert!(matches!(
        db.auth().validate(&rotated).unwrap(),
        Validation::Revoked {
            reason: RevokeReason::Revoked
        }
    ));
    assert!(db.auth().devices(ann).unwrap().is_empty());
    assert!(db.auth().device_challenge(&rotated).unwrap().is_none());
}

/// Rotations through the auth process are capped as in one process: the
/// sixty-fifth within the hour waits and leaves the current token working,
/// and a replaced token presented after its successor was used revokes the
/// session there too.
fn test_rotations_stay_bounded_while_split() {
    let t = TempDir::new("rotations");
    let db = split(&t.at("db"));
    let _ = sign_up(&db, "ann@example.com");
    let mut tokens = vec![token_of(sign_in(&db, "ann@example.com"))];
    for _ in 0..64 {
        let next = db.auth().rotate(tokens.last().unwrap()).unwrap();
        tokens.push(next);
    }
    let n = tokens.len();
    let current = &tokens[n - 1];
    assert!(matches!(
        db.auth().rotate(current),
        Err(nex_db::Error::Busy {
            what: "session rotation"
        })
    ));
    assert!(matches!(
        db.auth().validate(current).unwrap(),
        Validation::Valid(_)
    ));
    assert!(matches!(
        db.auth().validate(&tokens[0]).unwrap(),
        Validation::Revoked { .. }
    ));
    assert!(matches!(
        db.auth().validate(current).unwrap(),
        Validation::Revoked {
            reason: RevokeReason::Revoked
        }
    ));
}

/// With split auth, accounts made and erased while later backups run: no
/// finished backup's key copy holds a slot of an account erased in the log
/// it covers, and none tells of a damaged slot (the check runs in the auth
/// process, and its answer comes back with the backup's reply). Only
/// accounts made before the backup began are judged: a slot is written
/// before its account's commit, so the copy taken with writes held may
/// hold the slot of an account whose commit waits for the hold and is not
/// in that backup's log, as an account erased after a backup has its key
/// in it.
fn test_a_split_backup_holds_no_key_of_an_account_it_has_erased() {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize},
    };
    #[derive(Clone, Default)]
    struct Damaged(Arc<AtomicUsize>);
    impl nex_db::Observer for Damaged {
        fn on_storage_event(&self, event: &nex_db::StorageEvent) {
            if let nex_db::StorageEvent::DataKeySlotDamaged { .. } = event {
                let _ = self.0.fetch_add(1, Ordering::AcqRel);
            }
        }
    }
    let t = TempDir::new("split-erased-during");
    let (dir, backup) = (t.at("db"), t.at("backup"));
    let damaged = Damaged::default();
    let db = Database::builder(&dir)
        .auth(AuthMode::separate_process())
        .observer(damaged.clone())
        .open()
        .unwrap();
    let hash = db.auth().hash_password(PASSWORD).unwrap();
    let _ = db
        .auth()
        .create_account("first@example.com", &hash)
        .unwrap();
    let _ = db.backup(&backup).unwrap();
    let erased = Mutex::new(Vec::new());
    let stop = AtomicBool::new(false);
    let mut copies = Vec::new();
    std::thread::scope(|scope| {
        let _ = scope.spawn(|| {
            let mut i = 0u32;
            while !stop.load(Ordering::Acquire) {
                let id = db
                    .auth()
                    .create_account(&format!("u{i}@example.com"), &hash)
                    .unwrap();
                let made = std::time::Instant::now();
                if i % 2 == 0 {
                    db.auth().erase_account(id).unwrap();
                    erased.lock().unwrap().push((id, made));
                }
                i += 1;
            }
        });
        for round in 0..6 {
            std::thread::sleep(std::time::Duration::from_millis(50));
            let began = std::time::Instant::now();
            let _ = db.backup(&backup).unwrap();
            let into = t.at(&format!("restored-{round}"));
            let _ = nex_db::restore(&backup, &into, nex_db::RestorePoint::Latest).unwrap();
            copies.push((into, began));
        }
        stop.store(true, Ordering::Release);
    });
    drop(db);
    let erased = erased.into_inner().unwrap();
    assert!(erased.len() > 6, "only {} erased", erased.len());
    for (into, began) in copies {
        let keys = std::fs::read(into.join("auth").join("account-keys")).unwrap();
        let named = |id: nex_db::AccountId| {
            (0..(keys.len() - 16) / 96).any(|n| keys[16 + n * 96..32 + n * 96] == id.as_bytes()[..])
        };
        let back = Database::open(&into).unwrap();
        for &(id, made) in &erased {
            if made < began && named(id) {
                assert!(
                    back.auth().account(id).unwrap().is_some(),
                    "{}: a slot of an account its log erased",
                    into.display()
                );
            }
        }
    }
    assert_eq!(damaged.0.load(Ordering::Acquire), 0);
}

/// As in `tests/access.rs`, with split auth: seals and unseals, re-keys,
/// backups, and content and auth writers, all at once, with a checkpoint at every commit. Every lock these take is
/// met from every side: nothing waits on itself (the whole run ends within
/// a minute of its 10 s), no call fails but for the reasons each one has
/// (auth calls while sealed, a re-key while sealed, a backup that met a
/// seal and is taken into a new directory), writes go on, and the database
/// opens with the last key a re-key took.
fn test_seals_rekeys_backups_and_writers_at_once_split() {
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    let t = TempDir::new("all-at-once");
    // Split auth reads its key from a file: two files, a re-key creates
    // the one that is missing.
    let keys = [t.at("keys").join("a"), t.at("keys").join("b")];
    std::fs::create_dir_all(t.at("keys")).unwrap();
    let db = std::sync::Arc::new(
        Database::builder(t.0.join("db"))
            .keys(Keys::file(&keys[0]))
            .auth(AuthMode::separate_process())
            .checkpoint_every(1)
            .open()
            .unwrap(),
    );
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let hash = std::sync::Arc::new(db.auth().hash_password(PASSWORD).unwrap());
    let limit = Duration::from_secs(10);
    let started = std::time::Instant::now();
    let stop = std::sync::Arc::new(AtomicBool::new(false));
    let failed: std::sync::Arc<std::sync::Mutex<Option<String>>> =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let current = std::sync::Arc::new(AtomicU32::new(0));
    let fail = {
        let failed = std::sync::Arc::clone(&failed);
        let stop = std::sync::Arc::clone(&stop);
        move |what: String| {
            failed.lock().unwrap().get_or_insert(what);
            stop.store(true, Ordering::Release);
        }
    };
    let go = {
        let stop = std::sync::Arc::clone(&stop);
        move || started.elapsed() < limit && !stop.load(Ordering::Acquire)
    };
    let mut threads = Vec::new();
    // Content writer: never refused.
    threads.push(std::thread::spawn({
        let (db, fail, go) = (std::sync::Arc::clone(&db), fail.clone(), go.clone());
        move || {
            let mut n = 0u32;
            while go() {
                n += 1;
                if let Err(err) = db
                    .content()
                    .create(nex_db::Entity::new("page").path(format!("/p{n}")))
                {
                    fail(format!("content write {n}: {err}"));
                }
            }
            ("content writes", n)
        }
    }));
    // Auth writer: refused while sealed only.
    threads.push(std::thread::spawn({
        let (db, fail, go, hash) = (
            std::sync::Arc::clone(&db),
            fail.clone(),
            go.clone(),
            std::sync::Arc::clone(&hash),
        );
        move || {
            let mut n = 0u32;
            while go() {
                match db.auth().set_password(ann, &hash) {
                    Ok(()) => n += 1,
                    Err(Error::Sealed) => {}
                    Err(err) => fail(format!("auth write: {err}")),
                }
            }
            ("auth writes", n)
        }
    }));
    // Seals and unseals.
    threads.push(std::thread::spawn({
        let (db, fail, go) = (std::sync::Arc::clone(&db), fail.clone(), go.clone());
        move || {
            let mut n = 0u32;
            while go() {
                match db.seal().and_then(|()| db.unseal()) {
                    Ok(()) => n += 1,
                    Err(err) => fail(format!("seal or unseal: {err}")),
                }
            }
            ("seals", n)
        }
    }));
    // Re-keys, between the two keys: refused while sealed only.
    threads.push(std::thread::spawn({
        let (db, fail, go, current) = (
            std::sync::Arc::clone(&db),
            fail.clone(),
            go.clone(),
            std::sync::Arc::clone(&current),
        );
        let keys = keys.clone();
        move || {
            let mut n = 0u32;
            while go() {
                let next = 1 - current.load(Ordering::Acquire);
                match db.rekey(Keys::file(&keys[next as usize])) {
                    Ok(()) => {
                        current.store(next, Ordering::Release);
                        n += 1;
                    }
                    Err(Error::Sealed) => {}
                    Err(err) => fail(format!("rekey: {err}")),
                }
            }
            ("re-keys", n)
        }
    }));
    // Backups: one that met a seal, or whose directory the log moved past,
    // goes into a new directory.
    threads.push(std::thread::spawn({
        let (db, fail, go, root) = (
            std::sync::Arc::clone(&db),
            fail.clone(),
            go.clone(),
            t.0.clone(),
        );
        move || {
            let (mut dir, mut n) = (0u32, 0u32);
            while go() {
                // Counted when it returns: one that met a seal still took
                // every lock a backup takes.
                match db.backup(root.join(format!("backup-{dir}"))) {
                    Ok(_) => n += 1,
                    Err(Error::Invalid { .. }) => {
                        dir += 1;
                        n += 1;
                    }
                    Err(err) => fail(format!("backup: {err}")),
                }
            }
            ("backups ended", n)
        }
    }));
    // Each thread ends within a minute of the limit, or something waits on
    // itself.
    let (done, ended) = std::sync::mpsc::channel();
    let _watch = std::thread::spawn(move || {
        let counts: Vec<(&str, u32)> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        let _ = done.send(counts);
    });
    let counts = ended
        .recv_timeout(limit + Duration::from_secs(60))
        .expect("still running a minute after the limit: a deadlock");
    assert_eq!(*failed.lock().unwrap(), None);
    // Every side ran.
    assert!(counts.iter().all(|(_, n)| *n > 0), "{counts:?}");
    // The sealer's last round unsealed: writes of both kinds go on.
    assert!(!db.is_sealed());
    let _ = db
        .content()
        .create(nex_db::Entity::new("page").path("/after"))
        .unwrap();
    db.auth().set_password(ann, &hash).unwrap();
    drop(db);
    let last = &keys[current.load(Ordering::Acquire) as usize];
    let db = Database::builder(t.0.join("db"))
        .keys(Keys::file(last))
        .auth(AuthMode::separate_process())
        .open()
        .unwrap();
    assert!(matches!(
        db.auth()
            .verify_password("ann@example.com", PASSWORD)
            .unwrap(),
        PasswordCheck::Verified(_)
    ));
}

const TESTS: &[Test] = &[
    (
        "a_split_backup_holds_no_key_of_an_account_it_has_erased",
        test_a_split_backup_holds_no_key_of_an_account_it_has_erased,
    ),
    (
        "damage_found_in_the_auth_process_reaches_the_observer",
        test_damage_found_in_the_auth_process_reaches_the_observer,
    ),
    (
        "a_sealed_backup_refused_while_split_changes_nothing",
        test_a_sealed_backup_refused_while_split_changes_nothing,
    ),
    (
        "values_too_long_get_the_answers_embedded_gives",
        test_values_too_long_get_the_answers_embedded_gives,
    ),
    (
        "a_crowd_of_long_requests_keeps_getting_answers",
        test_a_crowd_of_long_requests_keeps_getting_answers,
    ),
    (
        "rotations_stay_bounded_while_split",
        test_rotations_stay_bounded_while_split,
    ),
    ("external_identities", test_external_identities),
    ("commit_keys_while_split", test_commit_keys_while_split),
    ("sealed_audit_while_split", test_sealed_audit_while_split),
    (
        "sign_up_across_engines_reopens_in_either_mode",
        test_sign_up_across_engines_reopens_in_either_mode,
    ),
    (
        "session_ids_on_issue_while_split",
        test_session_ids_on_issue_while_split,
    ),
    (
        "a_protocol_3_peer_is_refused_in_the_hello_both_ways",
        test_a_protocol_3_peer_is_refused_in_the_hello_both_ways,
    ),
    (
        "marked_sessions_and_blocked_keys_while_split",
        test_marked_sessions_and_blocked_keys_while_split,
    ),
    (
        "sessions_revoke_and_standing",
        test_sessions_revoke_and_standing,
    ),
    ("lock_out_after_failures", test_lock_out_after_failures),
    ("erase_account", test_erase_account),
    (
        "api_keys_recovery_codes_and_roles",
        test_api_keys_recovery_codes_and_roles,
    ),
    ("realms", test_realms),
    (
        "snapshot_reads_and_the_feed",
        test_snapshot_reads_and_the_feed,
    ),
    (
        "a_commit_conflict_runs_again",
        test_a_commit_conflict_runs_again,
    ),
    ("password_handles", test_password_handles),
    (
        "backup_and_restore_while_split",
        test_backup_and_restore_while_split,
    ),
    (
        "a_restore_with_damaged_slots_while_split",
        test_a_restore_with_damaged_slots_while_split,
    ),
    (
        "the_application_process_loads_no_key",
        test_the_application_process_loads_no_key,
    ),
    (
        "a_killed_auth_process_fails_calls_and_stops_writes",
        test_a_killed_auth_process_fails_calls_and_stops_writes,
    ),
    (
        "the_auth_process_killed_during_the_pass",
        test_the_auth_process_killed_during_the_pass,
    ),
    (
        "the_split_setup_would_serve_them",
        test_the_split_setup_would_serve_them,
    ),
    #[cfg(windows)]
    (
        "split_seal_unseal_and_drop_on_threads",
        test_split_seal_unseal_and_drop_on_threads,
    ),
    (
        "nothing_is_served_while_a_split_pass_runs",
        test_nothing_is_served_while_a_split_pass_runs,
    ),
    (
        "a_split_pass_that_fails_with_writes_stopped_drops_the_keys",
        test_a_split_pass_that_fails_with_writes_stopped_drops_the_keys,
    ),
    (
        "a_first_backup_whose_auth_checkpoint_fails_stops_writes",
        test_a_first_backup_whose_auth_checkpoint_fails_stops_writes,
    ),
    (
        "a_failed_write_behind_an_ended_auth_process_still_marks",
        test_a_failed_write_behind_an_ended_auth_process_still_marks,
    ),
    (
        "an_auth_process_that_ends_during_a_commit_leaves_no_sync_mark",
        test_an_auth_process_that_ends_during_a_commit_leaves_no_sync_mark,
    ),
    (
        "a_failed_write_marks_a_split_database",
        test_a_failed_write_marks_a_split_database,
    ),
    (
        "a_sync_mark_stays_when_the_auth_process_ends_after",
        test_a_sync_mark_stays_when_the_auth_process_ends_after,
    ),
    ("threads_share_the_channel", test_threads_share_the_channel),
    #[cfg(feature = "audit-export")]
    ("audit_export_while_split", test_audit_export_while_split),
    (
        "the_auth_process_takes_its_part_of_the_budget",
        test_the_auth_process_takes_its_part_of_the_budget,
    ),
    (
        "split_auth_refuses_a_key_from_the_environment",
        test_split_auth_refuses_a_key_from_the_environment,
    ),
    (
        "replies_reach_their_own_requests",
        test_replies_reach_their_own_requests,
    ),
    (
        "an_idle_auth_process_that_ends_stops_writes",
        test_an_idle_auth_process_that_ends_stops_writes,
    ),
    (
        "a_decoy_raises_its_event_in_the_application",
        test_a_decoy_raises_its_event_in_the_application,
    ),
    #[cfg(feature = "totp")]
    (
        "a_restore_names_a_removed_second_factor_while_split",
        test_a_restore_names_a_removed_second_factor_while_split,
    ),
    (
        "restores_of_random_account_operations_while_split",
        test_restores_of_random_account_operations_while_split,
    ),
    #[cfg(all(feature = "totp", feature = "passkey"))]
    (
        "totp_and_passkey_challenges",
        test_totp_and_passkey_challenges,
    ),
    (
        "seal_and_unseal_while_split",
        test_seal_and_unseal_while_split,
    ),
    (
        "the_auth_process_holds_the_listing_budget",
        test_the_auth_process_holds_the_listing_budget,
    ),
    (
        "a_backup_taken_sealed_while_split_restores_sealed",
        test_a_backup_taken_sealed_while_split_restores_sealed,
    ),
    ("rekey_while_split", test_rekey_while_split),
    (
        "seals_rekeys_backups_and_writers_at_once_split",
        test_seals_rekeys_backups_and_writers_at_once_split,
    ),
    (
        "a_missing_state_record_gives_the_same_error_while_split",
        test_a_missing_state_record_gives_the_same_error_while_split,
    ),
    (
        "a_replicas_directory_in_its_rekey_is_refused_while_split",
        test_a_replicas_directory_in_its_rekey_is_refused_while_split,
    ),
    (
        "whose_rekey_it_is_is_told_while_split",
        test_whose_rekey_it_is_is_told_while_split,
    ),
    (
        "an_older_account_store_and_log_put_back_keep_a_split_database_closed",
        test_an_older_account_store_and_log_put_back_keep_a_split_database_closed,
    ),
    (
        "content_is_sealed_while_split",
        test_content_is_sealed_while_split,
    ),
    (
        "compact_reaches_the_auth_process",
        test_compact_reaches_the_auth_process,
    ),
    #[cfg(feature = "device")]
    (
        "device_bound_sessions_while_split",
        test_device_bound_sessions_while_split,
    ),
];

fn main() {
    let as_protocol_3 = std::env::current_exe()
        .ok()
        .and_then(|p| {
            p.file_stem()
                .map(|s| s.to_string_lossy().starts_with(PROTOCOL_3_PROGRAM))
        })
        .unwrap_or(false);
    if as_protocol_3 {
        serve_as_protocol_3();
        return;
    }
    if nex_db::serve_auth_process().unwrap() {
        return;
    }
    // `cargo test -- name` runs the tests whose names hold `name`, and
    // `--skip name` leaves out those whose names hold it, as libtest does.
    let mut filters: Vec<String> = Vec::new();
    let mut skips: Vec<String> = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--skip" {
            skips.extend(args.next());
        } else if !arg.starts_with('-') {
            filters.push(arg);
        }
    }
    let mut failed = Vec::new();
    let mut ran = 0;
    for (name, test) in TESTS {
        if !filters.is_empty() && !filters.iter().any(|f| name.contains(f.as_str())) {
            continue;
        }
        if skips.iter().any(|f| name.contains(f.as_str())) {
            continue;
        }
        ran += 1;
        let started = std::time::Instant::now();
        let outcome = std::panic::catch_unwind(test);
        let took = started.elapsed();
        match outcome {
            Ok(()) => eprintln!("test {name} ... ok ({took:.1?})"),
            Err(_) => {
                eprintln!("test {name} ... FAILED");
                failed.push(*name);
            }
        }
    }
    eprintln!(
        "split: {} passed, {} failed",
        ran - failed.len(),
        failed.len()
    );
    if !failed.is_empty() {
        panic!("failed: {failed:?}");
    }
}
