//! Commits across engines, uniqueness, conflicts, and the auth operations.

use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use nex_db::{
    Database, Entity, Error, Observer, PasswordCheck, RevokeReason, SecurityEvent, SessionSpec,
    SignIn, Standing, Validation, Value,
};

struct TempDir(PathBuf);

/// Tests run in parallel and the clock can read the same on two threads, so
/// each directory also takes a number of its own.
static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

impl TempDir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "nex-db-test-{name}-{}-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const PASSWORD: &str = "correct horse battery staple";

/// Create `entity` and publish it in one commit.
fn publish(db: &Database, entity: Entity) -> nex_db::Result<nex_db::EntityId> {
    db.commit(|tx| {
        let rid = tx.content().create(entity.clone())?;
        let _ = tx.content().publish(rid)?;
        Ok(rid)
    })
}

#[test]
fn test_commit_account_and_profile_lands_in_both_engines() {
    let dir = TempDir::new("both");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password(PASSWORD).unwrap();
    let (account, rid) = db
        .commit(|tx| {
            let account = tx.auth().create_account("ann@example.com", &password)?;
            let rid = tx.content().create(
                Entity::new("profile")
                    .field("account", account)
                    .field("display_name", "Ann")
                    .site("example.com")
                    .path("/u/ann"),
            )?;
            let _ = tx.content().publish(rid)?;
            Ok((account, rid))
        })
        .unwrap();

    let route = db
        .content()
        .resolve("example.com", "/u/ann")
        .unwrap()
        .unwrap();
    assert_eq!(route.entity(), rid);
    assert_eq!(route.revision(), 1);
    let entry = db.content().get(rid).unwrap().unwrap();
    assert_eq!(entry.kind(), "profile");
    assert_eq!(
        entry.field("account").and_then(Value::as_account),
        Some(account)
    );
    assert_eq!(entry.route(), Some(("example.com", "/u/ann")));

    match db
        .auth()
        .sign_in("ann@example.com", PASSWORD, SessionSpec::web())
        .unwrap()
    {
        SignIn::Success {
            account: signed,
            token,
        } => {
            assert_eq!(signed, account);
            let check = db.auth().validate(&token).unwrap();
            assert_eq!(check.session().map(|s| s.account()), Some(account));
        }
        other => panic!("expected success, got {other:?}"),
    }
}

#[test]
fn test_commit_closure_error_writes_nothing() {
    let dir = TempDir::new("abort");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password(PASSWORD).unwrap();
    let result: nex_db::Result<()> = db.commit(|tx| {
        let _ = tx.auth().create_account("bob@example.com", &password)?;
        let _ = tx.content().create(Entity::new("profile").path("/u/bob"))?;
        Err(Error::Invalid {
            field: "test",
            reason: "abort",
        })
    });
    assert!(matches!(result, Err(Error::Invalid { field: "test", .. })));
    assert!(
        db.content()
            .resolve(nex_db::DEFAULT_SITE, "/u/bob")
            .unwrap()
            .is_none()
    );
    // The identifier is still free.
    db.auth()
        .create_account("bob@example.com", &password)
        .unwrap();
}

#[test]
fn test_create_account_taken_identifier_already_exists() {
    let dir = TempDir::new("dup-id");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password(PASSWORD).unwrap();
    db.auth()
        .create_account("Ann@Example.com", &password)
        .unwrap();
    let again = db.auth().create_account("  ann@example.COM ", &password);
    assert!(matches!(
        again,
        Err(Error::AlreadyExists { what: "identifier" })
    ));
    let twice_in_one = db.commit(|tx| {
        let _ = tx.auth().create_account("cy@example.com", &password)?;
        tx.auth().create_account("cy@example.com", &password)
    });
    assert!(matches!(
        twice_in_one,
        Err(Error::AlreadyExists { what: "identifier" })
    ));
}

#[test]
fn test_create_taken_path_already_exists() {
    let dir = TempDir::new("dup-path");
    let db = Database::open(&dir.0).unwrap();
    let _ = publish(&db, Entity::new("page").path("/a")).unwrap();
    assert!(matches!(
        db.content().create(Entity::new("page").path("/a")),
        Err(Error::AlreadyExists { what: "path" })
    ));
    // A draft at a free path cannot be published once another entity
    // takes the path.
    let draft = db.content().create(Entity::new("page").path("/b")).unwrap();
    let _ = publish(&db, Entity::new("page").path("/b")).unwrap();
    assert!(matches!(
        db.content().publish(draft),
        Err(Error::AlreadyExists { what: "path" })
    ));
    // The same path on another site is free.
    let _ = publish(&db, Entity::new("page").site("other.example").path("/a")).unwrap();
}

#[test]
fn test_concurrent_creates_of_one_path_exactly_one_wins() {
    let dir = TempDir::new("race");
    let db = Arc::new(Database::open(&dir.0).unwrap());
    let handles: Vec<_> = (0..8)
        .map(|i| {
            let db = Arc::clone(&db);
            thread::spawn(move || {
                publish(
                    &db,
                    Entity::new("page")
                        .field("writer", i64::from(i))
                        .path("/race"),
                )
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let won = results.iter().filter(|r| r.is_ok()).count();
    assert_eq!(won, 1, "{results:?}");
    assert!(results.iter().all(|r| matches!(
        r,
        Ok(_) | Err(Error::AlreadyExists { what: "path" }) | Err(Error::Conflict)
    )));
}

#[test]
fn test_validate_every_outcome() {
    let dir = TempDir::new("validate");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password(PASSWORD).unwrap();
    let account = db
        .auth()
        .create_account("dee@example.com", &password)
        .unwrap();

    assert_eq!(
        db.auth().validate("nonsense").unwrap(),
        Validation::Malformed
    );
    assert_eq!(
        db.auth().validate("A".repeat(48)).unwrap(),
        Validation::Malformed
    );

    let token = db
        .auth()
        .issue_session(account, SessionSpec::web())
        .unwrap();
    assert!(matches!(
        db.auth().validate(&token).unwrap(),
        Validation::Valid(s) if s.account() == account
    ));

    let other_db_dir = TempDir::new("validate-other");
    let other = Database::open(&other_db_dir.0).unwrap();
    // A well-formed token from another database is unknown here.
    assert_eq!(other.auth().validate(&token).unwrap(), Validation::Unknown);

    assert!(db.auth().revoke(&token).unwrap());
    assert!(!db.auth().revoke(&token).unwrap());
    assert_eq!(
        db.auth().validate(&token).unwrap(),
        Validation::Revoked {
            reason: RevokeReason::Revoked
        }
    );

    let short = SessionSpec::new(Duration::from_millis(1)).unwrap();
    let token = db.auth().issue_session(account, short).unwrap();
    thread::sleep(Duration::from_millis(20));
    assert_eq!(db.auth().validate(&token).unwrap(), Validation::Expired);
}

#[test]
fn test_sign_in_wrong_password_and_unknown_identifier_fail() {
    let dir = TempDir::new("sign-in");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password(PASSWORD).unwrap();
    let _ = db
        .auth()
        .create_account("eve@example.com", &password)
        .unwrap();
    assert!(matches!(
        db.auth()
            .sign_in("eve@example.com", "wrong", SessionSpec::web())
            .unwrap(),
        SignIn::Failed
    ));
    assert!(matches!(
        db.auth()
            .sign_in("nobody@example.com", PASSWORD, SessionSpec::web())
            .unwrap(),
        SignIn::Failed
    ));
    assert!(matches!(
        db.auth().sign_in("eve@example.com", "", SessionSpec::web()),
        Err(Error::Invalid { .. })
    ));
}

#[test]
fn test_issue_session_unknown_account_is_invalid() {
    let dir = TempDir::new("no-account");
    let db = Database::open(&dir.0).unwrap();
    let account = nex_db::AccountId::from_bytes([5; 16]);
    assert!(matches!(
        db.auth().issue_session(account, SessionSpec::web()),
        Err(Error::Invalid {
            field: "account",
            ..
        })
    ));
}

#[test]
fn test_commit_with_nothing_staged_writes_nothing() {
    let dir = TempDir::new("empty");
    let db = Database::open(&dir.0).unwrap();
    let value = db.commit(|_tx| Ok(7)).unwrap();
    assert_eq!(value, 7);
}

#[test]
fn test_open_second_owner_is_locked() {
    let dir = TempDir::new("locked");
    let db = Database::open(&dir.0).unwrap();
    assert!(matches!(Database::open(&dir.0), Err(Error::Locked)));
    drop(db);
    let _again = Database::open(&dir.0).unwrap();
}

#[test]
fn test_secrets_never_in_debug_output() {
    let dir = TempDir::new("debug");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password(PASSWORD).unwrap();
    let account = db
        .auth()
        .create_account("fay@example.com", &password)
        .unwrap();
    let token = db
        .auth()
        .issue_session(account, SessionSpec::web())
        .unwrap();
    let shown = format!("{password:?} {token:?} {db:?}");
    assert!(!shown.contains(token.as_str()));
    assert!(!shown.contains("argon2"));
}

#[test]
fn test_revoke_all_ends_every_session_of_the_account_only() {
    let dir = TempDir::new("revoke-all");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password("pw").unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let bo = db
        .auth()
        .create_account("bo@example.com", &password)
        .unwrap();
    let a1 = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
    let a2 = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
    let b1 = db.auth().issue_session(bo, SessionSpec::web()).unwrap();

    assert_eq!(db.auth().revoke_all(ann).unwrap(), 2);
    for token in [&a1, &a2] {
        assert_eq!(
            db.auth().validate(token).unwrap(),
            Validation::Revoked {
                reason: RevokeReason::SignedOutEverywhere
            }
        );
    }
    assert!(matches!(
        db.auth().validate(&b1).unwrap(),
        Validation::Valid(_)
    ));
    // A session issued afterwards is valid; signing out again ends it.
    let a3 = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
    assert!(matches!(
        db.auth().validate(&a3).unwrap(),
        Validation::Valid(_)
    ));
    assert_eq!(db.auth().revoke_all(ann).unwrap(), 1);
    assert!(!matches!(
        db.auth().validate(&a3).unwrap(),
        Validation::Valid(_)
    ));
    drop(db);

    // The epochs come back with the log.
    let db = Database::open(&dir.0).unwrap();
    assert!(!matches!(
        db.auth().validate(&a1).unwrap(),
        Validation::Valid(_)
    ));
    assert!(!matches!(
        db.auth().validate(&a3).unwrap(),
        Validation::Valid(_)
    ));
    assert!(matches!(
        db.auth().validate(&b1).unwrap(),
        Validation::Valid(_)
    ));
}

#[test]
fn test_revoke_all_in_one_commit_with_a_new_session_keeps_only_the_new_one() {
    let dir = TempDir::new("revoke-all-tx");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password("pw").unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let old = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
    let new = db
        .commit(|tx| {
            let _ = tx.auth().revoke_all(ann)?;
            tx.auth().issue_session(ann, SessionSpec::web())
        })
        .unwrap();
    assert!(!matches!(
        db.auth().validate(&old).unwrap(),
        Validation::Valid(_)
    ));
    assert!(matches!(
        db.auth().validate(&new).unwrap(),
        Validation::Valid(_)
    ));
}

/// A session issued in a commit gives its id there, so a record of it
/// lands in the same commit: the id `sessions` lists, the one `validate`
/// returns, and the one `revoke_session` takes.
#[test]
fn test_a_session_issued_with_its_id_is_recorded_in_the_same_commit() {
    let dir = TempDir::new("session-id");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password("pw").unwrap();
    let (ann, token, id) = db
        .commit(|tx| {
            let ann = tx.auth().create_account("ann@example.com", &password)?;
            let (token, id) = tx.auth().issue_session_with_id(ann, SessionSpec::web())?;
            let rid = tx
                .content()
                .create(Entity::new("session").path(format!("/s/{id}")))?;
            let _ = tx.content().publish(rid)?;
            Ok((ann, token, id))
        })
        .unwrap();
    let Validation::Valid(session) = db.auth().validate(&token).unwrap() else {
        panic!("valid");
    };
    assert_eq!(session.id(), id);
    assert_eq!(session.account(), ann);
    let listed: Vec<_> = db
        .auth()
        .sessions(ann)
        .unwrap()
        .iter()
        .map(nex_db::SessionInfo::id)
        .collect();
    assert_eq!(listed, [id]);
    assert!(
        db.content()
            .resolve(nex_db::DEFAULT_SITE, &format!("/s/{id}"))
            .unwrap()
            .is_some()
    );
    // Two in one commit get two ids; an id is never the token.
    let (a, b) = db
        .commit(|tx| {
            let a = tx.auth().issue_session_with_id(ann, SessionSpec::web())?;
            let b = tx.auth().issue_session_with_id(ann, SessionSpec::web())?;
            Ok((a, b))
        })
        .unwrap();
    assert_ne!(a.1, b.1);
    assert!(!a.0.as_str().contains(&a.1.to_string()));
    assert!(db.auth().revoke_session(ann, id).unwrap());
    assert!(!matches!(
        db.auth().validate(&token).unwrap(),
        Validation::Valid(_)
    ));
    // A refused issue gives nothing and the commit lands nothing.
    db.auth()
        .set_standing(ann, Standing::Banned { reason: 1 }, None)
        .unwrap();
    assert!(matches!(
        db.commit(|tx| tx.auth().issue_session_with_id(ann, SessionSpec::web())),
        Err(Error::Invalid { .. })
    ));
    assert!(db.auth().sessions(ann).unwrap().is_empty());
}

#[test]
fn test_rotate_replaces_the_token_and_keeps_the_expiry() {
    let dir = TempDir::new("rotate");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password("pw").unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let old = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
    let Validation::Valid(before) = db.auth().validate(&old).unwrap() else {
        panic!("valid");
    };
    let new = db.auth().rotate(&old).unwrap();
    assert_eq!(
        db.auth().validate(&old).unwrap(),
        Validation::Revoked {
            reason: RevokeReason::Rotated
        }
    );
    let Validation::Valid(after) = db.auth().validate(&new).unwrap() else {
        panic!("valid");
    };
    assert_eq!(
        (after.account(), after.expires_at()),
        (ann, before.expires_at())
    );
    assert!(matches!(db.auth().rotate(&old), Err(Error::Invalid { .. })));
    assert!(matches!(
        db.auth().rotate("not a token"),
        Err(Error::Invalid { .. })
    ));
}

#[derive(Clone, Default)]
struct Events(Arc<Mutex<Vec<SecurityEvent>>>);

impl Observer for Events {
    fn on_security_event(&self, event: &SecurityEvent) {
        self.0.lock().unwrap().push(*event);
    }
}

/// A rotation and a sign-out everywhere in one transaction end the
/// session there: the tokens its rotations replaced go but the last two, as
/// at any other end, rather than holding an entry each for up to a day.
/// It keeps as many entries as the same session rotated and signed out in
/// two commits (where the third is the new token's tombstone): the token
/// rotated out and the two before it answer as rotated, the older ones as
/// unknown, as for any session that ended, and none is taken for reuse.
#[test]
fn test_a_rotation_signed_out_in_the_same_commit_trims_its_chain() {
    let dir = TempDir::new("rotate-signed-out");
    let events = Events::default();
    let db = Database::builder(&dir.0)
        .observer(events.clone())
        .open()
        .unwrap();
    let password = db.auth().hash_password(PASSWORD).unwrap();
    let rotated = Validation::Revoked {
        reason: RevokeReason::Rotated,
    };
    // Ten rotations, then one more and a sign-out everywhere: in one
    // commit, or in two. Returns every token, the last one rotated out.
    let run = |who: &str, one_commit: bool| {
        let account = db.auth().create_account(who, &password).unwrap();
        let mut tokens = vec![
            db.auth()
                .issue_session(account, SessionSpec::web())
                .unwrap(),
        ];
        let base = db.memory().sessions();
        for _ in 0..10 {
            let next = db.auth().rotate(tokens.last().unwrap()).unwrap();
            tokens.push(next);
        }
        assert_eq!(db.memory().sessions(), base + 10);
        if one_commit {
            db.commit(|tx| {
                let _ = tx.auth().rotate(tokens.last().unwrap())?;
                let _ = tx.auth().revoke_all(account)?;
                Ok(())
            })
            .unwrap();
        } else {
            let _ = db.auth().rotate(tokens.last().unwrap()).unwrap();
            let _ = db.auth().revoke_all(account).unwrap();
        }
        (base, tokens)
    };
    let (base, ann) = run("ann@example.com", true);
    // The token rotated out and the two before it, as tombstones; the
    // live session is gone.
    assert_eq!(db.memory().sessions(), base + 2);
    let (base, bob) = run("bob@example.com", false);
    assert_eq!(db.memory().sessions(), base + 2);
    // Kept: ann's last three; bob's last two and the new token.
    for (n, (a, b)) in ann.iter().zip(&bob).enumerate() {
        let answer = |kept| if kept { rotated } else { Validation::Unknown };
        let last = ann.len() - 1;
        assert_eq!(
            db.auth().validate(a).unwrap(),
            answer(n + 2 >= last),
            "ann {n}"
        );
        assert_eq!(
            db.auth().validate(b).unwrap(),
            answer(n + 1 >= last),
            "bob {n}"
        );
    }
    assert!(
        !events
            .0
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, SecurityEvent::RotatedTokenReused { .. }))
    );
}

/// A session rotated on every request (as after each device proof) holds
/// itself and the tokens it replaced in the last hour, at most 64: the
/// sixty-fifth rotation within the hour waits, also after a reopen; a
/// replaced token presented after its successor was used revokes the
/// session.
#[test]
fn test_rotations_keep_a_constant_entry_count_and_catch_reuse() {
    let dir = TempDir::new("rotations");
    let events = Events::default();
    let open = || {
        Database::builder(&dir.0)
            .observer(events.clone())
            .open()
            .unwrap()
    };
    let busy = |db: &Database, token: &nex_db::Token| {
        matches!(
            db.auth().rotate(token),
            Err(nex_db::Error::Busy {
                what: "session rotation"
            })
        )
    };
    let db = open();
    let password = db.auth().hash_password("pw").unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let mut tokens = vec![db.auth().issue_session(ann, SessionSpec::web()).unwrap()];
    let base = db.memory().sessions();
    for n in 0..64 {
        let next = db.auth().rotate(tokens.last().unwrap()).unwrap();
        tokens.push(next);
        assert!(db.memory().sessions() <= base + 64, "after {n} rotations");
    }
    assert!(busy(&db, tokens.last().unwrap()));
    assert_eq!(db.memory().sessions(), base + 64);
    drop(db);

    // The links of rotations a checkpoint holds are not saved, so after a
    // reopen the tokens replaced before the close stay until their day is
    // out, refused but no longer linked, and the next rotations count
    // afresh: at most 64 more per session per restart.
    let db = open();
    assert!(db.memory().sessions() <= base + 64);
    for _ in 0..64 {
        let next = db.auth().rotate(tokens.last().unwrap()).unwrap();
        tokens.push(next);
        assert!(db.memory().sessions() <= base + 128);
    }
    assert!(busy(&db, tokens.last().unwrap()));
    assert!(db.memory().sessions() <= base + 128);

    let n = tokens.len();
    let current = &tokens[n - 1];
    let rotated = Validation::Revoked {
        reason: RevokeReason::Rotated,
    };
    // The token replaced last, a moment after its rotation: a request in
    // flight. Refused, and the session stays.
    assert_eq!(db.auth().validate(&tokens[n - 2]).unwrap(), rotated);
    assert!(matches!(
        db.auth().validate(current).unwrap(),
        Validation::Valid(_)
    ));
    // The one before the last: its successor was presented to rotate, so
    // someone else holds it. Refused, and the session ends.
    assert_eq!(db.auth().validate(&tokens[n - 3]).unwrap(), rotated);
    assert_eq!(
        db.auth().validate(current).unwrap(),
        Validation::Revoked {
            reason: RevokeReason::Revoked
        }
    );
    assert!(
        events
            .0
            .lock()
            .unwrap()
            .contains(&SecurityEvent::RotatedTokenReused { account: ann })
    );
    // Presented again, nothing more to revoke.
    assert_eq!(db.auth().validate(&tokens[n - 3]).unwrap(), rotated);
    drop(db);
    let db = open();
    assert_eq!(
        db.auth().validate(current).unwrap(),
        Validation::Revoked {
            reason: RevokeReason::Revoked
        }
    );
}

/// A session that ends keeps only the last two tokens its rotations
/// replaced: older ones read as never issued at once, not a day later. The
/// same after a reopen, and after a replay of the log (a first backup copies
/// the session checkpoint from before the rotations, and the log after it).
#[test]
fn test_an_ended_session_keeps_its_last_two_replaced_tokens() {
    let dir = TempDir::new("ended-chain");
    let events = Events::default();
    let open = |path: &std::path::Path| {
        Database::builder(path)
            .observer(events.clone())
            .open()
            .unwrap()
    };
    let db = open(&dir.0);
    let password = db.auth().hash_password("pw").unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let base = db.memory().sessions();
    let rotated_ten_times = |db: &Database| {
        let mut tokens = vec![db.auth().issue_session(ann, SessionSpec::web()).unwrap()];
        for _ in 0..10 {
            let next = db.auth().rotate(tokens.last().unwrap()).unwrap();
            tokens.push(next);
        }
        tokens
    };
    // One session revoked, one ended by a sign-out everywhere.
    let first = rotated_ten_times(&db);
    assert_eq!(db.memory().sessions(), base + 11);
    assert!(db.auth().revoke(&first[10]).unwrap());
    assert_eq!(db.memory().sessions(), base + 3);
    let second = rotated_ten_times(&db);
    assert_eq!(db.auth().revoke_all(ann).unwrap(), 1);
    assert_eq!(db.memory().sessions(), base + 6);
    let backup = dir.0.with_extension("backup");
    let _ = db.backup(&backup).unwrap();
    drop(db);

    let rotated = Validation::Revoked {
        reason: RevokeReason::Rotated,
    };
    let check = |db: &Database| {
        assert_eq!(db.memory().sessions(), base + 6);
        for tokens in [&first, &second] {
            for old in &tokens[..8] {
                assert_eq!(db.auth().validate(old).unwrap(), Validation::Unknown);
            }
            for kept in &tokens[8..10] {
                assert_eq!(db.auth().validate(kept).unwrap(), rotated);
            }
            assert!(matches!(
                db.auth().validate(&tokens[10]).unwrap(),
                Validation::Revoked { .. }
            ));
        }
    };
    // Reopened: from the session checkpoint the close wrote.
    let db = open(&dir.0);
    check(&db);
    drop(db);
    // Restored: the log replayed over the older checkpoint.
    let restored = dir.0.with_extension("restored");
    let _ = nex_db::restore(&backup, &restored, nex_db::RestorePoint::Latest).unwrap();
    let db = open(&restored);
    check(&db);
    drop(db);
    let _ = std::fs::remove_dir_all(&backup);
    let _ = std::fs::remove_dir_all(&restored);
    // No session was left to revoke for any token presented.
    assert!(
        !events
            .0
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, SecurityEvent::RotatedTokenReused { .. }))
    );
}

#[test]
fn test_ban_ends_sessions_and_blocks_sign_in_for_any_password() {
    let dir = TempDir::new("ban");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password("right pw").unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let token = db.auth().issue_session(ann, SessionSpec::web()).unwrap();

    db.auth()
        .set_standing(ann, Standing::Banned { reason: 3 }, None)
        .unwrap();
    assert!(!matches!(
        db.auth().validate(&token).unwrap(),
        Validation::Valid(_)
    ));
    assert_eq!(
        db.auth().standing(ann).unwrap(),
        Some(Standing::Banned { reason: 3 })
    );
    // While banned no password is checked, and every one answers as a
    // wrong one, so the answer never confirms a guess nor tells the ban.
    assert!(matches!(
        db.auth()
            .sign_in("ann@example.com", "right pw", SessionSpec::web())
            .unwrap(),
        SignIn::Failed
    ));
    assert_eq!(
        db.auth()
            .verify_password("ann@example.com", "wrong")
            .unwrap(),
        PasswordCheck::Failed
    );
    drop(db);

    // The standing survives a reopen; lifting it lets the account in.
    let db = Database::open(&dir.0).unwrap();
    assert_eq!(
        db.auth().standing(ann).unwrap(),
        Some(Standing::Banned { reason: 3 })
    );
    db.auth().set_standing(ann, Standing::Active, None).unwrap();
    assert_eq!(
        db.auth()
            .verify_password("ann@example.com", "right pw")
            .unwrap(),
        PasswordCheck::Verified(ann)
    );
    assert_eq!(
        db.auth()
            .standing(nex_db::AccountId::from_bytes([9; 16]))
            .unwrap(),
        None
    );
}

#[test]
fn test_ten_failures_lock_sign_in_out_for_any_password() {
    let dir = TempDir::new("lockout");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password("right pw").unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let token = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
    for _ in 0..10 {
        assert_eq!(
            db.auth()
                .verify_password("ann@example.com", "wrong")
                .unwrap(),
            PasswordCheck::Failed
        );
    }
    // Locked out: every password answers the same (the right one learns
    // nothing more than a guess), and no password is checked.
    for guess in ["wrong", "right pw", "another guess"] {
        assert!(matches!(
            db.auth().verify_password("ann@example.com", guess).unwrap(),
            PasswordCheck::LockedOut { until: Some(_) }
        ));
    }
    // A lock-out by failures blocks new sign-ins only: someone who never had
    // the password cannot sign the owner out of their devices, and the
    // account's standing is unchanged.
    assert!(matches!(
        db.auth().validate(&token).unwrap(),
        Validation::Valid(_)
    ));
    assert_eq!(db.auth().standing(ann).unwrap(), Some(Standing::Active));

    // An identifier that names no account locks out after the same failures
    // and answers the same: the lock-out does not tell which accounts exist.
    for _ in 0..10 {
        assert_eq!(
            db.auth()
                .verify_password("nobody@example.com", "wrong")
                .unwrap(),
            PasswordCheck::Failed
        );
    }
    assert!(matches!(
        db.auth()
            .verify_password("nobody@example.com", "wrong")
            .unwrap(),
        PasswordCheck::LockedOut { until: Some(_) }
    ));
}

#[test]
fn test_suspension_that_ran_out_reads_as_active() {
    let dir = TempDir::new("suspension");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password("right pw").unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let past = std::time::SystemTime::now() - Duration::from_secs(60);
    db.auth()
        .set_standing(
            ann,
            Standing::Suspended {
                until: Some(past),
                reason: 1,
            },
            None,
        )
        .unwrap();
    assert_eq!(db.auth().standing(ann).unwrap(), Some(Standing::Active));
    assert!(matches!(
        db.auth()
            .sign_in("ann@example.com", "right pw", SessionSpec::web())
            .unwrap(),
        SignIn::Success { .. }
    ));
}

#[test]
fn test_read_sees_one_snapshot_while_others_commit() {
    let dir = TempDir::new("read-snapshot");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password("pw").unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let first = publish(&db, Entity::new("page").path("/first")).unwrap();

    let (late, seen) = db
        .read(|r| {
            assert_eq!(r.auth().standing(ann)?, Some(Standing::Active));
            // Another thread commits while the snapshot runs.
            let late = std::thread::scope(|s| {
                s.spawn(|| {
                    db.auth()
                        .set_standing(ann, Standing::Banned { reason: 1 }, None)
                        .unwrap();
                    publish(&db, Entity::new("page").path("/late")).unwrap()
                })
                .join()
                .unwrap()
            });
            let seen = (
                r.auth().standing(ann)?,
                r.content().get(first)?.is_some(),
                r.content().get(late)?.is_some(),
                r.content()
                    .resolve(nex_db::DEFAULT_SITE, "/late")?
                    .is_some(),
            );
            Ok((late, seen))
        })
        .unwrap();
    assert_eq!(seen, (Some(Standing::Active), true, false, false));

    // A new snapshot sees the commits.
    let now = db
        .read(|r| {
            Ok((
                r.auth().standing(ann)?,
                r.content().get(late)?.is_some(),
                r.content()
                    .resolve(nex_db::DEFAULT_SITE, "/late")?
                    .is_some(),
            ))
        })
        .unwrap();
    assert_eq!(now, (Some(Standing::Banned { reason: 1 }), true, true));
}

#[test]
fn test_session_carries_payload_recheck_and_idle_limit() {
    let dir = TempDir::new("session-spec");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password("pw").unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let spec = SessionSpec::web()
        .recheck_after(Duration::from_secs(300))
        .payload(b"perm=editor")
        .unwrap();
    let token = db.auth().issue_session(ann, spec).unwrap();
    let Validation::Valid(session) = db.auth().validate(&token).unwrap() else {
        panic!("valid");
    };
    assert_eq!(session.payload(), b"perm=editor");
    assert!(session.recheck_at().is_some());
    assert_eq!(session.idle_limit(), None);

    // Rotation keeps the payload.
    let rotated = db.auth().rotate(&token).unwrap();
    let Validation::Valid(after) = db.auth().validate(&rotated).unwrap() else {
        panic!("valid");
    };
    assert_eq!(after.payload(), b"perm=editor");

    // An idle limit ends a session left unused.
    // A loaded machine can take longer than the limit to sync the issuing
    // commit, or step its clock (seen in WSL), so a session the first read
    // finds idle already is issued again, a few times at most.
    let limit = Duration::from_secs(2);
    let mut first = Validation::Unknown;
    let mut idle = None;
    for _ in 0..3 {
        let token = db
            .auth()
            .issue_session(ann, SessionSpec::web().idle(limit))
            .unwrap();
        first = db.auth().validate(&token).unwrap();
        if matches!(first, Validation::Valid(_)) {
            idle = Some(token);
            break;
        }
    }
    let idle = idle.unwrap_or_else(|| panic!("never valid at first: {first:?}"));
    // The clock can also step back mid-wait, so a few waits are allowed;
    // each valid read counts as a use and starts the idle time again, so
    // only a limit that never ends a session fails here.
    let mut outcome = Validation::Unknown;
    for _ in 0..5 {
        thread::sleep(limit + Duration::from_millis(300));
        outcome = db.auth().validate(&idle).unwrap();
        if outcome == Validation::Expired {
            break;
        }
    }
    assert_eq!(outcome, Validation::Expired);
    assert!(SessionSpec::web().payload(&[0; 257]).is_err());
}

#[test]
fn test_max_sessions_refuses_past_the_limit_and_survives_reopen() {
    let dir = TempDir::new("max-sessions");
    let open = || Database::builder(&dir.0).max_sessions(3).open().unwrap();
    let db = open();
    let password = db.auth().hash_password(PASSWORD).unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let tokens: Vec<_> = (0..3)
        .map(|_| db.auth().issue_session(ann, SessionSpec::web()).unwrap())
        .collect();
    let err = db
        .auth()
        .issue_session(ann, SessionSpec::web())
        .unwrap_err();
    assert!(matches!(err, Error::Busy { .. }), "{err:?}");
    // A revocation keeps its slot until the session would have expired.
    assert!(db.auth().revoke(&tokens[0]).unwrap());
    assert!(db.auth().issue_session(ann, SessionSpec::web()).is_err());
    drop(db);

    let db = open();
    assert!(matches!(
        db.auth().validate(&tokens[0]).unwrap(),
        Validation::Revoked { .. }
    ));
    for token in &tokens[1..] {
        assert!(matches!(
            db.auth().validate(token).unwrap(),
            Validation::Valid(_)
        ));
    }
    assert!(db.auth().issue_session(ann, SessionSpec::web()).is_err());
}

#[test]
fn test_many_sessions_across_table_levels_validate_after_reopen() {
    let dir = TempDir::new("many-sessions");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password(PASSWORD).unwrap();
    // Twenty accounts of 1,000 sessions each (an account's most): more than
    // the table's first levels hold, so it grows.
    let accounts: Vec<_> = (0..20)
        .map(|i| {
            db.auth()
                .create_account(&format!("user{i}@example.com"), &password)
                .unwrap()
        })
        .collect();
    let tokens: Vec<_> = accounts
        .iter()
        .flat_map(|&account| {
            db.commit(|tx| {
                (0..1_000)
                    .map(|_| tx.auth().issue_session(account, SessionSpec::web()))
                    .collect::<nex_db::Result<Vec<_>>>()
            })
            .unwrap()
        })
        .collect();
    for token in tokens.iter().step_by(97) {
        assert!(db.auth().revoke(token).unwrap());
    }
    let check = |db: &Database| {
        for (i, token) in tokens.iter().enumerate() {
            let outcome = db.auth().validate(token).unwrap();
            if i % 97 == 0 {
                assert!(matches!(outcome, Validation::Revoked { .. }), "{i}");
            } else {
                assert!(matches!(outcome, Validation::Valid(_)), "{i}");
            }
        }
    };
    check(&db);
    let ended: u64 = accounts
        .iter()
        .map(|&account| u64::from(db.auth().revoke_all(account).unwrap()))
        .sum();
    assert_eq!(ended, 20_000 - 207);
    drop(db);
    let db = Database::open(&dir.0).unwrap();
    for token in &tokens {
        assert!(matches!(
            db.auth().validate(token).unwrap(),
            Validation::Revoked { .. }
        ));
    }
}

#[test]
fn test_account_roles_and_allowed_follow_the_policy() {
    use nex_db::Role;
    let dir = TempDir::new("roles");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password(PASSWORD).unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let member = db
        .auth()
        .define_role(Role::new("member").permission("post.read"))
        .unwrap();
    let editor = db
        .auth()
        .define_role(
            Role::new("editor")
                .permission("post.publish")
                .inherits(member),
        )
        .unwrap();
    assert!(matches!(
        db.auth().define_role(Role::new("member")),
        Err(Error::AlreadyExists { what: "role" })
    ));
    assert_eq!(db.auth().role_named("editor"), Some(editor));
    assert_eq!(db.auth().role(editor).unwrap().name(), "editor");

    assert!(!db.auth().allowed(ann, "post.read").unwrap());
    db.auth().assign_roles(ann, &[editor, editor]).unwrap();
    assert!(db.auth().allowed(ann, "post.read").unwrap());
    assert!(db.auth().allowed(ann, "post.publish").unwrap());
    assert!(!db.auth().allowed(ann, "user.manage").unwrap());
    let account = db.auth().account(ann).unwrap().unwrap();
    assert_eq!(account.id(), ann);
    assert_eq!(account.roles(), [editor]);
    assert_eq!(account.standing(), Standing::Active);
    assert!(
        db.auth()
            .assign_roles(ann, &[nex_db::RoleId::from_u32(99)])
            .is_err()
    );
    drop(db);

    // Roles, the policy, and assignments survive a reopen.
    let db = Database::open(&dir.0).unwrap();
    assert_eq!(db.auth().role_named("member"), Some(member));
    assert_eq!(db.auth().roles(ann).unwrap(), [editor]);
    assert!(db.auth().allowed(ann, "post.read").unwrap());
    assert!(
        db.auth()
            .account(nex_db::AccountId::from_bytes([9; 16]))
            .unwrap()
            .is_none()
    );
}

#[test]
fn test_an_account_takes_roles_and_standing_in_the_commit_that_creates_it() {
    use nex_db::{Role, RoleId};
    let dir = TempDir::new("create-with-roles");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password(PASSWORD).unwrap();
    let member = db
        .auth()
        .define_role(Role::new("member").permission("post.read"))
        .unwrap();
    let editor = db
        .auth()
        .define_role(Role::new("editor").permission("post.publish"))
        .unwrap();
    fn taken(db: &Database, password: &nex_db::HashedPassword, identifier: &str) -> bool {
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
    let profile = |account, path: &str| {
        Entity::new("profile")
            .field("account", account)
            .site("example.com")
            .path(path)
    };

    // An account, its roles, its standing, and a profile: one commit. The
    // last assignment wins, as it does across commits.
    let (ann, token) = db
        .commit(|tx| {
            let ann = tx.auth().create_account("ann@example.com", &password)?;
            tx.auth().assign_roles(ann, &[editor])?;
            tx.auth().assign_roles(ann, &[member, member])?;
            tx.auth()
                .set_standing(ann, Standing::PendingVerification, None)?;
            let _ = tx.content().put(profile(ann, "/u/ann"))?;
            let token = tx.auth().issue_session(ann, SessionSpec::web())?;
            Ok((ann, token))
        })
        .unwrap();
    let check_ann = |db: &Database| {
        let account = db.auth().account(ann).unwrap().unwrap();
        assert_eq!(account.roles(), [member]);
        assert_eq!(account.standing(), Standing::PendingVerification);
        assert!(db.auth().allowed(ann, "post.read").unwrap());
        assert!(!db.auth().allowed(ann, "post.publish").unwrap());
        assert!(matches!(
            db.auth().validate(token.as_str()).unwrap(),
            Validation::Valid(s) if s.account() == ann
        ));
        assert!(
            db.content()
                .resolve("example.com", "/u/ann")
                .unwrap()
                .is_some()
        );
    };
    check_ann(&db);
    // A role nobody defined refuses the commit: no account, no profile.
    let refused = db.commit(|tx| {
        let bo = tx.auth().create_account("bo@example.com", &password)?;
        let _ = tx.content().put(profile(bo, "/u/bo"))?;
        tx.auth().assign_roles(bo, &[RoleId::from_u32(99)])
    });
    assert!(matches!(refused, Err(Error::Invalid { field: "role", .. })));
    assert!(!taken(&db, &password, "bo@example.com"));
    assert!(
        db.content()
            .resolve("example.com", "/u/bo")
            .unwrap()
            .is_none()
    );
    // So does a standing that does not let the account sign in, once a
    // session is asked for it.
    let refused = db.commit(|tx| {
        let cy = tx.auth().create_account("cy@example.com", &password)?;
        tx.auth()
            .set_standing(cy, Standing::Banned { reason: 7 }, None)?;
        tx.auth().issue_session(cy, SessionSpec::web())
    });
    assert!(matches!(
        refused,
        Err(Error::Invalid {
            reason: "may not sign in",
            ..
        })
    ));
    assert!(!taken(&db, &password, "cy@example.com"));
    // A refused change the closure goes past leaves the staged account as
    // it was: here, with its first roles.
    let dee = db
        .commit(|tx| {
            let dee = tx.auth().create_account("dee@example.com", &password)?;
            tx.auth().assign_roles(dee, &[editor])?;
            let too_many: Vec<RoleId> = (0..17).map(RoleId::from_u32).collect();
            assert!(tx.auth().assign_roles(dee, &too_many).is_err());
            Ok(dee)
        })
        .unwrap();
    assert_eq!(db.auth().roles(dee).unwrap(), [editor]);
    assert_eq!(db.auth().standing(dee).unwrap(), Some(Standing::Active));
    // A standing that takes access away drops the sessions issued for the
    // account earlier in its creating commit.
    let (eve, early) = db
        .commit(|tx| {
            let eve = tx.auth().create_account("eve@example.com", &password)?;
            let early = tx.auth().issue_session(eve, SessionSpec::web())?;
            tx.auth().set_standing(
                eve,
                Standing::Suspended {
                    until: None,
                    reason: 3,
                },
                None,
            )?;
            Ok((eve, early))
        })
        .unwrap();
    assert!(!matches!(
        db.auth().validate(early.as_str()).unwrap(),
        Validation::Valid(_)
    ));
    assert!(matches!(
        db.auth().standing(eve).unwrap(),
        Some(Standing::Suspended {
            until: None,
            reason: 3
        })
    ));
    assert!(db.auth().sessions(eve).unwrap().is_empty());
    drop(db);

    // All of it is in the log and the stores: the same after a reopen.
    let db = Database::open(&dir.0).unwrap();
    check_ann(&db);
    assert_eq!(db.auth().roles(dee).unwrap(), [editor]);
    assert!(matches!(
        db.auth().standing(eve).unwrap(),
        Some(Standing::Suspended {
            until: None,
            reason: 3
        })
    ));
    assert!(!matches!(
        db.auth().validate(early.as_str()).unwrap(),
        Validation::Valid(_)
    ));
    assert!(!taken(&db, &password, "bo@example.com"));
    assert!(!taken(&db, &password, "cy@example.com"));
}

#[test]
fn test_identifiers_can_be_added_and_removed_but_not_the_last() {
    let dir = TempDir::new("identifiers");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password(PASSWORD).unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let bob = db
        .auth()
        .create_account("bob@example.com", &password)
        .unwrap();
    db.auth()
        .add_identifier(ann, "Ann.Work@Example.com")
        .unwrap();
    assert!(matches!(
        db.auth().add_identifier(bob, "ann.work@example.com"),
        Err(Error::AlreadyExists { what: "identifier" })
    ));
    let signed_in = |id: &str| {
        matches!(
            db.auth().verify_password(id, PASSWORD).unwrap(),
            PasswordCheck::Verified(a) if a == ann
        )
    };
    assert!(signed_in("ann.work@example.com"));
    assert!(signed_in("ann@example.com"));

    assert!(!db.auth().remove_identifier(ann, "bob@example.com").unwrap());
    assert!(db.auth().remove_identifier(ann, "ann@example.com").unwrap());
    assert!(!signed_in("ann@example.com"));
    assert!(signed_in("ann.work@example.com"));
    assert!(
        db.auth()
            .remove_identifier(ann, "ann.work@example.com")
            .is_err()
    );
    // The freed identifier can go to another account.
    db.auth().add_identifier(bob, "ann@example.com").unwrap();
    drop(db);

    let db = Database::open(&dir.0).unwrap();
    assert!(matches!(
        db.auth().verify_password("ann@example.com", PASSWORD).unwrap(),
        PasswordCheck::Verified(a) if a == bob
    ));
    assert!(matches!(
        db.auth().verify_password("ann.work@example.com", PASSWORD).unwrap(),
        PasswordCheck::Verified(a) if a == ann
    ));
}

#[test]
fn test_set_password_ends_sessions_and_changes_the_password() {
    let dir = TempDir::new("set-password");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password(PASSWORD).unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let old = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
    let new_password = db.auth().hash_password("a new long password").unwrap();
    let kept = db
        .commit(|tx| {
            tx.auth().set_password(ann, &new_password)?;
            tx.auth().issue_session(ann, SessionSpec::web())
        })
        .unwrap();
    assert!(matches!(
        db.auth().validate(&old).unwrap(),
        Validation::Revoked { .. }
    ));
    assert!(matches!(
        db.auth().validate(&kept).unwrap(),
        Validation::Valid(_)
    ));
    assert_eq!(
        db.auth()
            .verify_password("ann@example.com", PASSWORD)
            .unwrap(),
        PasswordCheck::Failed
    );
    assert!(matches!(
        db.auth()
            .verify_password("ann@example.com", "a new long password")
            .unwrap(),
        PasswordCheck::Verified(_)
    ));
}

#[test]
fn test_single_use_tokens_redeem_once_for_their_purpose_only() {
    use nex_db::Purpose;
    let dir = TempDir::new("single-use");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password(PASSWORD).unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let day = Duration::from_secs(86_400);
    let link = db
        .auth()
        .single_use_token(Purpose::VerifyEmail, ann, day)
        .unwrap();
    // Not a session.
    assert_eq!(db.auth().validate(&link).unwrap(), Validation::Unknown);
    // Not for another purpose.
    assert_eq!(
        db.auth().redeem(&link, Purpose::ResetPassword).unwrap(),
        None
    );
    assert_eq!(
        db.auth().redeem(&link, Purpose::VerifyEmail).unwrap(),
        Some(ann)
    );
    assert_eq!(db.auth().redeem(&link, Purpose::VerifyEmail).unwrap(), None);
    assert_eq!(
        db.auth()
            .redeem("not a token", Purpose::VerifyEmail)
            .unwrap(),
        None
    );
    // A session token does not redeem.
    let session = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
    assert_eq!(
        db.auth().redeem(&session, Purpose::VerifyEmail).unwrap(),
        None
    );

    // A reset by address: a token for a known one, `None` for an unknown
    // one, and the unknown one's decoy never redeems.
    let reset = db
        .auth()
        .single_use_token_for("ANN@example.com", Purpose::ResetPassword, day)
        .unwrap()
        .unwrap();
    assert!(
        db.auth()
            .single_use_token_for("nobody@example.com", Purpose::ResetPassword, day)
            .unwrap()
            .is_none()
    );
    assert!(
        db.auth()
            .single_use_token(Purpose::Custom(7), ann, Duration::from_secs(31 * 86_400))
            .is_err()
    );

    // Concurrent redeems: exactly one wins.
    let db = Arc::new(db);
    let winners: Vec<_> = (0..8)
        .map(|_| {
            let db = Arc::clone(&db);
            let reset = reset.as_str().to_owned();
            thread::spawn(move || db.auth().redeem(&reset, Purpose::ResetPassword))
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect();
    let won = winners.iter().filter(|r| matches!(r, Ok(Some(_)))).count();
    assert_eq!(won, 1, "{winners:?}");
    assert!(
        winners
            .iter()
            .all(|r| matches!(r, Ok(_) | Err(Error::Conflict)))
    );
}

#[test]
fn test_sessions_list_and_sign_out_one_device() {
    use nex_db::Purpose;
    let dir = TempDir::new("session-list");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password(PASSWORD).unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let bob = db
        .auth()
        .create_account("bob@example.com", &password)
        .unwrap();
    let phone = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
    let laptop = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
    let _bobs = db.auth().issue_session(bob, SessionSpec::web()).unwrap();
    // A single-use token is not a session.
    let _link = db
        .auth()
        .single_use_token(Purpose::VerifyEmail, ann, Duration::from_secs(60))
        .unwrap();
    let list = db.auth().sessions(ann).unwrap();
    assert_eq!(list.len(), 2);
    assert_ne!(list[0].id(), list[1].id());
    // Ids have a text form that round-trips, and say nothing of the token.
    let id = list[0].id();
    assert_eq!(id.to_string().parse::<nex_db::SessionId>().unwrap(), id);
    assert!(!phone.as_str().contains(&id.to_string()));
    assert!("xyz".parse::<nex_db::SessionId>().is_err());

    // Another account cannot end it.
    assert!(!db.auth().revoke_session(bob, id).unwrap());
    assert!(db.auth().revoke_session(ann, id).unwrap());
    assert!(!db.auth().revoke_session(ann, id).unwrap());
    let left = db.auth().sessions(ann).unwrap();
    assert_eq!(left.len(), 1);
    let revoked = [&phone, &laptop]
        .iter()
        .filter(|t| {
            matches!(
                db.auth().validate(t.as_str()).unwrap(),
                Validation::Revoked { .. }
            )
        })
        .count();
    assert_eq!(revoked, 1);
    // Signing out everywhere empties the list.
    assert_eq!(db.auth().revoke_all(ann).unwrap(), 1);
    assert!(db.auth().sessions(ann).unwrap().is_empty());
    assert_eq!(db.auth().sessions(bob).unwrap().len(), 1);
}

fn displaced(db: &Database, token: &nex_db::Token) -> bool {
    db.auth().validate(token).unwrap()
        == Validation::Revoked {
            reason: RevokeReason::Displaced,
        }
}

fn valid(db: &Database, token: &nex_db::Token) -> bool {
    matches!(db.auth().validate(token).unwrap(), Validation::Valid(_))
}

/// A session issued with a limit per account revokes the account's oldest
/// sessions beyond it, in the same commit; other accounts keep theirs.
#[test]
fn test_max_per_account_revokes_the_oldest_sessions() {
    let dir = TempDir::new("per-account");
    let open = || {
        Database::builder(&dir.0)
            .checkpoint_every(1)
            .open()
            .unwrap()
    };
    let db = open();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let bo = db.auth().sign_up("bo@example.com", PASSWORD).unwrap();
    let old: Vec<_> = (0..3)
        .map(|_| db.auth().issue_session(ann, SessionSpec::web()).unwrap())
        .collect();
    let bos = db.auth().issue_session(bo, SessionSpec::web()).unwrap();
    // One revoked by hand does not count.
    assert!(db.auth().revoke(&old[2]).unwrap());
    let capped = SessionSpec::web().max_per_account(2);
    let new = db.auth().issue_session(ann, capped).unwrap();
    assert!(displaced(&db, &old[0]));
    assert!(valid(&db, &old[1]));
    assert!(valid(&db, &new));
    assert!(valid(&db, &bos));
    assert_eq!(db.auth().sessions(ann).unwrap().len(), 2);
    // Sign-in takes the spec too.
    let SignIn::Success {
        token: signed_in, ..
    } = db
        .auth()
        .sign_in("ann@example.com", PASSWORD, capped)
        .unwrap()
    else {
        panic!("sign-in failed");
    };
    assert!(displaced(&db, &old[1]));
    assert!(valid(&db, &new));
    assert!(valid(&db, &signed_in));
    // No limit of its own: nothing is revoked.
    let free = db
        .auth()
        .issue_session(ann, SessionSpec::web().max_per_account(0))
        .unwrap();
    assert_eq!(db.auth().sessions(ann).unwrap().len(), 3);
    // Replay of the log and the checkpoint both keep the reason.
    drop(db);
    let db = open();
    assert!(displaced(&db, &old[0]));
    assert!(displaced(&db, &old[1]));
    for token in [&new, &signed_in, &free, &bos] {
        assert!(valid(&db, token));
    }
    let only = db
        .auth()
        .issue_session(ann, SessionSpec::web().max_per_account(1))
        .unwrap();
    for token in [&new, &signed_in, &free] {
        assert!(displaced(&db, token));
    }
    assert!(valid(&db, &only));
}

/// Sessions issued earlier in the same commit count, and the oldest of
/// them beyond the limit is never issued.
#[test]
fn test_max_per_account_counts_sessions_of_the_same_commit() {
    let dir = TempDir::new("per-account-tx");
    let db = Database::open(&dir.0).unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let held = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
    let capped = SessionSpec::web().max_per_account(2);
    let tokens = db
        .commit(|tx| {
            let a = tx.auth().issue_session(ann, capped)?;
            let b = tx.auth().issue_session(ann, capped)?;
            let c = tx.auth().issue_session(ann, capped)?;
            Ok([a, b, c])
        })
        .unwrap();
    assert!(displaced(&db, &held));
    assert_eq!(db.auth().validate(&tokens[0]).unwrap(), Validation::Unknown);
    assert!(valid(&db, &tokens[1]));
    assert!(valid(&db, &tokens[2]));
    assert_eq!(db.auth().sessions(ann).unwrap().len(), 2);
}

/// Sign-ins of one account on many threads at once: the limit holds. Under
/// this much contention on one account a sign-in can also end in a
/// conflict, as any commit can.
#[test]
fn test_max_per_account_holds_under_concurrent_sign_ins() {
    let dir = TempDir::new("per-account-race");
    let db = Arc::new(Database::open(&dir.0).unwrap());
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let capped = SessionSpec::web().max_per_account(3);
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let db = Arc::clone(&db);
            thread::spawn(move || {
                (0..25)
                    .filter_map(|_| match db.auth().issue_session(ann, capped) {
                        Ok(token) => Some(token),
                        Err(Error::Conflict) => None,
                        Err(err) => panic!("{err}"),
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let tokens: Vec<_> = threads
        .into_iter()
        .flat_map(|t| t.join().unwrap())
        .collect();
    assert!(tokens.len() > 3);
    assert_eq!(db.auth().sessions(ann).unwrap().len(), 3);
    let live = tokens.iter().filter(|t| valid(&db, t)).count();
    let ended = tokens.iter().filter(|t| displaced(&db, t)).count();
    assert_eq!((live, ended), (3, tokens.len() - 3));
}

#[test]
fn test_api_keys_check_scope_expire_revoke_and_survive_reopen() {
    use nex_db::ApiKeyCheck;
    use std::time::SystemTime;
    let dir = TempDir::new("api-keys");
    let (text, id, account) = {
        let db = Database::open(&dir.0).unwrap();
        let password = db.auth().hash_password(PASSWORD).unwrap();
        let ann = db
            .auth()
            .create_account("ann@example.com", &password)
            .unwrap();
        let key = db
            .auth()
            .create_api_key(ann, &["posts:read", "posts:write"], None)
            .unwrap();
        assert!(!format!("{key:?}").contains(key.as_str()));
        let ApiKeyCheck::Valid {
            account,
            id,
            scopes,
        } = db.auth().validate_api_key(key.as_str()).unwrap()
        else {
            panic!("valid");
        };
        assert_eq!((account, id), (ann, key.id()));
        assert_eq!(scopes, ["posts:read", "posts:write"]);
        // Not a session, and a session is not a key.
        assert_eq!(
            db.auth().validate(key.as_str()).unwrap(),
            Validation::Unknown
        );
        let session = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
        assert_eq!(
            db.auth().validate_api_key(&session).unwrap(),
            ApiKeyCheck::Unknown
        );
        assert_eq!(
            db.auth().validate_api_key("junk").unwrap(),
            ApiKeyCheck::Malformed
        );
        // Expiry, and its rules.
        let short = db
            .auth()
            .create_api_key(
                ann,
                &[],
                Some(SystemTime::now() + Duration::from_millis(200)),
            )
            .unwrap();
        assert!(
            db.auth()
                .create_api_key(ann, &[], Some(SystemTime::now() - Duration::from_secs(1)))
                .is_err()
        );
        assert!(db.auth().create_api_key(ann, &["a b"], None).is_err());
        thread::sleep(Duration::from_millis(300));
        assert_eq!(
            db.auth().validate_api_key(short.as_str()).unwrap(),
            ApiKeyCheck::Expired
        );
        // Revoke by id.
        let other = db.auth().create_api_key(ann, &[], None).unwrap();
        assert!(db.auth().revoke_api_key(other.id()).unwrap());
        assert!(!db.auth().revoke_api_key(other.id()).unwrap());
        assert_eq!(
            db.auth().validate_api_key(other.as_str()).unwrap(),
            ApiKeyCheck::Revoked
        );
        assert!(
            !db.auth()
                .revoke_api_key("00000000000000000000000000000000".parse().unwrap())
                .unwrap()
        );
        (key.as_str().to_owned(), other.id(), ann)
    };
    let db = Database::open(&dir.0).unwrap();
    assert!(matches!(
        db.auth().validate_api_key(&text).unwrap(),
        ApiKeyCheck::Valid { account: a, .. } if a == account
    ));
    let _ = id;
}

/// Wrong recovery codes count as wrong second-factor codes: the realm's
/// tenth locks the account's codes out, and then a good code is refused
/// unchecked; each refusal is reported.
#[test]
fn test_wrong_recovery_codes_lock_the_codes_out() {
    let dir = TempDir::new("recovery-guesses");
    let events = Events::default();
    let db = Database::builder(&dir.0)
        .observer(events.clone())
        .open()
        .unwrap();
    let password = db.auth().hash_password(PASSWORD).unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let codes = db.auth().new_recovery_codes(ann).unwrap();
    let good: Vec<String> = codes.codes().map(str::to_owned).collect();
    for guess in 0..9 {
        let wrong = if guess % 2 == 0 {
            "not a code"
        } else {
            "zzzzz-zzzzz"
        };
        assert!(!db.auth().use_recovery_code(ann, wrong).unwrap());
    }
    // Nine wrong: a good code still works, and starts the count again.
    assert!(db.auth().use_recovery_code(ann, &good[0]).unwrap());
    for _ in 0..10 {
        assert!(!db.auth().use_recovery_code(ann, "zzzzz-zzzzz").unwrap());
    }
    assert!(!db.auth().use_recovery_code(ann, &good[1]).unwrap());
    let refused = events
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|e| **e == SecurityEvent::RecoveryCodeFailed { account: ann })
        .count();
    assert_eq!(refused, 20);
}

#[test]
fn test_recovery_codes_work_once_and_replace_each_other() {
    let dir = TempDir::new("recovery");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password(PASSWORD).unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let bob = db
        .auth()
        .create_account("bob@example.com", &password)
        .unwrap();
    let codes = db.auth().new_recovery_codes(ann).unwrap();
    let list: Vec<String> = codes.codes().map(str::to_owned).collect();
    assert_eq!(list.len(), 10);
    assert!(!format!("{codes:?}").contains(&list[0]));
    // Not another account's.
    assert!(!db.auth().use_recovery_code(bob, &list[0]).unwrap());
    // Typed in capitals, without the dash: once.
    let typed = list[0].replace('-', "").to_uppercase();
    assert!(db.auth().use_recovery_code(ann, &typed).unwrap());
    assert!(!db.auth().use_recovery_code(ann, &list[0]).unwrap());
    assert!(db.auth().use_recovery_code(ann, &list[1]).unwrap());
    assert!(!db.auth().use_recovery_code(ann, "nonsense").unwrap());
    // New codes replace the old.
    let fresh = db.auth().new_recovery_codes(ann).unwrap();
    assert!(!db.auth().use_recovery_code(ann, &list[2]).unwrap());
    let first = fresh.codes().next().unwrap().to_owned();
    // Two uses at once: one wins.
    let db = Arc::new(db);
    let winners = (0..4)
        .map(|_| {
            let db = Arc::clone(&db);
            let code = first.clone();
            thread::spawn(move || db.auth().use_recovery_code(ann, &code))
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| h.join().unwrap())
        .filter(|r| matches!(r, Ok(true)))
        .count();
    assert_eq!(winners, 1);
}

/// RFC 4648 base32 without padding, for the test to read the secret.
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

#[cfg(feature = "totp")]
#[test]
fn test_totp_second_factor_signs_in_once_per_code() {
    let dir = TempDir::new("totp");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password(PASSWORD).unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let enrollment = db.auth().add_totp(ann).unwrap();
    assert!(
        enrollment
            .uri("Site", "ann@example.com")
            .contains("algorithm=SHA1")
    );
    let secret = base32_decode(&enrollment.secret());
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let code = |at: u64| format!("{:06}", crypt_io::otp::totp(&secret, at, 6).unwrap());

    // Not on until confirmed.
    assert!(matches!(
        db.auth()
            .sign_in("ann@example.com", PASSWORD, SessionSpec::web())
            .unwrap(),
        SignIn::Success { .. }
    ));
    // One start time throughout, so a step boundary mid-test changes
    // nothing: the window takes a step either way.
    let t0 = now();
    if code(t0) != "000000" {
        assert!(!db.auth().confirm_totp(ann, "000000").unwrap());
    }
    assert!(db.auth().confirm_totp(ann, &code(t0)).unwrap());

    // Now a sign-in needs a code, and a password check says so too.
    assert_eq!(
        db.auth()
            .verify_password("ann@example.com", PASSWORD)
            .unwrap(),
        PasswordCheck::NeedsSecondFactor { account: ann }
    );
    let SignIn::NeedsSecondFactor { challenge } = db
        .auth()
        .sign_in("ann@example.com", PASSWORD, SessionSpec::web())
        .unwrap()
    else {
        panic!("needs a second factor");
    };
    // The challenge is not a session.
    assert_eq!(db.auth().validate(&challenge).unwrap(), Validation::Unknown);
    // The code used to confirm does not work again.
    assert!(matches!(
        db.auth()
            .verify_totp(&challenge, &code(t0), SessionSpec::web())
            .unwrap(),
        SignIn::Failed
    ));
    // The next step's code does, once; the challenge is then used up.
    let next = code(t0 + 30);
    let SignIn::Success { account, token } = db
        .auth()
        .verify_totp(&challenge, &next, SessionSpec::web())
        .unwrap()
    else {
        panic!("signed in");
    };
    assert_eq!(account, ann);
    assert!(matches!(
        db.auth().validate(&token).unwrap(),
        Validation::Valid(_)
    ));
    assert!(matches!(
        db.auth()
            .verify_totp(&challenge, &next, SessionSpec::web())
            .unwrap(),
        SignIn::Failed
    ));
    assert!(!db.auth().check_totp(ann, &next).unwrap());
    assert!(matches!(
        db.auth()
            .verify_totp("not a token", &next, SessionSpec::web())
            .unwrap(),
        SignIn::Failed
    ));

    // Off again: the password alone signs in.
    assert!(db.auth().remove_totp(ann).unwrap());
    assert!(!db.auth().remove_totp(ann).unwrap());
    assert!(matches!(
        db.auth()
            .sign_in("ann@example.com", PASSWORD, SessionSpec::web())
            .unwrap(),
        SignIn::Success { .. }
    ));
}

/// A software authenticator holding one Ed25519 passkey.
#[cfg(feature = "passkey")]
struct Authenticator {
    key: crypt_io::sign::Ed25519SigningKey,
    id: Vec<u8>,
    rp_hash: [u8; 32],
    count: u32,
}

#[cfg(feature = "passkey")]
impl Authenticator {
    fn new(rp_id: &str) -> Self {
        Authenticator {
            key: crypt_io::sign::Ed25519SigningKey::from_seed(&[7; 32]).unwrap(),
            id: b"credential-1".to_vec(),
            rp_hash: crypt_io::hash::sha256(rp_id.as_bytes()),
            count: 0,
        }
    }

    fn client_data(kind: &str, challenge: &nex_db::PasskeyChallenge, origin: &str) -> Vec<u8> {
        format!(
            r#"{{"type":"{kind}","challenge":"{}","origin":"{origin}","crossOrigin":false}}"#,
            challenge.to_base64url()
        )
        .into_bytes()
    }

    /// `authenticatorData` and `clientDataJSON` of a registration.
    fn register(&self, challenge: &nex_db::PasskeyChallenge, origin: &str) -> (Vec<u8>, Vec<u8>) {
        // COSE_Key: {1: 1 (OKP), 3: -8 (EdDSA), -1: 6 (Ed25519), -2: x}.
        let mut cose = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
        cose.extend_from_slice(&self.key.public_key());
        let mut data = self.rp_hash.to_vec();
        data.push(0x45); // user present, user verified, attested credential
        data.extend_from_slice(&0u32.to_be_bytes());
        data.extend_from_slice(&[0; 16]);
        data.extend_from_slice(&(self.id.len() as u16).to_be_bytes());
        data.extend_from_slice(&self.id);
        data.extend_from_slice(&cose);
        (
            data,
            Self::client_data("webauthn.create", challenge, origin),
        )
    }

    /// `authenticatorData`, `clientDataJSON`, and `signature` of a sign-in.
    fn assert(
        &mut self,
        challenge: &nex_db::PasskeyChallenge,
        origin: &str,
        flags: u8,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        self.count += 1;
        let mut data = self.rp_hash.to_vec();
        data.push(flags);
        data.extend_from_slice(&self.count.to_be_bytes());
        let client = Self::client_data("webauthn.get", challenge, origin);
        let mut signed = data.clone();
        signed.extend_from_slice(&crypt_io::hash::sha256(&client));
        (data, client, self.key.sign(&signed).to_vec())
    }
}

#[cfg(feature = "passkey")]
#[test]
fn test_passkeys_register_sign_in_and_refuse_replays() {
    use nex_db::{PasskeyAssertion, PasskeyRegistration, RelyingParty};
    let dir = TempDir::new("passkeys");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password(PASSWORD).unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let origin = "https://example.com";
    let rp = RelyingParty::new("example.com", origin);
    let mut device = Authenticator::new("example.com");

    // Registration: the challenge is checked, and works once.
    let challenge = db.auth().passkey_registration(ann).unwrap();
    let (data, client) = device.register(&challenge, origin);
    let wrong_origin =
        Authenticator::client_data("webauthn.create", &challenge, "https://evil.example");
    assert!(
        db.auth()
            .add_passkey(ann, &rp, &PasskeyRegistration::new(&wrong_origin, &data))
            .is_err()
    );
    let id = db
        .auth()
        .add_passkey(ann, &rp, &PasskeyRegistration::new(&client, &data))
        .unwrap();
    assert!(
        db.auth()
            .add_passkey(ann, &rp, &PasskeyRegistration::new(&client, &data))
            .is_err()
    );
    let again = db.auth().passkey_registration(ann).unwrap();
    let (data2, client2) = device.register(&again, origin);
    assert!(matches!(
        db.auth()
            .add_passkey(ann, &rp, &PasskeyRegistration::new(&client2, &data2)),
        Err(Error::AlreadyExists { what: "passkey" })
    ));
    assert_eq!(db.auth().passkeys(ann).unwrap().len(), 1);

    // Sign-in.
    let challenge = db.auth().passkey_sign_in().unwrap();
    let (data, client, sig) = device.assert(&challenge, origin, 0x05);
    let assertion = PasskeyAssertion::new(&device.id, &client, &data, &sig);
    let SignIn::Success { account, token } = db
        .auth()
        .verify_passkey(&rp, &assertion, SessionSpec::web())
        .unwrap()
    else {
        panic!("signed in");
    };
    assert_eq!(account, ann);
    assert!(matches!(
        db.auth().validate(&token).unwrap(),
        Validation::Valid(_)
    ));
    // The same assertion again: its challenge is used.
    assert!(matches!(
        db.auth()
            .verify_passkey(&rp, &assertion, SessionSpec::web())
            .unwrap(),
        SignIn::Failed
    ));
    assert!(db.auth().passkeys(ann).unwrap()[0].last_used_at().is_some());

    // A counter that does not rise (a cloned authenticator) fails.
    let challenge = db.auth().passkey_sign_in().unwrap();
    device.count -= 1;
    let (data, client, sig) = device.assert(&challenge, origin, 0x05);
    assert!(matches!(
        db.auth()
            .verify_passkey(
                &rp,
                &PasskeyAssertion::new(&device.id, &client, &data, &sig),
                SessionSpec::web()
            )
            .unwrap(),
        SignIn::Failed
    ));
    // A forged signature fails; so does presence alone when verification is required.
    let challenge = db.auth().passkey_sign_in().unwrap();
    let (data, client, mut sig) = device.assert(&challenge, origin, 0x05);
    sig[0] ^= 1;
    assert!(matches!(
        db.auth()
            .verify_passkey(
                &rp,
                &PasskeyAssertion::new(&device.id, &client, &data, &sig),
                SessionSpec::web()
            )
            .unwrap(),
        SignIn::Failed
    ));
    let strict = rp.clone().require_user_verification();
    let challenge = db.auth().passkey_sign_in().unwrap();
    let (data, client, sig) = device.assert(&challenge, origin, 0x01);
    assert!(matches!(
        db.auth()
            .verify_passkey(
                &strict,
                &PasskeyAssertion::new(&device.id, &client, &data, &sig),
                SessionSpec::web()
            )
            .unwrap(),
        SignIn::Failed
    ));

    // Removed: it signs in no more.
    assert!(db.auth().remove_passkey(ann, id).unwrap());
    assert!(!db.auth().remove_passkey(ann, id).unwrap());
    let challenge = db.auth().passkey_sign_in().unwrap();
    let (data, client, sig) = device.assert(&challenge, origin, 0x05);
    assert!(matches!(
        db.auth()
            .verify_passkey(
                &rp,
                &PasskeyAssertion::new(&device.id, &client, &data, &sig),
                SessionSpec::web()
            )
            .unwrap(),
        SignIn::Failed
    ));
    assert!(db.auth().passkeys(ann).unwrap().is_empty());
}

/// Base64url without padding, as browsers send a challenge back.
#[cfg(feature = "passkey")]
fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | (u32::from(b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

/// Sign-in challenges take no place in the session table: many more than
/// it once held for them leave the first one working. Each works once,
/// also after a restart, only within the realm that made it, and only as
/// made. The authenticator here has no counter, so the counter check does
/// not stop a replay: the challenge's own record does.
#[cfg(feature = "passkey")]
#[test]
fn test_passkey_sign_in_challenges_take_no_place_and_work_once() {
    use nex_db::{PasskeyAssertion, PasskeyRegistration, RelyingParty};
    let dir = TempDir::new("passkey-challenges");
    let other = TempDir::new("passkey-challenges-other");
    let origin = "https://example.com";
    let rp = RelyingParty::new("example.com", origin);
    let device = Authenticator::new("example.com");
    let db = Database::open(&dir.0).unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let challenge = db.auth().passkey_registration(ann).unwrap();
    let (data, client) = device.register(&challenge, origin);
    let _ = db
        .auth()
        .add_passkey(ann, &rp, &PasskeyRegistration::new(&client, &data))
        .unwrap();
    let answer = |challenge: &[u8; 32]| {
        let mut data = device.rp_hash.to_vec();
        data.push(0x05);
        data.extend_from_slice(&0u32.to_be_bytes());
        let client = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{origin}","crossOrigin":false}}"#,
            base64url(challenge)
        )
        .into_bytes();
        let mut signed = data.clone();
        signed.extend_from_slice(&crypt_io::hash::sha256(&client));
        (data, client, device.key.sign(&signed).to_vec())
    };
    let signs_in = |db: &Database, (data, client, sig): &(Vec<u8>, Vec<u8>, Vec<u8>)| {
        let assertion = PasskeyAssertion::new(&device.id, client, data, sig);
        match db
            .auth()
            .verify_passkey(&rp, &assertion, SessionSpec::web())
            .unwrap()
        {
            SignIn::Success { account, .. } => account == ann,
            SignIn::Failed => false,
            other => panic!("{other:?}"),
        }
    };
    // Many challenges asked for between one and its answer.
    let first = *db.auth().passkey_sign_in().unwrap().as_bytes();
    for _ in 0..20_000 {
        let _ = db.auth().passkey_sign_in().unwrap();
    }
    let used = answer(&first);
    assert!(signs_in(&db, &used));
    assert!(!signs_in(&db, &used));
    drop(db);
    let db = Database::open(&dir.0).unwrap();
    assert!(!signs_in(&db, &used));
    // Its time moved, or made by another database: refused.
    let mut moved = *db.auth().passkey_sign_in().unwrap().as_bytes();
    moved[12] ^= 1;
    assert!(!signs_in(&db, &answer(&moved)));
    let elsewhere = *Database::open(&other.0)
        .unwrap()
        .auth()
        .passkey_sign_in()
        .unwrap()
        .as_bytes();
    assert!(!signs_in(&db, &answer(&elsewhere)));
    // A new one still signs in.
    let fresh = *db.auth().passkey_sign_in().unwrap().as_bytes();
    assert!(signs_in(&db, &answer(&fresh)));
}

/// `Session::id` is the id `sessions` lists for that session, so an
/// application can mark "this device" and sign out the others.
#[test]
fn test_a_validated_session_names_its_listed_id() {
    let dir = TempDir::new("session-id");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password("a long password").unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let tokens: Vec<_> = (0..3)
        .map(|_| db.auth().issue_session(ann, SessionSpec::web()).unwrap())
        .collect();
    let ids: Vec<_> = tokens
        .iter()
        .map(|t| {
            db.auth()
                .validate(t.as_str())
                .unwrap()
                .session()
                .unwrap()
                .id()
        })
        .collect();
    let mut listed: Vec<_> = db
        .auth()
        .sessions(ann)
        .unwrap()
        .iter()
        .map(|s| s.id())
        .collect();
    let mut sorted = ids.clone();
    listed.sort();
    sorted.sort();
    assert_eq!(listed, sorted, "each validated id is a listed id");
    // The same after a reopen (sessions come back from the checkpoint a
    // close writes, and from the log).
    drop(db);
    let db = Database::open(&dir.0).unwrap();
    for (t, id) in tokens.iter().zip(&ids) {
        let v = db.auth().validate(t.as_str()).unwrap();
        assert_eq!(v.session().unwrap().id(), *id);
    }
    // Sign out the others: keep the current one.
    let current = ids[1];
    for id in &listed {
        if *id != current {
            assert!(db.auth().revoke_session(ann, *id).unwrap());
        }
    }
    assert!(
        db.auth()
            .validate(tokens[1].as_str())
            .unwrap()
            .session()
            .is_some()
    );
    assert!(
        db.auth()
            .validate(tokens[0].as_str())
            .unwrap()
            .session()
            .is_none()
    );
    assert!(
        db.auth()
            .validate(tokens[2].as_str())
            .unwrap()
            .session()
            .is_none()
    );
}

/// `api_keys` lists an account's keys, oldest first, revoked ones marked,
/// and never another account's.
#[test]
fn test_api_keys_are_listed_per_account() {
    let dir = TempDir::new("api-key-list");
    let db = Database::open(&dir.0).unwrap();
    let password = db.auth().hash_password("a long password").unwrap();
    let ann = db
        .auth()
        .create_account("ann@example.com", &password)
        .unwrap();
    let bob = db
        .auth()
        .create_account("bob@example.com", &password)
        .unwrap();
    assert!(db.auth().api_keys(ann).unwrap().is_empty());
    let later = std::time::SystemTime::now() + Duration::from_secs(3600);
    let one = db.auth().create_api_key(ann, &["a"], None).unwrap();
    std::thread::sleep(Duration::from_millis(2));
    let two = db
        .auth()
        .create_api_key(ann, &["b", "c"], Some(later))
        .unwrap();
    let theirs = db.auth().create_api_key(bob, &["a"], None).unwrap();
    assert!(db.auth().revoke_api_key(one.id()).unwrap());
    let listed = db.auth().api_keys(ann).unwrap();
    let ids: Vec<_> = listed.iter().map(|k| k.id()).collect();
    assert_eq!(ids, [one.id(), two.id()]);
    assert!(listed[0].revoked_at().is_some() && listed[1].revoked_at().is_none());
    assert!(listed[0].expires_at().is_none() && listed[1].expires_at().is_some());
    assert_eq!(listed[1].scopes(), ["b", "c"]);
    let bobs: Vec<_> = db
        .auth()
        .api_keys(bob)
        .unwrap()
        .iter()
        .map(|k| k.id())
        .collect();
    assert_eq!(bobs, [theirs.id()]);
    // Erased: none listed.
    db.auth().erase_account(ann).unwrap();
    assert!(db.auth().api_keys(ann).unwrap().is_empty());
}

/// A sign-in with a passkey removed after the restore point, tried while
/// the unseal that removes it again is under way: refused until the pass
/// ends, and no session of it is left after.
#[cfg(feature = "passkey")]
#[test]
fn test_a_removed_passkey_cannot_sign_in_while_the_pass_runs() {
    use nex_db::{PasskeyAssertion, RelyingParty};
    let t = TempDir::new("passkey-window");
    let (live, backup, into) = (t.0.join("live"), t.0.join("backup"), t.0.join("restored"));
    let origin = "https://example.com";
    let rp = RelyingParty::new("example.com", origin);
    let mut device = passkey_device();
    let (point, ann) = {
        let db = Database::open(&live).unwrap();
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let hash = db.auth().hash_password(PASSWORD).unwrap();
        let others: Vec<_> = (0..300)
            .map(|n| {
                db.auth()
                    .create_account(&format!("u{n}@example.com"), &hash)
                    .unwrap()
            })
            .collect();
        let id = register_passkey(&db, &rp, origin, &mut device, ann);
        let point = db.backup(&backup).unwrap().position();
        for id in &others {
            let _ = db.auth().revoke_all(*id).unwrap();
        }
        assert!(db.auth().remove_passkey(ann, id).unwrap());
        let _ = db.backup(&backup).unwrap();
        (point, ann)
    };
    let _ = nex_db::restore(&backup, &into, nex_db::RestorePoint::Position(point)).unwrap();
    std::fs::write(into.join("auth").join("sealed"), b"sealed\n").unwrap();
    let db = Database::open(&into).unwrap();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let token = std::thread::scope(|s| {
        let thief = s.spawn(|| {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let Ok(challenge) = db.auth().passkey_sign_in() else {
                    continue;
                };
                let (data, client, sig) = device.assert(&challenge, origin, 0x05);
                let assertion = PasskeyAssertion::new(&device.id, &client, &data, &sig);
                if let Ok(SignIn::Success { token, .. }) =
                    db.auth()
                        .verify_passkey(&rp, &assertion, SessionSpec::web())
                {
                    return Some(token);
                }
            }
            None
        });
        db.unseal().unwrap();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        thief.join().unwrap()
    });
    assert!(db.auth().passkeys(ann).unwrap().is_empty());
    assert!(token.is_none(), "signed in during the pass");
}

#[cfg(feature = "passkey")]
fn passkey_device() -> Authenticator {
    Authenticator::new("example.com")
}

#[cfg(feature = "passkey")]
fn register_passkey(
    db: &Database,
    rp: &nex_db::RelyingParty,
    origin: &str,
    device: &mut Authenticator,
    account: nex_db::AccountId,
) -> nex_db::PasskeyId {
    let challenge = db.auth().passkey_registration(account).unwrap();
    let (data, client) = device.register(&challenge, origin);
    db.auth()
        .add_passkey(
            account,
            rp,
            &nex_db::PasskeyRegistration::new(&client, &data),
        )
        .unwrap()
}

/// A passkey removed after the restore point whose row is damaged in one
/// byte, or whose index row is missing: the open is not refused, and the
/// passkey is gone.
#[cfg(feature = "passkey")]
#[test]
fn test_no_byte_of_a_removed_passkeys_row_stops_the_open() {
    let mut bad = Vec::new();
    for at in 0..10usize {
        let t = TempDir::new("passkey-byte");
        let (live, backup, into) = (t.0.join("live"), t.0.join("backup"), t.0.join("restored"));
        let origin = "https://example.com";
        let rp = nex_db::RelyingParty::new("example.com", origin);
        let mut device = passkey_device();
        let (point, ann) = {
            let db = Database::open(&live).unwrap();
            let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
            let id = register_passkey(&db, &rp, origin, &mut device, ann);
            db.compact().unwrap();
            let point = db.backup(&backup).unwrap().position();
            assert!(db.auth().remove_passkey(ann, id).unwrap());
            let _ = db.backup(&backup).unwrap();
            (point, ann)
        };
        let _ = nex_db::restore(&backup, &into, nex_db::RestorePoint::Position(point)).unwrap();
        {
            let store = lsm_db::Lsm::open(into.join("auth").join("accounts")).unwrap();
            let rows: Vec<(Vec<u8>, Vec<u8>)> =
                store.scan(vec![0u8]..vec![0xffu8]).unwrap().collect();
            if at == 9 {
                let (key, _) = rows
                    .into_iter()
                    .find(|(k, _)| k.get(4) == Some(&b'W'))
                    .unwrap();
                store.delete(key).unwrap();
            } else {
                let (key, mut value) = rows
                    .into_iter()
                    .find(|(k, _)| k.get(4) == Some(&b'w'))
                    .unwrap();
                value[at] ^= 1;
                store.put(key, value).unwrap();
            }
            store.flush().unwrap();
        }
        let accepted = nex_db::reauthenticate(&into, nex_db::Keys::default());
        let said = match Database::open(&into) {
            Ok(db) => {
                if !db.auth().passkeys(ann).unwrap().is_empty() {
                    bad.push(at);
                }
                format!(
                    "opens, passkeys {:?}",
                    db.auth().passkeys(ann).map(|p| p.len())
                )
            }
            Err(e) => {
                bad.push(at);
                format!("REFUSED {e}")
            }
        };
        eprintln!("{at}: accepted {:?}; {said}", accepted.map(|_| ()));
    }
    assert!(bad.is_empty(), "{bad:?}");
}
