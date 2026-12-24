//! Who keeps access, and what the answers tell: wrong second-factor codes
//! have a count of their own, a session is issued only on a password check
//! that still stands, the session table never stops the database, an API
//! key stops with its account's standing, quick rotations keep reuse
//! visible, and a lock-out or a ban is told only to whoever could know it.

#![cfg(feature = "auth")]

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use nex_db::{
    ApiKeyCheck, Database, Observer, PasswordCheck, Purpose, RealmPolicy, SecurityEvent,
    SessionSpec, SignIn, Standing, Validation,
};

const PASSWORD: &str = "correct horse battery staple";

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-access-{name}-{}-{}",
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

#[derive(Clone, Default)]
struct Events(Arc<Mutex<Vec<SecurityEvent>>>);

impl Observer for Events {
    fn on_security_event(&self, event: &SecurityEvent) {
        self.0.lock().unwrap().push(*event);
    }
}

fn locked(check: &PasswordCheck) -> bool {
    matches!(check, PasswordCheck::LockedOut { .. })
}

#[cfg(feature = "totp")]
mod codes {
    use super::*;

    pub(super) fn base32_decode(text: &str) -> Vec<u8> {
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

    pub(super) fn unix() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    pub(super) fn code_at(secret: &[u8], at: u64) -> String {
        format!("{:06}", crypt_io::otp::totp(secret, at, 6).unwrap())
    }

    /// A code that is wrong now: none of the codes within two steps.
    pub(super) fn wrong_code(secret: &[u8], n: u32) -> String {
        let now = unix();
        let right: Vec<String> = [now - 60, now - 30, now, now + 30, now + 60]
            .iter()
            .map(|t| code_at(secret, *t))
            .collect();
        (0..)
            .map(|i| format!("{:06}", (100_000 + n * 97 + i) % 1_000_000))
            .find(|c| !right.contains(c))
            .unwrap()
    }

    /// An account with TOTP on, and its secret.
    pub(super) fn with_totp(db: &Database, who: &str) -> (nex_db::AccountId, Vec<u8>) {
        let account = db.auth().sign_up(who, PASSWORD).unwrap();
        let secret = base32_decode(&db.auth().add_totp(account).unwrap().secret());
        assert!(
            db.auth()
                .confirm_totp(account, &code_at(&secret, unix()))
                .unwrap()
        );
        (account, secret)
    }

    /// A new challenge for `who`, or `None` when sign-in is locked out.
    pub(super) fn challenge(db: &Database, who: &str) -> Option<nex_db::Token> {
        match db
            .auth()
            .sign_in(who, PASSWORD, SessionSpec::web())
            .unwrap()
        {
            SignIn::NeedsSecondFactor { challenge } => Some(challenge),
            SignIn::LockedOut { .. } => None,
            other => panic!("{other:?}"),
        }
    }

    /// Wrong codes, each on a new challenge (the right password every
    /// time), until the account locks out; how many were checked.
    pub(super) fn guess_until_locked(db: &Database, who: &str, secret: &[u8], most: u32) -> u32 {
        for n in 0..most {
            let Some(challenge) = challenge(db, who) else {
                return n;
            };
            match db
                .auth()
                .verify_totp(&challenge, &wrong_code(secret, n), SessionSpec::web())
                .unwrap()
            {
                SignIn::Failed => {}
                SignIn::LockedOut { .. } => return n + 1,
                other => panic!("{other:?}"),
            }
        }
        most
    }
}

/// A new challenge for every wrong code, each on the right password, still
/// locks the account out after the realm's count of failures: the password
/// clears its own count, never that of the codes.
#[cfg(feature = "totp")]
#[test]
fn test_wrong_codes_lock_out_across_new_challenges() {
    use codes::*;
    let t = TempDir::new("codes-across");
    let db = Database::open(&t.0).unwrap();
    let (_, secret) = with_totp(&db, "ann@example.com");
    let checked = guess_until_locked(&db, "ann@example.com", &secret, 40);
    assert!(checked <= 11, "{checked} wrong codes before the lock-out");
    assert!(challenge(&db, "ann@example.com").is_none());
    // Every identifier hears of a lock-out by codes: reaching it took the
    // password.
    assert!(locked(
        &db.auth()
            .verify_password("ann@example.com", "wrong")
            .unwrap()
    ));
}

/// An accepted code starts the count of wrong codes again: seven wrong,
/// one right, and seven wrong again do not lock out.
#[cfg(feature = "totp")]
#[test]
fn test_an_accepted_code_starts_the_count_of_wrong_codes_again() {
    use codes::*;
    let t = TempDir::new("codes-accepted");
    let db = Database::open(&t.0).unwrap();
    let (_, secret) = with_totp(&db, "ann@example.com");
    let wrong = |from: u32| {
        for n in from..from + 7 {
            let challenge = challenge(&db, "ann@example.com").expect("not locked out");
            assert!(matches!(
                db.auth()
                    .verify_totp(&challenge, &wrong_code(&secret, n), SessionSpec::web())
                    .unwrap(),
                SignIn::Failed
            ));
        }
    };
    wrong(0);
    // The next step's code: a code works once, and the one confirmed was
    // this step's.
    let challenge = challenge(&db, "ann@example.com").expect("not locked out");
    assert!(matches!(
        db.auth()
            .verify_totp(
                &challenge,
                &code_at(&secret, unix() + 30),
                SessionSpec::web()
            )
            .unwrap(),
        SignIn::Success { .. }
    ));
    wrong(10);
    assert!(codes::challenge(&db, "ann@example.com").is_some());
}

/// Thirty wrong codes in a day lock the account out until the day is over,
/// however they are spread: a lock-out of a second between each ten does
/// not give the guesser more.
#[cfg(feature = "totp")]
#[test]
fn test_thirty_wrong_codes_in_a_day_lock_out_for_the_day() {
    use codes::*;
    let t = TempDir::new("codes-day");
    let db = Database::open(&t.0).unwrap();
    db.set_realm_policy(
        "users",
        RealmPolicy::new().lockout(10, Duration::from_secs(600), Duration::from_secs(1)),
    )
    .unwrap();
    let (_, secret) = with_totp(&db, "ann@example.com");
    for _ in 0..2 {
        assert_eq!(guess_until_locked(&db, "ann@example.com", &secret, 40), 10);
        std::thread::sleep(Duration::from_millis(1_200));
        assert!(
            challenge(&db, "ann@example.com").is_some(),
            "a second's lock-out"
        );
    }
    assert_eq!(guess_until_locked(&db, "ann@example.com", &secret, 40), 10);
    std::thread::sleep(Duration::from_millis(1_200));
    match db
        .auth()
        .sign_in("ann@example.com", PASSWORD, SessionSpec::web())
        .unwrap()
    {
        SignIn::LockedOut { until: Some(until) } => {
            let left = until
                .duration_since(std::time::SystemTime::now())
                .unwrap_or_default();
            assert!(left > Duration::from_secs(23 * 3600), "{left:?}");
        }
        other => panic!("{other:?}"),
    }
}

/// A password reset ends a lock-out by wrong codes but gives no new guesses:
/// the day's count is kept, so three resets still leave thirty wrong codes
/// a day, and the next one after them locks out for the day.
#[cfg(feature = "totp")]
#[test]
fn test_a_reset_gives_no_new_code_guesses_for_the_day() {
    use codes::*;
    let t = TempDir::new("codes-resets");
    let db = Database::open(&t.0).unwrap();
    let (ann, secret) = with_totp(&db, "ann@example.com");
    let reset = || {
        let hashed = db.auth().hash_password(PASSWORD).unwrap();
        db.auth().set_password(ann, &hashed).unwrap();
        assert!(
            challenge(&db, "ann@example.com").is_some(),
            "the reset ends it"
        );
    };
    for round in 0..3 {
        let checked = guess_until_locked(&db, "ann@example.com", &secret, 40);
        assert!(checked <= 10, "round {round}: {checked}");
        reset();
    }
    assert_eq!(guess_until_locked(&db, "ann@example.com", &secret, 40), 1);
    match db
        .auth()
        .sign_in("ann@example.com", PASSWORD, SessionSpec::web())
        .unwrap()
    {
        SignIn::LockedOut { until: Some(until) } => {
            let left = until
                .duration_since(std::time::SystemTime::now())
                .unwrap_or_default();
            assert!(left > Duration::from_secs(23 * 3600), "{left:?}");
        }
        other => panic!("{other:?}"),
    }
}

/// A lock-out by wrong codes ends no session and stops no API key, and a
/// password set by an administrator (or a reset) ends it.
#[cfg(feature = "totp")]
#[test]
fn test_a_lock_out_by_codes_keeps_sessions_and_ends_with_a_new_password() {
    use codes::*;
    let t = TempDir::new("codes-password");
    let db = Database::open(&t.0).unwrap();
    let (ann, secret) = with_totp(&db, "ann@example.com");
    let session = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
    let key = db
        .auth()
        .create_api_key(ann, &["posts:read"], None)
        .unwrap();
    let _ = guess_until_locked(&db, "ann@example.com", &secret, 40);
    assert!(challenge(&db, "ann@example.com").is_none());
    assert!(matches!(
        db.auth().validate(&session).unwrap(),
        Validation::Valid(_)
    ));
    assert!(matches!(
        db.auth().validate_api_key(key.as_str()).unwrap(),
        ApiKeyCheck::Valid { .. }
    ));
    let hashed = db.auth().hash_password(PASSWORD).unwrap();
    db.auth().set_password(ann, &hashed).unwrap();
    assert!(challenge(&db, "ann@example.com").is_some());
}

/// A lock-out by wrong codes is kept in the session checkpoint, so a clean
/// restart does not lift it. It is kept as a lock-out of the account, which
/// every identifier hears of only as a wrong password: no password is
/// checked, and no challenge is issued.
#[cfg(feature = "totp")]
#[test]
fn test_a_lock_out_by_codes_is_kept_across_a_clean_restart() {
    use codes::*;
    let t = TempDir::new("codes-restart");
    {
        let db = Database::open(&t.0).unwrap();
        let (_, secret) = with_totp(&db, "ann@example.com");
        let _ = guess_until_locked(&db, "ann@example.com", &secret, 40);
        assert!(challenge(&db, "ann@example.com").is_none());
    }
    let db = Database::open(&t.0).unwrap();
    assert!(matches!(
        db.auth()
            .sign_in("ann@example.com", PASSWORD, SessionSpec::web())
            .unwrap(),
        SignIn::Failed | SignIn::LockedOut { .. }
    ));
}

/// A password changed between the check and the issue: the issue gives
/// nothing, and `sign_in`'s own path does the same.
#[test]
fn test_a_session_is_issued_only_on_a_password_check_that_stands() {
    let t = TempDir::new("marked");
    let db = Database::open(&t.0).unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let check = |db: &Database| {
        let (outcome, mark) = db
            .auth()
            .verify_password_marked("ann@example.com", PASSWORD)
            .unwrap();
        assert!(matches!(outcome, PasswordCheck::Verified(a) if a == ann));
        let mark = mark.expect("a mark for a verified password");
        assert_eq!(mark.account(), ann);
        mark
    };
    // Unchanged: issued.
    let mark = check(&db);
    let token = db
        .commit(|tx| tx.auth().issue_session_marked(&mark, SessionSpec::web()))
        .unwrap()
        .expect("the check stands");
    assert!(matches!(
        db.auth().validate(&token).unwrap(),
        Validation::Valid(_)
    ));
    // A password set again (even to the same text): the mark no longer
    // stands.
    let mark = check(&db);
    let again = db.auth().hash_password(PASSWORD).unwrap();
    db.auth().set_password(ann, &again).unwrap();
    assert!(
        db.commit(|tx| tx.auth().issue_session_marked(&mark, SessionSpec::web()))
            .unwrap()
            .is_none()
    );
    // A sign-out everywhere: nor does this one.
    let mark = check(&db);
    let _ = db.auth().revoke_all(ann).unwrap();
    assert!(
        db.commit(|tx| tx.auth().issue_session_marked(&mark, SessionSpec::web()))
            .unwrap()
            .is_none()
    );
    // A wrong password gives no mark, and its debug output no secret.
    let (outcome, mark) = db
        .auth()
        .verify_password_marked("ann@example.com", "wrong")
        .unwrap();
    assert!(matches!(outcome, PasswordCheck::Failed));
    assert!(mark.is_none());
    let shown = format!("{:?}", check(&db));
    assert!(
        !shown.contains("epoch") && !shown.contains("credential"),
        "{shown}"
    );
}

/// A full table refuses an issue, a rotation, a single-use token, and a
/// decoy before they commit; the database keeps taking other commits and
/// opens again.
#[test]
fn test_a_full_session_table_refuses_before_the_commit_and_reopens() {
    let t = TempDir::new("full");
    let open = || Database::builder(&t.0).max_sessions(100).open().unwrap();
    {
        let db = open();
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let mut tokens: Vec<nex_db::Token> = db
            .commit(|tx| {
                (0..99)
                    .map(|_| tx.auth().issue_session(ann, SessionSpec::web()))
                    .collect()
            })
            .unwrap();
        // One rotation fills the table; the next is refused, and so is
        // every other call that adds an entry.
        tokens[0] = db.auth().rotate(&tokens[0]).unwrap();
        let busy = |r: nex_db::Result<nex_db::Token>| {
            assert!(matches!(r, Err(nex_db::Error::Busy { .. })), "{r:?}")
        };
        busy(db.auth().rotate(&tokens[1]));
        // A refused rotation signs nobody out: the token still works.
        assert!(matches!(
            db.auth().validate(&tokens[1]).unwrap(),
            Validation::Valid(_)
        ));
        busy(db.auth().issue_session(ann, SessionSpec::web()));
        busy(db.auth().plant_decoy());
        busy(
            db.auth()
                .single_use_token(Purpose::VerifyEmail, ann, Duration::from_secs(60)),
        );
        assert_eq!(db.health(), nex_db::Health::Ready);
        let _ = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
        assert!(db.auth().revoke(&tokens[2]).unwrap());
    }
    let db = open();
    assert!(matches!(
        db.auth()
            .verify_password("bob@example.com", PASSWORD)
            .unwrap(),
        PasswordCheck::Verified(_)
    ));
}

/// One account that signs in and out without end keeps its revoked
/// entries within its cap, so another account still signs in.
#[test]
fn test_one_account_signing_in_and_out_leaves_room_for_others() {
    let t = TempDir::new("ended");
    let db = Database::builder(&t.0).max_sessions(200).open().unwrap();
    let mallory = db.auth().sign_up("mallory@example.com", PASSWORD).unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let first = db
        .auth()
        .issue_session(mallory, SessionSpec::web())
        .unwrap();
    assert!(db.auth().revoke(&first).unwrap());
    let mut last = None;
    for _ in 0..400 {
        let token = db
            .auth()
            .issue_session(mallory, SessionSpec::web())
            .unwrap();
        assert!(db.auth().revoke(&token).unwrap());
        last = Some(token);
    }
    assert!(db.auth().issue_session(ann, SessionSpec::web()).is_ok());
    // The oldest revoked entry went; the newest reads as revoked.
    assert!(matches!(
        db.auth().validate(&first).unwrap(),
        Validation::Unknown
    ));
    assert!(matches!(
        db.auth().validate(last.as_ref().unwrap()).unwrap(),
        Validation::Revoked { .. }
    ));
}

/// A key of a suspended account answers `Blocked`, and works again when
/// the suspension ends; a ban stops it; a lock-out does not, by failed
/// sign-ins or set by an administrator.
#[test]
fn test_an_api_key_stops_with_its_accounts_standing() {
    let t = TempDir::new("key-standing");
    let db = Database::open(&t.0).unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let key = db
        .auth()
        .create_api_key(ann, &["posts:write"], None)
        .unwrap();
    let check = || db.auth().validate_api_key(key.as_str()).unwrap();
    assert!(matches!(check(), ApiKeyCheck::Valid { .. }));
    for _ in 0..10 {
        let _ = db
            .auth()
            .verify_password("ann@example.com", "wrong")
            .unwrap();
    }
    assert!(matches!(check(), ApiKeyCheck::Valid { .. }));
    db.auth()
        .set_standing(
            ann,
            Standing::LockedOut {
                until: std::time::SystemTime::now() + Duration::from_secs(600),
            },
            None,
        )
        .unwrap();
    assert!(matches!(check(), ApiKeyCheck::Valid { .. }));
    let until = std::time::SystemTime::now() + Duration::from_secs(2);
    db.auth()
        .set_standing(
            ann,
            Standing::Suspended {
                until: Some(until),
                reason: 1,
            },
            None,
        )
        .unwrap();
    assert_eq!(check(), ApiKeyCheck::Blocked);
    std::thread::sleep(Duration::from_millis(2_200));
    assert!(matches!(check(), ApiKeyCheck::Valid { .. }));
    db.auth()
        .set_standing(ann, Standing::Banned { reason: 2 }, None)
        .unwrap();
    assert_eq!(check(), ApiKeyCheck::Blocked);
    db.auth().erase_account(ann).unwrap();
    assert_ne!(check(), ApiKeyCheck::Blocked);
    assert!(!matches!(check(), ApiKeyCheck::Valid { .. }));
}

/// A key made in a commit that an erasure of its account lands before
/// does not land: the commit runs again and finds no account.
#[test]
fn test_a_key_made_while_its_account_is_erased_does_not_land() {
    let t = TempDir::new("key-erased");
    let db = Database::open(&t.0).unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let mut first = true;
    let key = db.commit(|tx| {
        let key = tx.auth().create_api_key(ann, &["posts:write"], None)?;
        // Another commit, landing before this one.
        if std::mem::take(&mut first) {
            db.auth().erase_account(ann)?;
        }
        Ok(key)
    });
    assert!(key.is_err(), "the key landed after the erasure");
    assert!(db.auth().account(ann).unwrap().is_none());
}

/// A key revoked, or a device bound, in a commit that an erasure of the
/// account lands before stores nothing: the commit runs again and finds no
/// key or no account.
#[test]
fn test_nothing_is_written_for_an_account_erased_meanwhile() {
    let t = TempDir::new("erased-meanwhile");
    let db = Database::open(&t.0).unwrap();
    let bob = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
    let key = db
        .auth()
        .create_api_key(bob, &["posts:write"], None)
        .unwrap();
    let mut first = true;
    let revoked = db.commit(|tx| {
        let done = tx.auth().revoke_api_key(key.id())?;
        if std::mem::take(&mut first) {
            db.auth().erase_account(bob)?;
        }
        Ok(done)
    });
    assert!(!revoked.unwrap(), "the revocation landed after the erasure");
    assert!(db.auth().api_keys(bob).unwrap().is_empty());
    #[cfg(feature = "device")]
    {
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let signer = crypt_io::sign::Ed25519SigningKey::from_seed(&[3; 32]).unwrap();
        let device = nex_db::DeviceKey::ed25519(&signer.public_key()).unwrap();
        let mut first = true;
        let bound = db.commit(|tx| {
            let id = tx.auth().bind_device(ann, &device)?;
            if std::mem::take(&mut first) {
                db.auth().erase_account(ann)?;
            }
            Ok(id)
        });
        assert!(bound.is_err(), "the device landed after the erasure");
        assert!(db.auth().devices(ann).unwrap().is_empty());
    }
}

/// Sixty-four rotations within the hour keep the first token, so its reuse
/// is still found; the sixty-fifth waits.
#[test]
fn test_quick_rotations_keep_reuse_visible() {
    let t = TempDir::new("rotations");
    let events = Events::default();
    let db = Database::builder(&t.0)
        .observer(events.clone())
        .open()
        .unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let first = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
    let mut current = db.auth().rotate(&first).unwrap();
    for _ in 1..64 {
        current = db.auth().rotate(&current).unwrap();
    }
    assert!(matches!(
        db.auth().rotate(&current),
        Err(nex_db::Error::Busy {
            what: "session rotation"
        })
    ));
    // The refusal leaves the current token working.
    assert!(matches!(
        db.auth().validate(&current).unwrap(),
        Validation::Valid(_)
    ));
    // The owner presents the first token: found as reuse, and the session
    // ends.
    assert!(!matches!(
        db.auth().validate(&first).unwrap(),
        Validation::Unknown
    ));
    assert!(!matches!(
        db.auth().validate(&current).unwrap(),
        Validation::Valid(_)
    ));
    assert!(!events.0.lock().unwrap().is_empty());
}

/// When an account's share of ended entries is full of tokens other
/// rotations keep, the token a rotation has just replaced stays: its reuse
/// is still found after the next rotation.
#[test]
fn test_a_full_share_keeps_the_token_just_rotated_out() {
    let t = TempDir::new("rotations-full-share");
    let events = Events::default();
    // At this size an account keeps 128 ended entries.
    let db = Database::builder(&t.0)
        .max_sessions(1_000)
        .observer(events.clone())
        .open()
        .unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    // Two busy sessions fill the share with 128 replaced tokens, each kept
    // by its rotation.
    for _ in 0..2 {
        let mut token = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
        for _ in 0..64 {
            token = db.auth().rotate(&token).unwrap();
        }
    }
    // A third session is copied, then rotates twice.
    let copied = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
    let next = db.auth().rotate(&copied).unwrap();
    let current = db.auth().rotate(&next).unwrap();
    assert!(events.0.lock().unwrap().is_empty());
    // The copy is found as reuse, and the session ends.
    assert!(!matches!(
        db.auth().validate(&copied).unwrap(),
        Validation::Unknown
    ));
    assert!(!matches!(
        db.auth().validate(&current).unwrap(),
        Validation::Valid(_)
    ));
    assert!(!events.0.lock().unwrap().is_empty());
}

/// A lock-out reached through one identifier answers `Failed` for the
/// account's other identifiers, as for an identifier nobody has; it
/// answers `LockedOut` for the one that reached it.
#[test]
fn test_a_lock_out_is_told_only_to_the_identifier_that_reached_it() {
    let t = TempDir::new("lockout-identifier");
    let db = Database::open(&t.0).unwrap();
    let ann = db.auth().sign_up("ann", PASSWORD).unwrap();
    db.auth()
        .add_identifier(ann, "ann.private@example.com")
        .unwrap();
    for _ in 0..10 {
        let _ = db.auth().verify_password("ann", "wrong").unwrap();
    }
    assert!(locked(&db.auth().verify_password("ann", PASSWORD).unwrap()));
    let other = db
        .auth()
        .verify_password("ann.private@example.com", "wrong")
        .unwrap();
    let nobody = db
        .auth()
        .verify_password("not.registered@example.com", "wrong")
        .unwrap();
    assert!(matches!(other, PasswordCheck::Failed), "{other:?}");
    assert!(matches!(nobody, PasswordCheck::Failed), "{nobody:?}");
    // The account is still locked out: no password is checked.
    assert!(matches!(
        db.auth()
            .verify_password("ann.private@example.com", PASSWORD)
            .unwrap(),
        PasswordCheck::Failed
    ));
}

/// A banned or suspended account answers every password as a wrong one,
/// the right one too: a guess never learns that it was right.
#[test]
fn test_a_barred_account_answers_every_password_as_wrong() {
    let t = TempDir::new("ban-answer");
    let db = Database::open(&t.0).unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let until = std::time::SystemTime::now() + Duration::from_secs(3_600);
    for standing in [
        Standing::Banned { reason: 3 },
        Standing::Suspended {
            until: Some(until),
            reason: 4,
        },
        Standing::LockedOut { until },
    ] {
        db.auth().set_standing(ann, standing, None).unwrap();
        for password in ["wrong", PASSWORD] {
            assert!(matches!(
                db.auth()
                    .verify_password("ann@example.com", password)
                    .unwrap(),
                PasswordCheck::Failed
            ));
        }
        assert!(matches!(
            db.auth()
                .sign_in("ann@example.com", PASSWORD, SessionSpec::web())
                .unwrap(),
            SignIn::Failed
        ));
        // The standing is still there to read.
        assert!(db.auth().standing(ann).unwrap() != Some(Standing::Active));
    }
    db.auth().set_standing(ann, Standing::Active, None).unwrap();
    assert!(matches!(
        db.auth()
            .sign_in("ann@example.com", PASSWORD, SessionSpec::web())
            .unwrap(),
        SignIn::Success { .. }
    ));
}

/// Password-reset requests evict only older reset tokens: a pending email
/// verification, and a sign-in waiting for its second factor, stay.
#[test]
fn test_reset_requests_leave_other_tokens_in_place() {
    let t = TempDir::new("purposes");
    let db = Database::open(&t.0).unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let verify = db
        .auth()
        .single_use_token(Purpose::VerifyEmail, ann, Duration::from_secs(600))
        .unwrap();
    let mut resets = Vec::new();
    for _ in 0..20 {
        resets.push(
            db.auth()
                .single_use_token_for(
                    "ann@example.com",
                    Purpose::ResetPassword,
                    Duration::from_secs(600),
                )
                .unwrap()
                .unwrap(),
        );
    }
    assert_eq!(
        db.auth().redeem(&verify, Purpose::VerifyEmail).unwrap(),
        Some(ann)
    );
    // The oldest resets went, the newest work.
    assert_eq!(
        db.auth()
            .redeem(&resets[0], Purpose::ResetPassword)
            .unwrap(),
        None
    );
    assert_eq!(
        db.auth()
            .redeem(resets.last().unwrap(), Purpose::ResetPassword)
            .unwrap(),
        Some(ann)
    );
}

/// One account that lists its own sessions until its budget is used up
/// A lock-out by wrong passwords, reached through one of an account's two
/// identifiers, ends with a new password at once, for that identifier and
/// the other, also when the lock-out was read back from a checkpoint after
/// a clean restart, and stays ended after the next one.
#[test]
fn test_a_new_password_ends_an_identifiers_lock_out() {
    let t = TempDir::new("reset-lockout");
    let open = || Database::open(&t.0).unwrap();
    let new = "a brand new password";
    for restart in [false, true] {
        let _ = std::fs::remove_dir_all(&t.0);
        let mut db = open();
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        db.auth().add_identifier(ann, "ann@example.org").unwrap();
        for _ in 0..10 {
            let _ = db
                .auth()
                .verify_password("ann@example.com", "wrong")
                .unwrap();
        }
        assert!(locked(
            &db.auth()
                .verify_password("ann@example.com", PASSWORD)
                .unwrap()
        ));
        if restart {
            drop(db);
            db = open();
            assert!(locked(
                &db.auth()
                    .verify_password("ann@example.com", PASSWORD)
                    .unwrap()
            ));
        }
        let hashed = db.auth().hash_password(new).unwrap();
        db.auth().set_password(ann, &hashed).unwrap();
        for identifier in ["ann@example.com", "ann@example.org"] {
            assert_eq!(
                db.auth().verify_password(identifier, new).unwrap(),
                PasswordCheck::Verified(ann),
                "{identifier}, restart {restart}"
            );
        }
        drop(db);
        let db = open();
        assert_eq!(
            db.auth().verify_password("ann@example.com", new).unwrap(),
            PasswordCheck::Verified(ann),
            "after the next restart, restart {restart}"
        );
    }
}

/// leaves every other account's listings working.
#[test]
fn test_one_accounts_listings_leave_anothers() {
    let t = TempDir::new("listings");
    let db = Database::open(&t.0).unwrap();
    db.set_realm_policy("users", RealmPolicy::new().listing_budget(5))
        .unwrap();
    let mallory = db.auth().sign_up("mallory@example.com", PASSWORD).unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let into = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis()
        % 60_000;
    if into > 45_000 {
        std::thread::sleep(Duration::from_millis(60_100 - into as u64));
    }
    let mut refused = false;
    for _ in 0..10 {
        refused |= db.auth().sessions(mallory).is_err();
    }
    assert!(refused);
    assert!(db.auth().sessions(ann).is_ok());
    assert!(db.auth().api_keys(ann).is_ok());
}

/// A slot of the data key file whose account id was damaged makes the read
/// of that account fail, instead of reading as an account that does not
/// exist.
#[test]
fn test_a_damaged_key_slot_fails_the_read() {
    let t = TempDir::new("key-slot");
    let ann = {
        let db = Database::open(&t.0).unwrap();
        db.auth().sign_up("ann@example.com", PASSWORD).unwrap()
    };
    let path = t.0.join("auth").join("account-keys");
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[16] ^= 1;
    std::fs::write(&path, bytes).unwrap();
    if let Ok(db) = Database::open(&t.0) {
        assert!(matches!(
            db.auth().account(ann),
            Err(nex_db::Error::Corrupt { .. })
        ));
        assert!(
            db.auth()
                .verify_password("ann@example.com", PASSWORD)
                .is_err()
        );
    }
}

/// A damaged data key slot (its account id, or its sealed key) is put back
/// from a backup taken before the damage, and only after the checks hold:
/// the account signs in again and the others are untouched. A slot that
/// is whole, or another account's, is refused.
#[test]
fn test_a_damaged_key_slot_is_put_back_from_a_backup() {
    for (name, byte) in [("id", 16), ("sealed", 16 + 40)] {
        let t = TempDir::new(&format!("repair-{name}"));
        let later = t.0.join("later");
        let backup = t.0.join("backup");
        let (ann, bob) = {
            let db = Database::open(t.0.join("db")).unwrap();
            let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
            let bob = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
            let _ = db.backup(&backup).unwrap();
            (ann, bob)
        };
        let path = t.0.join("db").join("auth").join("account-keys");
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[byte] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        let db = Database::open(t.0.join("db")).unwrap();
        let signs_in = |who: &str| {
            matches!(
                db.auth().verify_password(who, PASSWORD),
                Ok(PasswordCheck::Verified(_))
            )
        };
        assert!(!signs_in("ann@example.com"), "{name}");
        assert!(signs_in("bob@example.com"), "{name}");
        // A later backup into the same directory refuses, so it keeps its
        // whole copy; a first one into another directory is taken.
        let copy = backup.join("base").join("auth").join("account-keys");
        let whole = std::fs::read(&copy).unwrap();
        assert!(matches!(
            db.backup(&backup),
            Err(nex_db::Error::Corrupt { .. })
        ));
        assert_eq!(std::fs::read(&copy).unwrap(), whole);
        let _ = db.backup(&later).unwrap();
        // A whole slot is never written over.
        assert!(matches!(
            db.auth().repair_data_key_slot(bob, &backup),
            Err(nex_db::Error::Invalid { .. })
        ));
        assert_eq!(db.auth().repair_data_key_slot(ann, &backup).unwrap(), 0);
        assert!(signs_in("ann@example.com"), "{name}");
        assert!(signs_in("bob@example.com"), "{name}");
        assert!(matches!(
            db.auth().repair_data_key_slot(ann, &backup),
            Err(nex_db::Error::Invalid { .. })
        ));
        // Whole again: both backups go on.
        let _ = db.backup(&backup).unwrap();
        let _ = db.backup(&later).unwrap();
        drop(db);
        let db = Database::open(t.0.join("db")).unwrap();
        assert!(matches!(
            db.auth().verify_password("ann@example.com", PASSWORD),
            Ok(PasswordCheck::Verified(account)) if account == ann
        ));
        let mut key = [9u8; 32];
        db.rekey(nex_db::Keys::secret(&mut key)).unwrap();
    }
}

/// An account whose data key slot is damaged, with no backup to put it
/// back from, is still erased by its id: its identifiers are free again and
/// its rows are gone.
#[test]
fn test_an_account_whose_key_is_lost_is_erased_by_id() {
    for (name, byte) in [("id", 16), ("sealed", 16 + 40)] {
        let t = TempDir::new(&format!("erase-lost-{name}"));
        let ann = {
            let db = Database::open(&t.0).unwrap();
            let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
            let _ = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
            ann
        };
        let path = t.0.join("auth").join("account-keys");
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[byte] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        let db = Database::open(&t.0).unwrap();
        assert!(matches!(
            db.auth().account(ann),
            Err(nex_db::Error::Corrupt { .. })
        ));
        db.commit(|tx| tx.auth().erase_account(ann)).unwrap();
        assert!(db.auth().account(ann).unwrap().is_none());
        let again = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        assert_ne!(again, ann);
        assert!(matches!(
            db.auth()
                .verify_password("bob@example.com", PASSWORD)
                .unwrap(),
            PasswordCheck::Verified(_)
        ));
        // The damaged slot was the erased account's, its id damaged or its
        // key: cleared either way, so the re-key goes on.
        let mut key = [9u8; 32];
        db.rekey(nex_db::Keys::secret(&mut key)).unwrap();
    }
}

/// A backup whose own slot is damaged, or one taken before a re-key, is
/// refused, naming why, and the live slot is left as it was.
#[test]
fn test_a_slot_is_not_put_back_from_a_bad_or_older_backup() {
    let t = TempDir::new("repair-bad");
    let (damaged, older) = (t.0.join("damaged"), t.0.join("older"));
    let ann = {
        let db = Database::open(t.0.join("db")).unwrap();
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let _ = db.backup(&older).unwrap();
        let mut key = [9u8; 32];
        db.rekey(nex_db::Keys::secret(&mut key)).unwrap();
        let _ = db.backup(&damaged).unwrap();
        ann
    };
    let flip = |path: std::path::PathBuf| {
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[16 + 40] ^= 1;
        std::fs::write(&path, bytes).unwrap();
    };
    flip(damaged.join("base").join("auth").join("account-keys"));
    let live = t.0.join("db").join("auth").join("account-keys");
    flip(live.clone());
    let before = std::fs::read(&live).unwrap();
    let mut key = [9u8; 32];
    let db = Database::builder(t.0.join("db"))
        .keys(nex_db::Keys::secret(&mut key))
        .open()
        .unwrap();
    for (backup, why) in [
        (&damaged, "the copy's slot for the account does not open"),
        (
            &older,
            "the copy is under another key generation (taken before a re-key)",
        ),
    ] {
        match db.auth().repair_data_key_slot(ann, backup) {
            Err(nex_db::Error::Invalid { reason, .. }) => assert_eq!(reason, why),
            other => panic!("{other:?}"),
        }
    }
    drop(db);
    assert_eq!(std::fs::read(&live).unwrap(), before);
}

/// A re-key with one damaged data key slot fails before it changes
/// anything: writes go on, the other accounts sign in, and the database
/// opens again with the key it had.
#[test]
fn test_a_rekey_refuses_a_damaged_key_slot_and_changes_nothing() {
    let t = TempDir::new("rekey-slot");
    {
        let db = Database::open(&t.0).unwrap();
        for who in ["ann@example.com", "bob@example.com", "cy@example.com"] {
            let _ = db.auth().sign_up(who, PASSWORD).unwrap();
        }
    }
    let path = t.0.join("auth").join("account-keys");
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[16] ^= 1;
    std::fs::write(&path, bytes).unwrap();
    let Ok(db) = Database::open(&t.0) else {
        return;
    };
    let mut key = [9u8; 32];
    assert!(matches!(
        db.rekey(nex_db::Keys::secret(&mut key)),
        Err(nex_db::Error::Corrupt { .. })
    ));
    assert_eq!(db.key_status().unwrap().generation(), 0);
    db.compact().unwrap();
    assert_eq!(db.health(), nex_db::Health::Ready);
    let _ = db.auth().sign_up("dan@example.com", PASSWORD).unwrap();
    assert!(matches!(
        db.auth()
            .verify_password("bob@example.com", PASSWORD)
            .unwrap(),
        PasswordCheck::Verified(_)
    ));
    drop(db);
    let db = Database::open(&t.0).unwrap();
    assert!(matches!(
        db.auth()
            .verify_password("dan@example.com", PASSWORD)
            .unwrap(),
        PasswordCheck::Verified(_)
    ));
}
