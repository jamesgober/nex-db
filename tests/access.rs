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
    AccountId, ApiKeyCheck, Database, Error, Observer, PasswordCheck, Purpose, RealmPolicy,
    RestorePoint, SecurityEvent, SessionSpec, SignIn, Standing, StorageEvent, Validation,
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

/// Each data key slot a backup reported damaged: its number, and whether
/// the backup's copy kept its earlier bytes.
#[derive(Clone, Default)]
struct Slots(Arc<Mutex<Vec<(u32, bool)>>>);

impl Observer for Slots {
    fn on_storage_event(&self, event: &StorageEvent) {
        if let StorageEvent::DataKeySlotDamaged { slot, kept, .. } = event {
            self.0.lock().unwrap().push((*slot, *kept));
        }
    }
}

impl Slots {
    fn take(&self) -> Vec<(u32, bool)> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

/// The live data key file of the database at `dir`.
fn key_file(dir: &std::path::Path) -> PathBuf {
    dir.join("auth").join("account-keys")
}

/// The number of the slot that names `account` in the file at `path`.
fn slot_of(path: &std::path::Path, account: AccountId) -> usize {
    let bytes = std::fs::read(path).unwrap();
    (0..(bytes.len() - 16) / 96)
        .find(|n| bytes[16 + n * 96..32 + n * 96] == account.as_bytes()[..])
        .unwrap()
}

/// Flip a bit at `at` of slot `n` of the file at `path`.
fn flip(path: &std::path::Path, n: usize, at: usize) {
    let mut bytes = std::fs::read(path).unwrap();
    bytes[16 + n * 96 + at] ^= 1;
    std::fs::write(path, bytes).unwrap();
}

fn signs_in(db: &Database, who: &str) -> bool {
    matches!(
        db.auth().verify_password(who, PASSWORD),
        Ok(PasswordCheck::Verified(_))
    )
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
            Err(nex_db::Error::Unreadable { .. })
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
        // What the damaged slot answers says the database keeps running
        // and sends no one to a backup; the re-key changes nothing.
        let mut key = [8u8; 32];
        for err in [
            db.auth().account(ann).unwrap_err(),
            db.auth()
                .verify_password("ann@example.com", PASSWORD)
                .unwrap_err(),
            db.rekey(nex_db::Keys::secret(&mut key)).unwrap_err(),
        ] {
            let text = err.to_string();
            assert!(
                matches!(err, nex_db::Error::Unreadable { .. }),
                "{name}: {text}"
            );
            assert!(
                text.contains("The database keeps running"),
                "{name}: {text}"
            );
            assert!(text.contains("Do not restore a backup"), "{name}: {text}");
            assert!(!text.contains("stays closed"), "{name}: {text}");
        }
        // A later backup into the same directory is taken and keeps the
        // slot whole in its copy; a first one into another directory is
        // taken too.
        let copy = backup.join("base").join("auth").join("account-keys");
        let whole = std::fs::read(&copy).unwrap();
        let _ = db.backup(&backup).unwrap();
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

/// A repair never writes over a slot that is not the account's: not for an
/// account erased since, whose slot another account took, nor when the
/// live slot names another stored account.
#[test]
fn test_a_repair_writes_over_no_other_accounts_slot() {
    let t = TempDir::new("repair-other");
    let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
    let (ann, bob) = {
        let db = Database::open(&dir).unwrap();
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let _ = db.backup(&backup).unwrap();
        db.auth().erase_account(ann).unwrap();
        let bob = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
        (ann, bob)
    };
    let before = std::fs::read(key_file(&dir)).unwrap();
    let db = Database::open(&dir).unwrap();
    assert!(matches!(
        db.auth().repair_data_key_slot(ann, &backup),
        Err(nex_db::Error::Invalid { .. })
    ));
    drop(db);
    assert_eq!(std::fs::read(key_file(&dir)).unwrap(), before);
    let db = Database::open(&dir).unwrap();
    assert!(signs_in(&db, "bob@example.com"));
    assert!(db.auth().account(bob).unwrap().is_some());
    drop(db);

    // Two damaged slots: bob's id, and ann's slot whole but for its id,
    // which now names bob, and its sealed key. Ann's slot names a stored
    // account, and is left as it is.
    let t = TempDir::new("repair-named");
    let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
    let (ann, bob) = {
        let db = Database::open(&dir).unwrap();
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let bob = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
        let _ = db.backup(&backup).unwrap();
        (ann, bob)
    };
    let path = key_file(&dir);
    let (n, m) = (slot_of(&path, ann), slot_of(&path, bob));
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[16 + m * 96] ^= 1;
    bytes[16 + n * 96..32 + n * 96].copy_from_slice(bob.as_bytes());
    bytes[16 + n * 96 + 40] ^= 1;
    std::fs::write(&path, &bytes).unwrap();
    let db = Database::open(&dir).unwrap();
    match db.auth().repair_data_key_slot(ann, &backup) {
        Err(nex_db::Error::Invalid { reason, .. }) => {
            assert_eq!(reason, "the live slot names another account");
        }
        other => panic!("{other:?}"),
    }
    drop(db);
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
}

/// On a promoted replica, whose slots are numbered apart from its
/// primary's, a damaged slot is put back from the primary's backup into the
/// replica's own slot of the account, by its id or by its sealed key, and
/// no other slot is touched.
#[cfg(feature = "content")]
#[test]
fn test_a_slot_is_put_back_on_a_replica_numbered_apart() {
    for (name, at) in [("sealed", 40), ("id", 0)] {
        let t = TempDir::new(&format!("repair-replica-{name}"));
        let primary = Database::open(t.0.join("primary")).unwrap();
        let _ = primary
            .auth()
            .sign_up("seed@example.com", PASSWORD)
            .unwrap();
        let _ = primary.backup(t.0.join("seed")).unwrap();
        let replica_dir = t.0.join("replica");
        let _ = nex_db::restore(t.0.join("seed"), &replica_dir, RestorePoint::Latest).unwrap();
        let replica = nex_db::open_replica(&replica_dir).unwrap();
        let follow = |replica: &nex_db::Replica| loop {
            let mut shipment = Vec::new();
            let shipped = primary.ship(replica.position(), &mut shipment).unwrap();
            if replica.receive(&mut shipment.as_slice()).unwrap() == primary.position() {
                let _ = shipped;
                break;
            }
        };
        // Erased before it ships: its slot on the primary is free again,
        // and ann takes the next one there, the one before it here.
        let gone = primary
            .auth()
            .sign_up("gone@example.com", PASSWORD)
            .unwrap();
        let ann = primary.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        primary.auth().erase_account(gone).unwrap();
        follow(&replica);
        let _ = primary.auth().sign_up("dan@example.com", PASSWORD).unwrap();
        follow(&replica);
        let _ = primary.backup(t.0.join("backup")).unwrap();
        drop(replica);
        drop(primary);
        let path = key_file(&replica_dir);
        let n = slot_of(&path, ann);
        assert_ne!(n, slot_of(&key_file(&t.0.join("primary")), ann));
        flip(&path, n, at);
        let damaged = std::fs::read(&path).unwrap();
        let db = Database::open(&replica_dir).unwrap();
        assert!(!signs_in(&db, "ann@example.com"), "{name}");
        let repaired = db
            .auth()
            .repair_data_key_slot(ann, t.0.join("backup"))
            .unwrap();
        assert_eq!(repaired as usize, n, "{name}");
        assert!(signs_in(&db, "ann@example.com"), "{name}");
        assert!(signs_in(&db, "dan@example.com"), "{name}");
        assert!(signs_in(&db, "seed@example.com"), "{name}");
        drop(db);
        let now = std::fs::read(&path).unwrap();
        for m in (0..(now.len() - 16) / 96).filter(|&m| m != n) {
            let slot = 16 + m * 96..16 + (m + 1) * 96;
            assert_eq!(now[slot.clone()], damaged[slot], "{name}: slot {m}");
        }
    }
}

/// An erasure of an account whose slot is damaged that does not commit
/// changes nothing: the slot can still be put back.
#[test]
fn test_an_erasure_that_does_not_commit_leaves_a_damaged_slot() {
    let t = TempDir::new("erase-undone");
    let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
    let ann = {
        let db = Database::open(&dir).unwrap();
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let _ = db.backup(&backup).unwrap();
        ann
    };
    let path = key_file(&dir);
    flip(&path, slot_of(&path, ann), 0);
    let damaged = std::fs::read(&path).unwrap();
    let db = Database::open(&dir).unwrap();
    let undone: Result<(), nex_db::Error> = db.commit(|tx| {
        tx.auth().erase_account(ann)?;
        Err(nex_db::Error::Conflict)
    });
    assert!(matches!(undone, Err(nex_db::Error::Conflict)));
    assert_eq!(std::fs::read(&path).unwrap(), damaged);
    let _ = db.auth().repair_data_key_slot(ann, &backup).unwrap();
    assert!(signs_in(&db, "ann@example.com"));
}

/// A later backup with a damaged slot is taken: its copy keeps the slot's
/// earlier bytes when they are the account's, so a restore from it gives
/// the account its key and holds the accounts made since; the damage is
/// reported.
#[test]
fn test_a_later_backup_keeps_a_damaged_slot_whole_in_its_copy() {
    let t = TempDir::new("backup-keeps");
    let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
    let slots = Slots::default();
    let open = || {
        Database::builder(&dir)
            .observer(slots.clone())
            .open()
            .unwrap()
    };
    let ann = {
        let db = open();
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let _ = db.backup(&backup).unwrap();
        ann
    };
    let path = key_file(&dir);
    let n = slot_of(&path, ann);
    flip(&path, n, 40);
    let new = {
        let db = open();
        let new = db.auth().sign_up("new@example.com", PASSWORD).unwrap();
        let _ = db.backup(&backup).unwrap();
        new
    };
    assert_eq!(slots.take(), [(n as u32, true)]);
    let restored = t.0.join("restored");
    let _ = nex_db::restore(&backup, &restored, RestorePoint::Latest).unwrap();
    let db = Database::open(&restored).unwrap();
    assert!(db.auth().account(new).unwrap().is_some());
    assert!(signs_in(&db, "ann@example.com"));
    assert!(signs_in(&db, "new@example.com"));
    drop(db);
}

/// A backup's data key file left only under its `.next` name (a crash
/// while it was replaced, on FAT or exFAT) is the copy: the backup restores
/// whole and takes a later backup. On Unix a link under that name is
/// refused, as under the plain one.
#[test]
fn test_a_backups_key_file_left_under_its_next_name_is_the_copy() {
    let t = TempDir::new("backup-next");
    let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
    let db = Database::open(&dir).unwrap();
    let _ = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let _ = db.backup(&backup).unwrap();
    let copy = backup.join("base").join("auth").join("account-keys");
    let next = backup.join("base").join("auth").join("account-keys.next");
    std::fs::rename(&copy, &next).unwrap();
    let restored = t.0.join("restored");
    let _ = nex_db::restore(&backup, &restored, RestorePoint::Latest).unwrap();
    let again = Database::open(&restored).unwrap();
    assert!(signs_in(&again, "ann@example.com"));
    drop(again);
    assert!(
        next.exists() && !copy.exists(),
        "a restore writes no backup file"
    );
    let _ = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
    let _ = db.backup(&backup).unwrap();
    let restored = t.0.join("restored-later");
    let _ = nex_db::restore(&backup, &restored, RestorePoint::Latest).unwrap();
    let again = Database::open(&restored).unwrap();
    assert!(signs_in(&again, "ann@example.com"));
    assert!(signs_in(&again, "bob@example.com"));
    drop(again);
    #[cfg(unix)]
    {
        let elsewhere = t.0.join("elsewhere");
        std::fs::rename(&copy, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &next).unwrap();
        assert!(matches!(
            nex_db::restore(&backup, t.0.join("linked"), RestorePoint::Latest),
            Err(nex_db::Error::Invalid {
                field: "backup",
                ..
            })
        ));
    }
    drop(db);
}

/// A damaged slot whose account was erased since: a later backup into a
/// directory that holds the slot whole copies the live file (the slot
/// cleared), so the erased account's key never comes back from it.
#[test]
fn test_a_later_backup_keeps_no_slot_of_an_account_erased_since() {
    let t = TempDir::new("backup-erased");
    let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
    let slots = Slots::default();
    let open = || {
        Database::builder(&dir)
            .observer(slots.clone())
            .open()
            .unwrap()
    };
    let ann = {
        let db = open();
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let _ = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
        let _ = db.backup(&backup).unwrap();
        ann
    };
    let path = key_file(&dir);
    let n = slot_of(&path, ann);
    flip(&path, n, 40);
    {
        let db = open();
        db.auth().erase_account(ann).unwrap();
        let _ = db.backup(&backup).unwrap();
    }
    assert!(slots.take().iter().all(|&(_, kept)| !kept));
    let copy = backup.join("base").join("auth").join("account-keys");
    let live = std::fs::read(&path).unwrap();
    assert_eq!(std::fs::read(&copy).unwrap(), live);
    let restored = t.0.join("restored");
    let _ = nex_db::restore(&backup, &restored, RestorePoint::Latest).unwrap();
    let db = Database::open(&restored).unwrap();
    assert!(db.auth().account(ann).unwrap().is_none());
    assert!(!signs_in(&db, "ann@example.com"));
    assert!(signs_in(&db, "bob@example.com"));
    drop(db);
}

/// While sealed, a later backup is refused when a slot one account held in
/// the directory's copy holds other bytes now, and taken when none does;
/// a first backup into a new directory is taken either way. The refusal
/// comes before the backup writes anything: the directory is byte for byte
/// as it was, though commits were made since, and it still restores to its
/// last commit.
#[test]
fn test_a_sealed_backup_never_replaces_a_slot_it_cannot_check() {
    let t = TempDir::new("sealed-backup");
    let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
    let open = |at: &std::path::Path| {
        Database::builder(at)
            .keys(nex_db::Keys::file(t.0.join("root.key")))
            .open()
            .unwrap()
    };
    let (ann, last) = {
        let db = open(&dir);
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let _ = db.backup(&backup).unwrap();
        db.seal().unwrap();
        let last = db.backup(&backup).unwrap();
        (ann, last)
    };
    let path = key_file(&dir);
    flip(&path, slot_of(&path, ann), 40);
    let db = open(&dir);
    db.seal().unwrap();
    // Commits the backup would append: content goes on while sealed.
    #[cfg(feature = "content")]
    for n in 0..3 {
        let _ = db
            .content()
            .create(nex_db::Entity::new("page").path(format!("/p{n}")))
            .unwrap();
    }
    #[cfg(feature = "content")]
    assert!(db.position() > last.position());
    let before = files_of(&backup);
    match db.backup(&backup) {
        Err(nex_db::Error::Invalid { reason, .. }) => assert!(reason.contains("unseal first")),
        other => panic!("{other:?}"),
    }
    assert_eq!(files_of(&backup), before);
    let restored = t.0.join("restored");
    let at = nex_db::restore(&backup, &restored, RestorePoint::Latest).unwrap();
    assert_eq!(at, last.position());
    {
        let copy = open(&restored);
        if copy.is_sealed() {
            copy.unseal().unwrap();
        }
        assert!(signs_in(&copy, "ann@example.com"));
    }
    let _ = db.backup(t.0.join("new")).unwrap();
    db.unseal().unwrap();
    let _ = db.auth().repair_data_key_slot(ann, &backup).unwrap();
    assert!(signs_in(&db, "ann@example.com"));
}

/// Every file under `dir`, by its path, with its bytes.
fn files_of(dir: &std::path::Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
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

/// Set every byte of slot `n` of the file at `path` to `byte`.
fn fill(path: &std::path::Path, n: usize, byte: u8) {
    let mut bytes = std::fs::read(path).unwrap();
    bytes[16 + n * 96..16 + (n + 1) * 96].fill(byte);
    std::fs::write(path, bytes).unwrap();
}

/// Slot `n` of the file at `path`.
fn slot_bytes(path: &std::path::Path, n: usize) -> Vec<u8> {
    std::fs::read(path).unwrap()[16 + n * 96..16 + (n + 1) * 96].to_vec()
}

/// A database with ann and bob, backed up once into `backup`, and ann's
/// slot number and its whole bytes as the backup holds them.
fn backed_up(dir: &std::path::Path, backup: &std::path::Path) -> (AccountId, usize, Vec<u8>) {
    let db = Database::open(dir).unwrap();
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let _ = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
    let _ = db.backup(backup).unwrap();
    let n = slot_of(&key_file(dir), ann);
    let copy = backup.join("base").join("auth").join("account-keys");
    (ann, n, slot_bytes(&copy, n))
}

/// A slot damaged in every byte (its account id and its sealed key alike)
/// keeps the directory's whole copy at the next backup, which a repair
/// then puts back: nobody else can have held the slot while its account
/// is stored with no other slot.
#[test]
fn test_a_later_backup_keeps_the_copy_of_a_slot_damaged_in_every_byte() {
    let t = TempDir::new("backup-garbled");
    let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
    let (ann, n, whole) = backed_up(&dir, &backup);
    fill(&key_file(&dir), n, 0xA5);
    let slots = Slots::default();
    let db = Database::builder(&dir)
        .observer(slots.clone())
        .open()
        .unwrap();
    let _ = db.backup(&backup).unwrap();
    assert_eq!(slots.take(), [(u32::try_from(n).unwrap(), true)]);
    let copy = backup.join("base").join("auth").join("account-keys");
    assert_eq!(slot_bytes(&copy, n), whole);
    let _ = db.auth().repair_data_key_slot(ann, &backup).unwrap();
    assert!(signs_in(&db, "ann@example.com"));
    assert!(signs_in(&db, "bob@example.com"));
}

/// A slot of a stored account that reads as zeros (a zeroed sector) is
/// damage, not a free slot: the next backup keeps the directory's copy and
/// reports it, and a repair puts it back.
#[test]
fn test_a_zeroed_slot_of_a_stored_account_is_kept_and_repaired() {
    let t = TempDir::new("backup-zeroed");
    let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
    let (ann, n, whole) = backed_up(&dir, &backup);
    fill(&key_file(&dir), n, 0);
    let slots = Slots::default();
    let db = Database::builder(&dir)
        .observer(slots.clone())
        .open()
        .unwrap();
    assert!(!signs_in(&db, "ann@example.com"));
    let _ = db.backup(&backup).unwrap();
    assert_eq!(slots.take(), [(u32::try_from(n).unwrap(), true)]);
    let copy = backup.join("base").join("auth").join("account-keys");
    assert_eq!(slot_bytes(&copy, n), whole);
    let _ = db.auth().repair_data_key_slot(ann, &backup).unwrap();
    assert!(signs_in(&db, "ann@example.com"));
}

/// A zeroed slot of a stored account stops a re-key, as a damaged one
/// does: after the switch no backup could repair it.
#[test]
fn test_a_zeroed_slot_of_a_stored_account_stops_a_rekey() {
    let t = TempDir::new("rekey-zeroed");
    let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
    let (ann, n, _) = backed_up(&dir, &backup);
    fill(&key_file(&dir), n, 0);
    let db = Database::open(&dir).unwrap();
    let mut key = [9u8; 32];
    assert!(matches!(
        db.rekey(nex_db::Keys::secret(&mut key)),
        Err(nex_db::Error::Unreadable { .. })
    ));
    let _ = db.auth().repair_data_key_slot(ann, &backup).unwrap();
    assert!(signs_in(&db, "ann@example.com"));
}

/// A sign-up does not take a zeroed slot of a stored account, though it
/// reads as free: the slot stays for the repair.
#[test]
fn test_a_sign_up_does_not_take_a_zeroed_slot_of_a_stored_account() {
    let t = TempDir::new("signup-zeroed");
    let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
    let (ann, n, _) = backed_up(&dir, &backup);
    fill(&key_file(&dir), n, 0);
    let db = Database::open(&dir).unwrap();
    let carol = db.auth().sign_up("carol@example.com", PASSWORD).unwrap();
    assert_ne!(slot_of(&key_file(&dir), carol), n);
    let _ = db.auth().repair_data_key_slot(ann, &backup).unwrap();
    assert!(signs_in(&db, "ann@example.com"));
    assert!(signs_in(&db, "carol@example.com"));
}

/// A damaged slot that belongs to no account (a flipped bit in the slot of
/// an account erased since) is cleared by the re-key, which goes on; one
/// of a stored account still stops it.
#[test]
fn test_a_rekey_clears_a_damaged_slot_that_is_nobodys() {
    let t = TempDir::new("rekey-nobody");
    let ann = {
        let db = Database::open(&t.0).unwrap();
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let _ = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
        ann
    };
    let path = key_file(&t.0);
    let n = slot_of(&path, ann);
    {
        let db = Database::open(&t.0).unwrap();
        db.auth().erase_account(ann).unwrap();
    }
    flip(&path, n, 50);
    let db = Database::open(&t.0).unwrap();
    let mut key = [9u8; 32];
    db.rekey(nex_db::Keys::secret(&mut key)).unwrap();
    assert!(signs_in(&db, "bob@example.com"));
    drop(db);
    let bytes = std::fs::read(&path).unwrap();
    assert!(
        bytes[16 + n * 96..16 + (n + 1) * 96]
            .iter()
            .all(|b| *b == 0)
    );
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
            Err(nex_db::Error::Unreadable { .. })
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
        Err(nex_db::Error::Unreadable { .. })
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

/// Change the live data key file of `dir` in place, as a failing disk does
/// under a running database.
fn change_in_place(dir: &std::path::Path, f: impl FnOnce(&mut Vec<u8>)) {
    use std::io::{Seek, Write};
    let path = key_file(dir);
    let mut bytes = std::fs::read(&path).unwrap();
    f(&mut bytes);
    let mut file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    let _ = file.seek(std::io::SeekFrom::Start(0)).unwrap();
    file.write_all(&bytes).unwrap();
    file.set_len(bytes.len() as u64).unwrap();
}

fn rekey(db: &Database) -> nex_db::Result<()> {
    let mut key = [9u8; 32];
    db.rekey(nex_db::Keys::secret(&mut key))
}

/// A slot whose account id is damaged while the database runs is still
/// its account's: memory, filled at open, still maps the account to it,
/// but the re-key asks the file. It refuses, and a repair puts the slot
/// back without a restart.
#[test]
fn test_a_rekey_never_clears_a_slot_damaged_while_the_database_runs() {
    let t = TempDir::new("rekey-running");
    let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
    let (ann, n, _) = backed_up(&dir, &backup);
    let db = Database::open(&dir).unwrap();
    change_in_place(&dir, |bytes| bytes[16 + n * 96] ^= 1);
    assert!(matches!(rekey(&db), Err(nex_db::Error::Unreadable { .. })));
    let _ = db.auth().repair_data_key_slot(ann, &backup).unwrap();
    drop(db);
    let db = Database::open(&dir).unwrap();
    assert!(signs_in(&db, "ann@example.com"));
    assert!(signs_in(&db, "bob@example.com"));
}

/// The steps for a damaged slot keep the database running. An account that
/// signed in since the open has its key in memory; the repair asks whether
/// the slot on disk is whole, not whether the key can be had.
#[test]
fn test_a_repair_works_while_the_key_is_still_in_memory() {
    let t = TempDir::new("repair-cached");
    let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
    let (ann, n, _) = backed_up(&dir, &backup);
    let db = Database::open(&dir).unwrap();
    assert!(signs_in(&db, "ann@example.com"));
    change_in_place(&dir, |bytes| bytes[16 + n * 96 + 40] ^= 1);
    assert!(matches!(rekey(&db), Err(nex_db::Error::Unreadable { .. })));
    assert_eq!(
        db.auth().repair_data_key_slot(ann, &backup).unwrap(),
        u32::try_from(n).unwrap()
    );
    rekey(&db).unwrap();
}

/// A data key file that lost its end: the accounts whose slots were cut off
/// lack them. A later backup keeps their whole slots past the live file's
/// end, a re-key refuses, and a repair writes past the end.
#[test]
fn test_a_key_file_that_lost_its_end_is_kept_and_repaired() {
    let t = TempDir::new("short-file");
    let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
    let (_, _, _) = backed_up(&dir, &backup);
    let copy = backup.join("base").join("auth").join("account-keys");
    let whole = std::fs::read(&copy).unwrap();
    let bob_n = (whole.len() - 16) / 96 - 1;
    let bob = AccountId::from_bytes(whole[16 + bob_n * 96..32 + bob_n * 96].try_into().unwrap());
    change_in_place(&dir, |bytes| bytes.truncate(bytes.len() - 96));
    let slots = Slots::default();
    let db = Database::builder(&dir)
        .observer(slots.clone())
        .open()
        .unwrap();
    assert!(!signs_in(&db, "bob@example.com"));
    let _ = db.backup(&backup).unwrap();
    assert_eq!(slots.take(), [(u32::try_from(bob_n).unwrap(), true)]);
    assert_eq!(std::fs::read(&copy).unwrap(), whole);
    assert!(matches!(rekey(&db), Err(nex_db::Error::Unreadable { .. })));
    let _ = db.auth().repair_data_key_slot(bob, &backup).unwrap();
    assert!(signs_in(&db, "bob@example.com"));
    assert!(signs_in(&db, "ann@example.com"));
    rekey(&db).unwrap();
}

/// An observer that seals the database when a backup reports a damaged
/// slot: the event comes once the backup has let go of its locks, so the
/// seal returns and commits go on.
#[cfg(feature = "content")]
#[test]
fn test_an_observer_may_seal_on_a_damaged_slot() {
    use std::sync::{OnceLock, mpsc};
    struct Alarm {
        db: Arc<OnceLock<Database>>,
        sealed: Mutex<mpsc::Sender<bool>>,
    }
    impl Observer for Alarm {
        fn on_storage_event(&self, event: &StorageEvent) {
            if let StorageEvent::DataKeySlotDamaged { .. } = event {
                let ok = self.db.get().unwrap().seal().is_ok();
                let _ = self.sealed.lock().unwrap().send(ok);
            }
        }
    }
    let t = TempDir::new("observer-seals");
    let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
    let (_, n, _) = backed_up(&dir, &backup);
    fill(&key_file(&dir), n, 0xA5);
    let (sealed, wait) = mpsc::channel();
    let slot = Arc::new(OnceLock::new());
    let db = Database::builder(&dir)
        .observer(Alarm {
            db: Arc::clone(&slot),
            sealed: Mutex::new(sealed),
        })
        .open()
        .unwrap();
    let _ = slot.set(db);
    let held = Arc::clone(&slot);
    let to = backup.clone();
    let backing_up = std::thread::spawn(move || held.get().unwrap().backup(&to).map(drop));
    assert_eq!(wait.recv_timeout(Duration::from_secs(20)), Ok(true));
    backing_up.join().unwrap().unwrap();
    let db = slot.get().unwrap();
    assert!(db.is_sealed());
    // Answered, not held up: content is sealed with the rest.
    let put = db
        .content()
        .create(nex_db::Entity::new("page").path("/after"));
    assert!(matches!(put, Ok(_) | Err(nex_db::Error::Sealed)), "{put:?}");
}

/// No byte of an API key row keeps the database closed after an erasure
/// that reads every key row: the key generation's bytes among them, which
/// read as a key not held.
#[test]
fn test_no_byte_of_an_api_key_row_stops_an_erasure_or_the_open() {
    for at in 0..8 {
        let t = TempDir::new("key-row-byte");
        let dir = t.0.join("db");
        let bob = {
            let db = Database::open(&dir).unwrap();
            let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
            let bob = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
            let _ = db.auth().create_api_key(ann, &["read"], None).unwrap();
            db.compact().unwrap();
            bob
        };
        {
            let store = lsm_db::Lsm::open(dir.join("auth").join("accounts")).unwrap();
            let rows: Vec<(Vec<u8>, Vec<u8>)> =
                store.scan(vec![0u8]..vec![0xffu8]).unwrap().collect();
            let (key, mut value) = rows
                .into_iter()
                .find(|(k, v)| k.get(4) == Some(&b'k') && v.len() > 40)
                .unwrap();
            value[at] ^= 1;
            store.put(key, value).unwrap();
            store.flush().unwrap();
        }
        // The store's state row tells the change at the open (0.9.57);
        // accepted as it is, the row is read as before.
        assert!(matches!(
            Database::open(&dir),
            Err(Error::WrittenByOlderVersion { .. })
        ));
        let _ = nex_db::reauthenticate(&dir, nex_db::Keys::default()).unwrap();
        {
            let db = Database::open(&dir).unwrap();
            assert!(db.auth().api_keys(bob).is_ok(), "{at}");
            db.auth().erase_account(bob).unwrap();
        }
        assert!(Database::open(&dir).is_ok(), "{at}");
    }
}

/// Accounts made and erased while later backups run never count as
/// damaged: the check reads the accounts before the key file, so one made
/// between the two is not asked about. Every backup finishes, none tells
/// of a damaged slot, and each restores with every account it holds
/// signing in.
#[test]
fn test_accounts_made_during_backups_never_count_as_damaged() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let t = TempDir::new("made-during-backups");
    let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
    let slots = Slots::default();
    let db = Database::builder(&dir)
        .observer(slots.clone())
        .open()
        .unwrap();
    let hash = db.auth().hash_password(PASSWORD).unwrap();
    let _ = db
        .auth()
        .create_account("first@example.com", &hash)
        .unwrap();
    let _ = db.backup(&backup).unwrap();
    let stop = AtomicBool::new(false);
    let made = Mutex::new(Vec::new());
    let mut copies = Vec::new();
    std::thread::scope(|scope| {
        for worker in 0..2 {
            let (db, hash, stop, made) = (&db, &hash, &stop, &made);
            let _ = scope.spawn(move || {
                let mut i = 0u32;
                while !stop.load(Ordering::Acquire) {
                    let who = format!("w{worker}-{i}@example.com");
                    let id = db.auth().create_account(&who, hash).unwrap();
                    if i % 3 == 0 {
                        db.auth().erase_account(id).unwrap();
                    } else {
                        made.lock().unwrap().push(who);
                    }
                    i += 1;
                }
            });
        }
        for round in 0..8 {
            std::thread::sleep(Duration::from_millis(30));
            let info = db.backup(&backup).unwrap();
            let into = t.0.join(format!("restored-{round}"));
            let _ = nex_db::restore(&backup, &into, RestorePoint::Latest).unwrap();
            copies.push((into, info.position()));
        }
        stop.store(true, Ordering::Release);
    });
    assert_eq!(slots.take(), []);
    let made = made.into_inner().unwrap();
    assert!(made.len() > 8, "only {} made", made.len());
    for (into, _) in copies {
        let back = Database::open(&into).unwrap();
        let mut held = 0;
        for who in &made {
            match back.auth().verify_password(who, PASSWORD) {
                Ok(PasswordCheck::Verified(_)) => held += 1,
                Ok(PasswordCheck::Failed) => {}
                other => panic!("{}: {who}: {other:?}", into.display()),
            }
        }
        assert!(held > 0, "{}", into.display());
    }
}

/// A restore to a point before an account used a recovery code and was
/// erased: the later key file holds no key of it, so its codes cannot be
/// read while the commits after the point are applied again. They are
/// taken away, the erasure runs again, and the database opens, at every
/// open, with every other account; the identifier is free again.
#[test]
fn test_a_restore_opens_after_a_used_recovery_code_and_an_erasure() {
    let t = TempDir::new("restore-code-erased");
    let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
    let point = {
        let db = Database::open(&dir).unwrap();
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let _ = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
        let codes = db.auth().new_recovery_codes(ann).unwrap();
        let code = codes.codes().next().unwrap().to_owned();
        let point = db.backup(&backup).unwrap().position();
        assert!(db.auth().use_recovery_code(ann, &code).unwrap());
        db.auth().erase_account(ann).unwrap();
        let _ = db.backup(&backup).unwrap();
        point
    };
    let into = t.0.join("restored");
    let _ = nex_db::restore(&backup, &into, RestorePoint::Position(point)).unwrap();
    for _ in 0..2 {
        let db = Database::open(&into).unwrap();
        assert!(signs_in(&db, "bob@example.com"));
        assert!(!signs_in(&db, "ann@example.com"));
    }
    let db = Database::open(&into).unwrap();
    let _ = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    assert!(signs_in(&db, "ann@example.com"));
}

/// The same restore with the account's slot damaged in the copied key
/// file, and repaired afterwards from another backup: which codes were used
/// cannot be told while the slot is damaged, so none of them works after
/// the repair, the used one included. New codes do.
#[test]
fn test_a_restore_with_a_damaged_slot_gives_no_used_recovery_code_back() {
    let t = TempDir::new("restore-code-damaged");
    let (dir, backup, other) = (t.0.join("db"), t.0.join("backup"), t.0.join("other"));
    let (ann, point, used, unused) = {
        let db = Database::open(&dir).unwrap();
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let _ = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
        let codes = db.auth().new_recovery_codes(ann).unwrap();
        let mut codes = codes.codes().map(str::to_owned);
        let (used, unused) = (codes.next().unwrap(), codes.next().unwrap());
        let point = db.backup(&backup).unwrap().position();
        assert!(db.auth().use_recovery_code(ann, &used).unwrap());
        let _ = db.backup(&backup).unwrap();
        let _ = db.backup(&other).unwrap();
        (ann, point, used, unused)
    };
    let copy = backup.join("base").join("auth").join("account-keys");
    let n = slot_of(&copy, ann);
    flip(&copy, n, 50);
    let into = t.0.join("restored");
    restore_any(&backup, &into, RestorePoint::Position(point));
    let db = Database::open(&into).unwrap();
    assert!(signs_in(&db, "bob@example.com"));
    assert!(!signs_in(&db, "ann@example.com"));
    let _ = db.auth().repair_data_key_slot(ann, &other).unwrap();
    assert!(signs_in(&db, "ann@example.com"));
    assert!(!db.auth().use_recovery_code(ann, &used).unwrap());
    assert!(!db.auth().use_recovery_code(ann, &unused).unwrap());
    let codes = db.auth().new_recovery_codes(ann).unwrap();
    let fresh = codes.codes().next().unwrap().to_owned();
    assert!(db.auth().use_recovery_code(ann, &fresh).unwrap());
    drop(db);
    let db = Database::open(&into).unwrap();
    assert!(signs_in(&db, "ann@example.com"));
    assert!(!db.auth().use_recovery_code(ann, &used).unwrap());
}

/// After a re-key and a re-key back to the first root key, a later backup
/// into a directory taken before them is refused as one from before a
/// re-key, the same as after one re-key, not as a failed check. The
/// directory is left as it was: it restores, and opens with the key it was
/// taken under; a backup into a new directory is taken.
#[test]
fn test_a_backup_from_before_a_rekey_and_back_is_refused_as_from_before_a_rekey() {
    let t = TempDir::new("rekey-and-back");
    let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
    let (first, second) = ([3u8; 32], [4u8; 32]);
    let db = Database::builder(&dir)
        .keys(nex_db::Keys::secret(&mut first.clone()))
        .open()
        .unwrap();
    let _ = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let _ = db.backup(&backup).unwrap();
    db.rekey(nex_db::Keys::secret(&mut second.clone())).unwrap();
    db.rekey(nex_db::Keys::secret(&mut first.clone())).unwrap();
    let _ = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
    let before = std::fs::read(backup.join("AUTH")).ok();
    let err = db.backup(&backup).unwrap_err();
    assert!(
        matches!(
            err,
            Error::Invalid {
                field: "backup directory",
                ..
            }
        ),
        "{err:?}"
    );
    assert!(err.to_string().contains("re-key"), "{err}");
    assert_eq!(std::fs::read(backup.join("AUTH")).ok(), before);
    let _ = db.backup(t.0.join("new")).unwrap();
    drop(db);
    let into = t.0.join("restored");
    let _ = nex_db::restore(&backup, &into, nex_db::RestorePoint::Latest).unwrap();
    let db = Database::builder(&into)
        .keys(nex_db::Keys::secret(&mut first.clone()))
        .open()
        .unwrap();
    let verified = |name| {
        matches!(
            db.auth().verify_password(name, PASSWORD),
            Ok(nex_db::PasswordCheck::Verified(_))
        )
    };
    assert!(verified("ann@example.com"));
    assert!(!verified("bob@example.com"));
}

/// Later backups into a directory taken in the same key generation are
/// taken as before: of a database never re-keyed (no key ring in the live
/// directory or the backup, generation 0), and of one re-keyed before its
/// first backup. Each restores with every account.
///
/// Directories written by earlier versions are covered by reasoning, not by
/// a fixture (none pairs a database with its backup): only a re-key moves
/// the generation a key ring's header names; the other writes of the ring
/// (retiring the previous keys, a replica's shipment key, a promotion) keep
/// it, and no ring counts as generation 0, as the state key has it. A
/// backup from before 0.9.57 holds no record and is refused as before
/// (`BackupBeforeAuthentication`).
#[test]
fn test_later_backups_in_the_same_key_generation_are_taken() {
    let (first, second) = ([3u8; 32], [4u8; 32]);
    for rekeyed in [false, true] {
        let t = TempDir::new(&format!("same-generation-{rekeyed}"));
        let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
        let db = Database::builder(&dir)
            .keys(nex_db::Keys::secret(&mut first.clone()))
            .open()
            .unwrap();
        let key = if rekeyed {
            db.rekey(nex_db::Keys::secret(&mut second.clone())).unwrap();
            second
        } else {
            first
        };
        assert_eq!(dir.join("auth").join("keyring").exists(), rekeyed);
        let _ = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let _ = db.backup(&backup).unwrap();
        for name in ["bob@example.com", "cy@example.com"] {
            let _ = db.auth().sign_up(name, PASSWORD).unwrap();
            let _ = db.backup(&backup).unwrap();
        }
        drop(db);
        let into = t.0.join("restored");
        let _ = nex_db::restore(&backup, &into, nex_db::RestorePoint::Latest).unwrap();
        let db = Database::builder(&into)
            .keys(nex_db::Keys::secret(&mut key.clone()))
            .open()
            .unwrap();
        for name in ["ann@example.com", "bob@example.com", "cy@example.com"] {
            assert!(
                matches!(
                    db.auth().verify_password(name, PASSWORD),
                    Ok(nex_db::PasswordCheck::Verified(_))
                ),
                "{rekeyed}: {name}"
            );
        }
    }
}

/// Thousands of accounts erased one after another while later backups and
/// re-keys check every slot: an account erased between the read of the
/// accounts and the read of the key file is not damage. No backup tells of
/// a damaged slot, and no re-key is refused as unreadable.
#[test]
fn test_erasures_during_backups_and_rekeys_are_not_damage() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let t = TempDir::new("erasing-during-checks");
    let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
    let slots = Slots::default();
    let db = Database::builder(&dir)
        .observer(slots.clone())
        .open()
        .unwrap();
    let hash = db.auth().hash_password(PASSWORD).unwrap();
    let mut ids: Vec<AccountId> = Vec::new();
    for batch in 0..40 {
        ids.extend(
            db.commit(|tx| {
                (0..100)
                    .map(|n| {
                        tx.auth()
                            .create_account(&format!("{batch}-{n}@example.com"), &hash)
                    })
                    .collect::<nex_db::Result<Vec<_>>>()
            })
            .unwrap(),
        );
    }
    let _ = db.backup(&backup).unwrap();
    let stop = AtomicBool::new(false);
    let mut refused = Vec::new();
    let erased = std::thread::scope(|scope| {
        let (db, stop) = (&db, &stop);
        let eraser = scope.spawn(move || {
            let mut erased = 0;
            for id in ids {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                db.auth().erase_account(id).unwrap();
                erased += 1;
            }
            erased
        });
        for _ in 0..12 {
            let _ = db.backup(&backup).unwrap();
        }
        // A backup after a re-key goes into a new directory: the re-keys
        // come last.
        for round in 1..=6u8 {
            let mut key = [round; 32];
            if let Err(err) = db.rekey(nex_db::Keys::secret(&mut key)) {
                refused.push(format!("{err:?}"));
            }
            // The previous re-key finishes at a checkpoint.
            db.compact().unwrap();
        }
        stop.store(true, Ordering::Release);
        eraser.join().unwrap()
    });
    assert!(erased > 0);
    assert_eq!(slots.take(), []);
    assert!(
        refused.iter().all(|e| !e.contains("Unreadable")),
        "{refused:?}"
    );
}

/// Two slots name ann, one of them damaged. A re-key clears the damaged one
/// as nobody's, bob signs up into it, and ann is erased: bob's slot stays,
/// as a slot given free is no longer one of ann's.
#[test]
fn test_an_erasure_never_clears_a_slot_another_account_took() {
    let t = TempDir::new("extra-slot-taken");
    let dir = t.0.join("db");
    let ann = {
        let db = Database::open(&dir).unwrap();
        db.auth().sign_up("ann@example.com", PASSWORD).unwrap()
    };
    let path = key_file(&dir);
    let mut bytes = std::fs::read(&path).unwrap();
    let mut second = bytes[16..112].to_vec();
    second[40] ^= 1;
    bytes.extend_from_slice(&second);
    std::fs::write(&path, bytes).unwrap();
    {
        let db = Database::open(&dir).unwrap();
        rekey(&db).unwrap();
        let bob = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
        assert_eq!(slot_of(&path, bob), 1);
        db.auth().erase_account(ann).unwrap();
        assert!(signs_in(&db, "bob@example.com"));
    }
    let mut key = [9u8; 32];
    let db = Database::builder(&dir)
        .keys(nex_db::Keys::secret(&mut key))
        .open()
        .unwrap();
    assert!(signs_in(&db, "bob@example.com"));
    assert!(!signs_in(&db, "ann@example.com"));
}

/// A data key file that lost its end, and a sign-up before the repair: the
/// new account takes the number of the lost slot. The next backup keeps the
/// lost slot at the end of its copy, and a repair from it, or from a backup
/// taken before the sign-up (whose number is now the new account's), writes
/// it at the end of the live file. Both accounts sign in. Once the account
/// is erased, the next backup holds no key of it.
#[test]
fn test_a_sign_up_never_takes_the_place_of_a_lost_slot_for_good() {
    for early in [false, true] {
        let t = TempDir::new("lost-end-sign-up");
        let (dir, backup, before) = (t.0.join("db"), t.0.join("backup"), t.0.join("before"));
        let bob = {
            let db = Database::open(&dir).unwrap();
            let _ = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
            let bob = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
            let _ = db.backup(&backup).unwrap();
            let _ = db.backup(&before).unwrap();
            bob
        };
        let lost = slot_of(&key_file(&dir), bob);
        change_in_place(&dir, |bytes| bytes.truncate(bytes.len() - 96));
        let slots = Slots::default();
        let db = Database::builder(&dir)
            .observer(slots.clone())
            .open()
            .unwrap();
        let carol = db.auth().sign_up("carol@example.com", PASSWORD).unwrap();
        assert_eq!(slot_of(&key_file(&dir), carol), lost);
        let _ = db.backup(&backup).unwrap();
        let copy = backup.join("base").join("auth").join("account-keys");
        let kept = slot_of(&copy, bob);
        assert_eq!(kept, lost + 1);
        assert_eq!(slots.take(), [(u32::try_from(kept).unwrap(), true)]);
        assert_eq!(slot_of(&copy, carol), lost);
        let from = if early { &before } else { &backup };
        assert_eq!(
            db.auth().repair_data_key_slot(bob, from).unwrap(),
            u32::try_from(lost + 1).unwrap()
        );
        for who in ["ann", "bob", "carol"] {
            assert!(signs_in(&db, &format!("{who}@example.com")), "{who}");
        }
        rekey(&db).unwrap();
        drop(db);
        let mut key = [9u8; 32];
        let db = Database::builder(&dir)
            .keys(nex_db::Keys::secret(&mut key))
            .open()
            .unwrap();
        for who in ["ann", "bob", "carol"] {
            assert!(signs_in(&db, &format!("{who}@example.com")), "{who}");
        }
    }
}

/// The lost slot kept at the end of a backup's copy goes once its account
/// is erased: a finished backup holds no key of an account it has erased.
#[test]
fn test_a_lost_slot_kept_at_the_end_goes_with_its_accounts_erasure() {
    let t = TempDir::new("lost-end-erased");
    let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
    let bob = {
        let db = Database::open(&dir).unwrap();
        let _ = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let bob = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
        let _ = db.backup(&backup).unwrap();
        bob
    };
    change_in_place(&dir, |bytes| bytes.truncate(bytes.len() - 96));
    let db = Database::open(&dir).unwrap();
    let _ = db.auth().sign_up("carol@example.com", PASSWORD).unwrap();
    let _ = db.backup(&backup).unwrap();
    let copy = backup.join("base").join("auth").join("account-keys");
    let has = |id: AccountId| {
        let bytes = std::fs::read(&copy).unwrap();
        (0..(bytes.len() - 16) / 96).any(|n| bytes[16 + n * 96..32 + n * 96] == id.as_bytes()[..])
    };
    assert!(has(bob));
    db.auth().erase_account(bob).unwrap();
    let _ = db.backup(&backup).unwrap();
    assert!(!has(bob));
    assert!(signs_in(&db, "carol@example.com"));
}

/// Every file under `dir`, with its bytes, in name order.
fn tree(dir: &std::path::Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(at) = todo.pop() {
        for entry in std::fs::read_dir(&at).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                todo.push(path);
            } else {
                let bytes = std::fs::read(&path).unwrap();
                out.push((path.strip_prefix(dir).unwrap().to_path_buf(), bytes));
            }
        }
    }
    out.sort();
    out
}

/// The open of a restored database refused for `account`, with its id in
/// the text.
fn refused_for(open: nex_db::Result<Database>, account: AccountId) -> bool {
    refused_at(open, account).is_some()
}

/// The position a refused open of a restored database names, when it was
/// refused for `account`, with its id and the position in the text.
fn refused_at(open: nex_db::Result<Database>, account: AccountId) -> Option<nex_db::Position> {
    match open {
        Err(
            err @ Error::RestoreRefused {
                account: a,
                position,
            },
        ) => {
            let text = err.to_string();
            (a == account
                && text.contains(&account.to_string())
                && text.contains(&format!("position {}", position.get())))
            .then_some(position)
        }
        Err(_) | Ok(_) => None,
    }
}

/// A restore whose copied key file has a damaged slot, with changes after
/// the restore point to that account (a new password, an identifier taken
/// off) and two other accounts erased, one with damage where its slot
/// was. The open is refused and names the account: nothing in the
/// restored directory or the backup changes, and opening again, or
/// restoring again into a new directory, gives the same answer. The
/// latest point, and a point after the changes, both open; there the
/// account signs in with its later password once its slot is repaired.
#[test]
fn test_a_restore_that_cannot_apply_a_later_change_is_refused() {
    let t = TempDir::new("restore-damaged-changes");
    let (dir, backup, other) = (t.0.join("db"), t.0.join("backup"), t.0.join("other"));
    let copy = backup.join("base").join("auth").join("account-keys");
    let later = "a new password for ann";
    let (ann, point, after, dave_slot) = {
        let db = Database::open(&dir).unwrap();
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let _ = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
        let carol = db.auth().sign_up("carol@example.com", PASSWORD).unwrap();
        let dave = db.auth().sign_up("dave@example.com", PASSWORD).unwrap();
        db.auth().add_identifier(ann, "ann2@example.com").unwrap();
        let point = db.backup(&backup).unwrap().position();
        let dave_slot = slot_of(&copy, dave);
        let new = db.auth().hash_password(later).unwrap();
        db.auth().set_password(ann, &new).unwrap();
        assert!(
            db.auth()
                .remove_identifier(ann, "ann2@example.com")
                .unwrap()
        );
        let after = db.position();
        db.auth().erase_account(carol).unwrap();
        db.auth().erase_account(dave).unwrap();
        let _ = db.backup(&backup).unwrap();
        let _ = db.backup(&other).unwrap();
        (ann, point, after, dave_slot)
    };
    flip(&copy, slot_of(&copy, ann), 50);
    flip(&copy, dave_slot, 50);
    // The backup's record is taken away by `restore_any` (the key file
    // was changed): the rest is compared.
    let data = |dir: &std::path::Path| -> Vec<(PathBuf, Vec<u8>)> {
        tree(dir)
            .into_iter()
            .filter(|(path, _)| {
                !path.ends_with("synced")
                    && !path.ends_with("AUTH")
                    && !path.ends_with("AUTH.pending")
            })
            .collect()
    };
    let kept = data(&backup);
    let into = t.0.join("restored");
    restore_any(&backup, &into, RestorePoint::Position(point));
    // The open recovers as any open does (the log up to the point into
    // the stores, flushed again at the close) before the replay; the
    // refused replay writes nothing: the commits it applies and the key
    // file stay as restored, and every open after gives the same answer.
    let replay = |dir: &std::path::Path| -> Vec<(PathBuf, Vec<u8>)> {
        tree(dir)
            .into_iter()
            .filter(|(path, _)| {
                (path.starts_with("core/reapply") && !path.ends_with("synced"))
                    || path.ends_with("account-keys")
            })
            .collect()
    };
    let restored = replay(&into);
    assert!(restored.len() >= 2);
    let named = refused_at(Database::open(&into), ann).unwrap();
    // The last change to ann: her identifier taken off.
    assert!(named > point && named <= after);
    for _ in 0..3 {
        assert_eq!(refused_at(Database::open(&into), ann), Some(named));
        assert!(replay(&into) == restored, "the refused replay wrote");
    }
    let again = t.0.join("again");
    restore_any(&backup, &again, RestorePoint::Position(point));
    assert!(refused_for(Database::open(&again), ann));
    // What a restore reads stays as it was (each log's `synced` length
    // mark is written by every restore, as in earlier versions).
    assert!(data(&backup) == kept, "the backup changed");
    let in_with = |db: &Database, password: &str| {
        matches!(
            db.auth().verify_password("ann@example.com", password),
            Ok(PasswordCheck::Verified(_))
        )
    };
    for (name, at) in [
        ("latest", RestorePoint::Latest),
        ("named", RestorePoint::Position(named)),
        ("after", RestorePoint::Position(after)),
    ] {
        let to = t.0.join(name);
        restore_any(&backup, &to, at);
        let db = Database::open(&to).unwrap();
        assert!(signs_in(&db, "bob@example.com"), "{name}");
        assert!(!signs_in(&db, "carol@example.com"), "{name}");
        assert!(!signs_in(&db, "dave@example.com"), "{name}");
        assert!(!in_with(&db, later), "{name}");
        let _ = db.auth().repair_data_key_slot(ann, &other).unwrap();
        assert!(in_with(&db, later), "{name}");
        assert!(!signs_in(&db, "ann@example.com"), "{name}");
        let _ = db.auth().sign_up("ann2@example.com", PASSWORD).unwrap();
        let _ = db.auth().sign_up("carol@example.com", PASSWORD).unwrap();
        let _ = db.auth().sign_up("dave@example.com", PASSWORD).unwrap();
    }
}

/// What a test does to ann's slot in the backup's copy of the key file.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Slot {
    /// Left as the backup copied it (cleared by an erasure after the
    /// point, or whole).
    AsCopied,
    /// Where it was at the point: it names ann and does not open.
    Damaged,
}

/// A restore to a point from a backup whose copied key file has the slot
/// of `ann` (the first account made) as `slot` says, after `later` ran
/// past the point: the restored directory, a backup with the slot whole,
/// and ann.
fn restored_with(
    t: &TempDir,
    slot: Slot,
    at_point: impl FnOnce(&Database, AccountId),
    later: impl FnOnce(&Database, AccountId),
) -> (PathBuf, PathBuf, AccountId) {
    let (dir, backup, other) = (t.0.join("db"), t.0.join("backup"), t.0.join("other"));
    let copy = backup.join("base").join("auth").join("account-keys");
    let (ann, point, n) = {
        let db = Database::open(&dir).unwrap();
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let _ = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
        at_point(&db, ann);
        let point = db.backup(&backup).unwrap().position();
        let n = slot_of(&copy, ann);
        later(&db, ann);
        let _ = db.backup(&backup).unwrap();
        let _ = db.backup(&other).unwrap();
        (ann, point, n)
    };
    if slot == Slot::Damaged {
        let mut bytes = std::fs::read(&copy).unwrap();
        bytes[16 + n * 96..32 + n * 96].copy_from_slice(ann.as_bytes());
        bytes[16 + n * 96 + 50] ^= 1;
        std::fs::write(&copy, bytes).unwrap();
    }
    let into = t.0.join("restored");
    restore_any(&backup, &into, RestorePoint::Position(point));
    (into, other, ann)
}

/// Restore `backup` to `point`. A backup whose key file a test changed is
/// refused by its record (0.9.57); the replay's answer to the damaged slot
/// is then reached as for a backup without a record: restored
/// unauthenticated and accepted. An answer the replay refuses with is
/// given again by the next open.
fn restore_any(backup: &std::path::Path, into: &std::path::Path, point: RestorePoint) {
    match nex_db::restore(backup, into, point) {
        Ok(_) => return,
        // The message names the file and the way to restore the rest.
        Err(Error::Corrupt { what, .. })
            if what.contains("account-keys file (not the one its record names")
                && what.contains("restore_unauthenticated") => {}
        // Its record already taken away by an earlier call.
        Err(Error::BackupBeforeAuthentication) => {}
        Err(err) => panic!("{err}"),
    }
    for file in ["AUTH", "AUTH.pending"] {
        let _ = std::fs::remove_file(backup.join(file));
    }
    let _ = nex_db::restore_unauthenticated(backup, into, point).unwrap();
    match nex_db::reauthenticate(into, nex_db::Keys::default()) {
        Ok(_) | Err(Error::RestoreRefused { .. }) => {}
        Err(err) => panic!("{err}"),
    }
}

const LATER: &str = "a later password for ann";

#[derive(Clone, Copy, Debug)]
enum Later {
    Ban,
    Password,
    Role,
}

/// A ban, a new password, or a lost role after the point. With ann's slot
/// damaged in the backup the open is refused and names her; no file
/// beside the log records anything. With the slot whole the change is
/// applied: never the account as it was at the point.
#[test]
fn test_a_change_a_restore_cannot_apply_refuses_the_open() {
    for slot in [Slot::Damaged, Slot::AsCopied] {
        for later in [Later::Ban, Later::Password, Later::Role] {
            let t = TempDir::new("restore-not-applied");
            let admin = Mutex::new(None);
            let (into, _other, ann) = restored_with(
                &t,
                slot,
                |db, ann| {
                    let role = db
                        .auth()
                        .define_role(nex_db::Role::new("admin").permission("all"))
                        .unwrap();
                    db.auth().assign_roles(ann, &[role]).unwrap();
                    *admin.lock().unwrap() = Some(role);
                },
                |db, ann| match later {
                    Later::Ban => db
                        .auth()
                        .set_standing(ann, Standing::Banned { reason: 7 }, None)
                        .unwrap(),
                    Later::Password => {
                        let hash = db.auth().hash_password(LATER).unwrap();
                        db.auth().set_password(ann, &hash).unwrap();
                    }
                    Later::Role => db.auth().assign_roles(ann, &[]).unwrap(),
                },
            );
            let case = format!("{slot:?} {later:?}");
            if slot == Slot::Damaged {
                assert!(refused_for(Database::open(&into), ann), "{case}");
                assert!(!into.join("auth").join("held").exists(), "{case}");
                continue;
            }
            let db = Database::open(&into).unwrap();
            assert!(signs_in(&db, "bob@example.com"), "{case}");
            match later {
                Later::Ban => assert!(!signs_in(&db, "ann@example.com"), "{case}"),
                Later::Password => {
                    assert!(!signs_in(&db, "ann@example.com"), "{case}");
                    assert!(matches!(
                        db.auth().verify_password("ann@example.com", LATER),
                        Ok(PasswordCheck::Verified(_))
                    ));
                }
                Later::Role => {
                    let role = admin.lock().unwrap().unwrap();
                    assert!(!db.auth().roles(ann).unwrap().contains(&role), "{case}");
                }
            }
        }
    }
}

/// An account erased after the point never refuses the open, whether its
/// slot in the backup's copy is cleared (as the erasure left it) or
/// damaged, and also when a change to it comes before the erasure in the
/// log. The database opens, twice, without the account, and its
/// identifier is free.
#[test]
fn test_an_erasure_after_the_point_never_refuses_the_open() {
    for slot in [Slot::AsCopied, Slot::Damaged] {
        for changed in [false, true] {
            let t = TempDir::new("restore-erased");
            let (into, _other, ann) = restored_with(
                &t,
                slot,
                |_, _| {},
                |db, ann| {
                    if changed {
                        db.auth()
                            .set_standing(ann, Standing::Banned { reason: 7 }, None)
                            .unwrap();
                        let hash = db.auth().hash_password(LATER).unwrap();
                        db.auth().set_password(ann, &hash).unwrap();
                    }
                    db.auth().erase_account(ann).unwrap();
                },
            );
            let case = format!("{slot:?}, changed first: {changed}");
            for _ in 0..2 {
                let db = Database::open(&into).expect(&case);
                assert!(db.auth().account(ann).unwrap().is_none(), "{case}");
                assert!(signs_in(&db, "bob@example.com"), "{case}");
            }
            let db = Database::open(&into).unwrap();
            let _ = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
            assert!(signs_in(&db, "ann@example.com"), "{case}");
        }
    }
}

/// An account erased after the point whose slot in the copied key file
/// still names it and does not open, with an API key and a password
/// change before the erasure: the erasure runs again by its row, the
/// database opens (twice), and its identifier is free.
#[test]
fn test_a_restore_erases_an_account_whose_slot_names_it_and_is_damaged() {
    let t = TempDir::new("restore-erased-damaged");
    let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
    let copy = backup.join("base").join("auth").join("account-keys");
    let (ann, point, slot) = {
        let db = Database::open(&dir).unwrap();
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let _ = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
        let _ = db.auth().create_api_key(ann, &["read"], None).unwrap();
        let point = db.backup(&backup).unwrap().position();
        let slot = slot_of(&copy, ann);
        let new = db.auth().hash_password("a new password for ann").unwrap();
        db.auth().set_password(ann, &new).unwrap();
        db.auth().erase_account(ann).unwrap();
        let _ = db.backup(&backup).unwrap();
        (ann, point, slot)
    };
    {
        let mut bytes = std::fs::read(&copy).unwrap();
        bytes[16 + slot * 96..32 + slot * 96].copy_from_slice(ann.as_bytes());
        bytes[16 + slot * 96 + 40] ^= 1;
        std::fs::write(&copy, bytes).unwrap();
    }
    let into = t.0.join("restored");
    restore_any(&backup, &into, RestorePoint::Position(point));
    for _ in 0..2 {
        let db = Database::open(&into).unwrap();
        assert!(signs_in(&db, "bob@example.com"));
        assert!(db.auth().account(ann).unwrap().is_none());
    }
    let db = Database::open(&into).unwrap();
    let _ = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    assert!(signs_in(&db, "ann@example.com"));
}

/// An account whose only identifier at the point was replaced later, then
/// erased, in a restore from a backup with its slot damaged: the open
/// goes on, and the identifier is free.
#[test]
fn test_an_erasure_frees_the_only_identifier_of_an_account_a_restore_cannot_read() {
    let t = TempDir::new("restore-only-identifier");
    let (into, _other, ann) = restored_with(
        &t,
        Slot::Damaged,
        |_, _| {},
        |db, ann| {
            db.auth().add_identifier(ann, "new@example.com").unwrap();
            assert!(db.auth().remove_identifier(ann, "ann@example.com").unwrap());
            db.auth().erase_account(ann).unwrap();
        },
    );
    let db = Database::open(&into).unwrap();
    assert!(db.auth().account(ann).unwrap().is_none());
    for who in ["ann@example.com", "new@example.com"] {
        let _ = db.auth().sign_up(who, PASSWORD).unwrap();
        assert!(signs_in(&db, who));
    }
}

/// A restored database opened sealed meets the change it cannot apply at
/// the unseal: the unseal is refused with the same error, the database is
/// sealed again and serves no auth call, and the next unseal or open
/// answers the same.
#[test]
fn test_a_refused_restore_opened_sealed_stays_sealed() {
    let t = TempDir::new("restore-refused-sealed");
    let (into, _other, ann) = restored_with(
        &t,
        Slot::Damaged,
        |_, _| {},
        |db, ann| {
            db.auth()
                .set_standing(ann, Standing::Banned { reason: 7 }, None)
                .unwrap();
        },
    );
    // A backup taken sealed restores sealed, but takes no later auth change:
    // the mark is written here as such a base leaves it.
    std::fs::write(into.join("auth").join("sealed"), b"sealed\n").unwrap();
    let db = Database::open(&into).unwrap();
    assert!(db.is_sealed());
    for _ in 0..2 {
        let err = db.unseal().unwrap_err();
        assert!(matches!(err, Error::RestoreRefused { account, .. } if account == ann));
        assert!(db.is_sealed());
        assert!(matches!(
            db.auth().verify_password("ann@example.com", PASSWORD),
            Err(Error::Sealed)
        ));
    }
    drop(db);
    let db = Database::open(&into).unwrap();
    assert!(db.is_sealed());
    assert!(matches!(db.unseal(), Err(Error::RestoreRefused { account, .. }) if account == ann));
}

/// Damage the slot `n` of the key file `file` that names `account`: one
/// bit of its sealed key, or every byte zero (the slot lost).
fn harm_slot(file: &std::path::Path, n: usize, account: AccountId, lost: bool) {
    let mut bytes = std::fs::read(file).unwrap();
    let at = 16 + n * 96;
    if lost {
        bytes[at..at + 96].fill(0);
    } else {
        bytes[at..at + 16].copy_from_slice(account.as_bytes());
        bytes[at + 50] ^= 1;
    }
    std::fs::write(file, bytes).unwrap();
}

fn ban(db: &Database, account: AccountId) {
    db.auth()
        .set_standing(account, Standing::Banned { reason: 7 }, None)
        .unwrap();
}

/// Each kind of change after the restore point, with the account's slot
/// in the backup's key file whole, damaged, or lost: the open is refused,
/// or it opens with everything taken away still taken away, also once
/// the slot is repaired from another backup.
#[test]
fn test_nothing_taken_away_after_the_restore_point_comes_back() {
    let mut kinds = vec![
        "nothing",
        "ban",
        "password",
        "role",
        "identifier off",
        "identifier added",
        "sign out all",
        "session",
        "api key",
        "recovery code",
        "erased",
    ];
    if cfg!(feature = "device") {
        kinds.push("device");
    }
    let later = "a later password for ann";
    let mut wrong = Vec::new();
    for slot in ["whole", "damaged", "lost"] {
        for kind in &kinds {
            let t = TempDir::new("restore-each-change");
            let (backup, other) = (t.0.join("backup"), t.0.join("other"));
            let db = Database::open(t.0.join("db")).unwrap();
            let auth = db.auth();
            let ann = auth.sign_up("ann@example.com", PASSWORD).unwrap();
            let _ = auth.sign_up("bob@example.com", PASSWORD).unwrap();
            let role = auth
                .define_role(nex_db::Role::new("admin").permission("all"))
                .unwrap();
            auth.assign_roles(ann, &[role]).unwrap();
            let session = auth.issue_session(ann, SessionSpec::web()).unwrap();
            let key = auth.create_api_key(ann, &["read"], None).unwrap();
            #[cfg(feature = "device")]
            let device = {
                let signer = crypt_io::sign::Ed25519SigningKey::from_seed(&[7; 32]).unwrap();
                auth.bind_device(
                    ann,
                    &nex_db::DeviceKey::ed25519(&signer.public_key()).unwrap(),
                )
                .unwrap()
            };
            let codes = auth.new_recovery_codes(ann).unwrap();
            let used = codes.codes().next().unwrap().to_owned();
            let _ = db.backup(&other).unwrap();
            let point = db.backup(&backup).unwrap().position();
            let n = slot_of(&key_file(&backup.join("base")), ann);
            match *kind {
                "ban" => ban(&db, ann),
                "password" => {
                    let hash = auth.hash_password(later).unwrap();
                    auth.set_password(ann, &hash).unwrap();
                }
                "role" => auth.assign_roles(ann, &[]).unwrap(),
                "identifier off" => {
                    auth.add_identifier(ann, "new@example.com").unwrap();
                    assert!(auth.remove_identifier(ann, "ann@example.com").unwrap());
                }
                "identifier added" => auth.add_identifier(ann, "new@example.com").unwrap(),
                "sign out all" => {
                    let _ = auth.revoke_all(ann).unwrap();
                }
                "session" => assert!(auth.revoke(session.as_str()).unwrap()),
                "api key" => assert!(auth.revoke_api_key(key.id()).unwrap()),
                #[cfg(feature = "device")]
                "device" => assert!(auth.remove_device(ann, device).unwrap()),
                "recovery code" => assert!(auth.use_recovery_code(ann, &used).unwrap()),
                "erased" => auth.erase_account(ann).unwrap(),
                _ => {}
            }
            let _ = db.backup(&backup).unwrap();
            drop(db);
            if slot != "whole" {
                harm_slot(&key_file(&backup.join("base")), n, ann, slot == "lost");
            }
            let into = t.0.join("restored");
            restore_any(&backup, &into, RestorePoint::Position(point));
            let db = match Database::open(&into) {
                Err(Error::RestoreRefused { account, .. }) => {
                    assert_eq!(account, ann, "{slot}/{kind}");
                    continue;
                }
                other => other.unwrap(),
            };
            assert!(signs_in(&db, "bob@example.com"), "{slot}/{kind}");
            let _ = db.auth().repair_data_key_slot(ann, &other);
            let auth = db.auth();
            let password = signs_in(&db, "ann@example.com");
            let valid = matches!(auth.validate(session.as_str()), Ok(Validation::Valid(_)));
            let api = matches!(
                auth.validate_api_key(key.as_str()),
                Ok(ApiKeyCheck::Valid { .. })
            );
            let code = auth.use_recovery_code(ann, &used).is_ok_and(|u| u);
            let roles = auth.roles(ann).is_ok_and(|r| !r.is_empty());
            #[cfg(feature = "device")]
            let devices = auth.devices(ann).is_ok_and(|d| !d.is_empty());
            #[cfg(not(feature = "device"))]
            let devices = false;
            let back = match *kind {
                "ban" => password || valid || api,
                "password" => password || valid,
                "role" => roles,
                "sign out all" | "session" => valid,
                "api key" => api,
                "device" => devices,
                "recovery code" => code,
                "erased" => password || valid || api || code || roles || devices,
                _ => false,
            };
            if back {
                wrong.push(format!("{slot}/{kind}"));
            }
        }
    }
    assert!(wrong.is_empty(), "came back: {wrong:?}");
}

/// An account changed after the restore point, then erased while a later
/// backup ran that stopped after copying the key file and before adding
/// the log: the directory has its slot cleared and its change, but not
/// its erasure. A restore to the point is refused and names the account;
/// the latest point opens, with everyone else as they were.
#[test]
fn test_an_erasure_missing_from_the_backups_log_refuses_only_earlier_points() {
    let t = TempDir::new("restore-erased-past-log");
    let backup = t.0.join("backup");
    let (ann, point) = {
        let db = Database::open(t.0.join("db")).unwrap();
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let _ = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
        let point = db.backup(&backup).unwrap().position();
        let hash = db.auth().hash_password("a later password for ann").unwrap();
        db.auth().set_password(ann, &hash).unwrap();
        let _ = db.backup(&backup).unwrap();
        db.auth().erase_account(ann).unwrap();
        drop(db);
        // The key file copy of the backup that stopped.
        let _ = std::fs::copy(key_file(&t.0.join("db")), key_file(&backup.join("base"))).unwrap();
        (ann, point)
    };
    let into = t.0.join("restored");
    restore_any(&backup, &into, RestorePoint::Position(point));
    assert!(refused_at(Database::open(&into), ann).is_some());
    let latest = t.0.join("latest");
    restore_any(&backup, &latest, RestorePoint::Latest);
    let db = Database::open(&latest).unwrap();
    assert!(signs_in(&db, "bob@example.com"));
    assert!(!signs_in(&db, "ann@example.com"));
}

/// The position a refusal names opens at the first try, also when
/// several accounts made after the restore point were changed later and
/// have their slots damaged too.
#[test]
fn test_the_position_a_refusal_names_opens() {
    for made_later in [1, 3] {
        let t = TempDir::new("restore-named-position");
        let backup = t.0.join("backup");
        let (ann, point, harmed) = {
            let db = Database::open(t.0.join("db")).unwrap();
            let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
            let _ = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
            let point = db.backup(&backup).unwrap().position();
            let mut harmed = vec![ann];
            for n in 0..made_later {
                let later = db
                    .auth()
                    .sign_up(&format!("later{n}@example.com"), PASSWORD)
                    .unwrap();
                harmed.push(later);
            }
            ban(&db, ann);
            // Banned in turn, the last made first: each ban comes after
            // every sign-up.
            for later in harmed[1..].iter().rev() {
                ban(&db, *later);
            }
            let _ = db.backup(&backup).unwrap();
            (ann, point, harmed)
        };
        let file = key_file(&backup.join("base"));
        for account in &harmed {
            harm_slot(&file, slot_of(&file, *account), *account, false);
        }
        let first = t.0.join("first");
        restore_any(&backup, &first, RestorePoint::Position(point));
        let named = refused_at(Database::open(&first), ann).unwrap();
        let second = t.0.join("second");
        restore_any(&backup, &second, RestorePoint::Position(named));
        let db = Database::open(&second).unwrap();
        assert!(signs_in(&db, "bob@example.com"), "{made_later}");
        assert!(!signs_in(&db, "ann@example.com"), "{made_later}");
        for n in 0..made_later {
            assert!(
                !signs_in(&db, &format!("later{n}@example.com")),
                "{made_later}"
            );
        }
    }
}

/// A refused open leaves the restored key file and keys as they were, and
/// gives the same answer each time; with the slot put back into the
/// restored key file by hand, it opens with the ban in force, and again.
#[test]
fn test_a_refused_restore_opens_once_its_slot_is_put_back() {
    let t = TempDir::new("restore-slot-put-back");
    let (backup, other) = (t.0.join("backup"), t.0.join("other"));
    let (ann, point) = {
        let db = Database::open(t.0.join("db")).unwrap();
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let _ = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
        let point = db.backup(&backup).unwrap().position();
        ban(&db, ann);
        let _ = db.backup(&backup).unwrap();
        let _ = db.backup(&other).unwrap();
        (ann, point)
    };
    let file = key_file(&backup.join("base"));
    harm_slot(&file, slot_of(&file, ann), ann, false);
    let into = t.0.join("restored");
    restore_any(&backup, &into, RestorePoint::Position(point));
    let keys = |dir: &std::path::Path| -> Vec<Option<Vec<u8>>> {
        ["account-keys", "keyring", "key", "key.check"]
            .iter()
            .map(|name| std::fs::read(dir.join("auth").join(name)).ok())
            .collect()
    };
    let before = keys(&into);
    let mut named = Vec::new();
    for _ in 0..3 {
        named.push(refused_at(Database::open(&into), ann).unwrap());
    }
    assert!(named.iter().all(|at| *at == named[0]));
    assert!(keys(&into) == before);
    let good = std::fs::read(key_file(&other.join("base"))).unwrap();
    let n = slot_of(&key_file(&other.join("base")), ann);
    let restored = key_file(&into);
    let mut bytes = std::fs::read(&restored).unwrap();
    bytes[16 + n * 96..112 + n * 96].copy_from_slice(&good[16 + n * 96..112 + n * 96]);
    std::fs::write(&restored, bytes).unwrap();
    for _ in 0..2 {
        let db = Database::open(&into).unwrap();
        assert_eq!(
            db.auth().standing(ann).unwrap(),
            Some(Standing::Banned { reason: 7 })
        );
        assert!(!signs_in(&db, "ann@example.com"));
        assert!(signs_in(&db, "bob@example.com"));
        assert!(!into.join("core").join("reapply").exists());
    }
}

/// A refusal for an account in a realm of its own names that account.
#[test]
fn test_a_refusal_names_an_account_in_another_realm() {
    let t = TempDir::new("restore-refused-realm");
    let backup = t.0.join("backup");
    let (ann, point) = {
        let db = Database::open(t.0.join("db")).unwrap();
        db.define_realm("staff", RealmPolicy::new()).unwrap();
        let staff = db.auth_realm("staff").unwrap();
        let ann = staff.sign_up("ann@example.com", PASSWORD).unwrap();
        let point = db.backup(&backup).unwrap().position();
        staff
            .set_standing(ann, Standing::Banned { reason: 7 }, None)
            .unwrap();
        let _ = db.backup(&backup).unwrap();
        (ann, point)
    };
    let mut todo = vec![backup.join("base")];
    while let Some(at) = todo.pop() {
        for entry in std::fs::read_dir(at).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                todo.push(path);
            } else if path.file_name().is_some_and(|f| f == "account-keys")
                && std::fs::read(&path)
                    .unwrap()
                    .windows(16)
                    .any(|w| w == &ann.as_bytes()[..])
            {
                harm_slot(&path, slot_of(&path, ann), ann, false);
            }
        }
    }
    let into = t.0.join("restored");
    restore_any(&backup, &into, RestorePoint::Position(point));
    assert!(refused_at(Database::open(&into), ann).is_some());
}

/// An account that removed its TOTP secret after the restore point and was
/// erased later: its data key is gone from the backup's key file, so the
/// secret the restored stores hold cannot be read. The restore opens, and
/// the account stays erased. With its slot damaged and no erasure, the
/// secret is still removed again: a removal needs the row, not the secret.
#[cfg(feature = "totp")]
#[test]
fn test_a_restore_removes_a_totp_secret_it_cannot_read() {
    for (name, slot, erased) in [
        ("totp-then-erased", Slot::AsCopied, true),
        ("totp-damaged-then-erased", Slot::Damaged, true),
        ("totp-damaged", Slot::Damaged, false),
    ] {
        let t = TempDir::new(name);
        let (into, _other, ann) = restored_with(
            &t,
            slot,
            |db, ann| {
                let _ = db.auth().add_totp(ann).unwrap();
            },
            |db, ann| {
                assert!(db.auth().remove_totp(ann).unwrap());
                if erased {
                    db.auth().erase_account(ann).unwrap();
                }
            },
        );
        for _ in 0..2 {
            let opened = Database::open(&into);
            assert!(opened.is_ok(), "{name}: {:?}", opened.err());
            let db = opened.unwrap();
            assert!(signs_in(&db, "bob@example.com"), "{name}");
            assert!(!db.auth().remove_totp(ann).unwrap_or(false), "{name}");
            if erased {
                assert!(db.auth().account(ann).unwrap().is_none(), "{name}");
            }
        }
    }
}

/// The same restore opened sealed: whatever error the unseal gives, the
/// database does not go on unsealed with the removals not applied.
#[cfg(feature = "totp")]
#[test]
fn test_an_unseal_that_cannot_apply_the_removals_leaves_the_database_sealed() {
    let t = TempDir::new("totp-unseal");
    let (into, _other, ann) = restored_with(
        &t,
        Slot::AsCopied,
        |db, ann| {
            let _ = db.auth().add_totp(ann).unwrap();
        },
        |db, ann| {
            assert!(db.auth().remove_totp(ann).unwrap());
            db.auth().erase_account(ann).unwrap();
        },
    );
    std::fs::write(into.join("auth").join("sealed"), b"sealed\n").unwrap();
    let db = Database::open(&into).unwrap();
    assert!(db.is_sealed());
    match db.unseal() {
        Ok(()) => assert!(db.auth().account(ann).unwrap().is_none()),
        Err(err) => assert!(db.is_sealed(), "unsealed after {err}"),
    }
}

/// A mark that a crash left whole under its `.next` name alone counts as
/// the mark: no open takes the database.
#[test]
fn test_a_sync_mark_left_under_its_next_name_counts() {
    let t = TempDir::new("mark-next");
    let dir = t.0.join("db");
    drop(Database::open(&dir).unwrap());
    std::fs::write(dir.join("core").join("SYNC_FAILED.next"), b"failed\n").unwrap();
    assert!(matches!(Database::open(&dir), Err(Error::SyncFailed)));
}

/// A database restored to a point before `accounts` accounts' sessions
/// and an API key were revoked, opened sealed: the revocations wait for
/// the unseal. Returns the directory, the revoked session tokens, and the
/// revoked key.
fn restored_sealed_before_revocations(
    t: &TempDir,
    accounts: usize,
) -> (PathBuf, Vec<String>, String) {
    let (dir, backup) = (t.0.join("db"), t.0.join("backup"));
    let mut tokens = Vec::new();
    let mut key = String::new();
    let point = {
        let db = Database::open(&dir).unwrap();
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
        let k = db.auth().create_api_key(ids[0], &["a"], None).unwrap();
        key.push_str(k.as_str());
        let point = db.backup(&backup).unwrap().position();
        for id in &ids {
            let _ = db.auth().revoke_all(*id).unwrap();
        }
        assert!(db.auth().revoke_api_key(k.id()).unwrap());
        let _ = db.backup(&backup).unwrap();
        point
    };
    let into = t.0.join("restored");
    let _ = nex_db::restore(&backup, &into, RestorePoint::Position(point)).unwrap();
    std::fs::write(into.join("auth").join("sealed"), b"sealed\n").unwrap();
    (into, tokens, key)
}

/// The pass of an unseal fails with writes stopped, so the seal it falls
/// back on cannot be written either: the keys are dropped from memory all
/// the same, and nothing the pass was to remove is served.
#[cfg(feature = "content")]
#[test]
fn test_a_pass_that_fails_with_writes_stopped_drops_the_keys() {
    let t = TempDir::new("pass-halted");
    let (into, tokens, key) = restored_sealed_before_revocations(&t, 2);
    let db = Database::open(&into).unwrap();
    let blocker = into.join("content").join("store").join("MANIFEST.tmp");
    std::fs::create_dir(&blocker).unwrap();
    let _ = db
        .content()
        .create(nex_db::Entity::new("page").path("/a"))
        .unwrap();
    assert!(db.compact().is_err());
    assert!(db.unseal().is_err());
    assert!(db.is_sealed());
    assert!(matches!(db.auth().validate(&tokens[0]), Err(Error::Sealed)));
    assert!(matches!(
        db.auth().validate_api_key(&key),
        Err(Error::Sealed)
    ));
    // The next open applies the removals before anyone is served.
    drop(db);
    // The recovery steps: the disk well again, the sync mark removed.
    std::fs::remove_dir(&blocker).unwrap();
    for name in ["SYNC_FAILED", "SYNC_FAILED.next"] {
        let _ = std::fs::remove_file(into.join("core").join(name));
    }
    let db = Database::open(&into).unwrap();
    assert!(!db.is_sealed());
    assert!(!matches!(
        db.auth().validate(&tokens[0]),
        Ok(Validation::Valid(_))
    ));
    assert!(!matches!(
        db.auth().validate_api_key(&key),
        Ok(ApiKeyCheck::Valid { .. })
    ));
}

/// While the pass of an unseal runs, another thread is answered `Sealed`,
/// never what the pass is about to remove.
#[test]
fn test_nothing_is_served_while_the_pass_runs() {
    let t = TempDir::new("pass-window");
    let (into, tokens, key) = restored_sealed_before_revocations(&t, 300);
    let db = Database::open(&into).unwrap();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let served = std::thread::scope(|s| {
        let other = s.spawn(|| {
            let mut served = 0u32;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                served += u32::from(matches!(
                    db.auth().validate(tokens.last().unwrap()),
                    Ok(Validation::Valid(_))
                ));
                served += u32::from(matches!(
                    db.auth().validate_api_key(&key),
                    Ok(ApiKeyCheck::Valid { .. })
                ));
                // Sealed until the pass has ended: never "unsealed" with
                // the removals not applied.
                if !db.is_sealed() {
                    served += u32::from(matches!(
                        db.auth().validate(&tokens[0]),
                        Ok(Validation::Valid(_))
                    ));
                }
            }
            served
        });
        db.unseal().unwrap();
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        other.join().unwrap()
    });
    assert_eq!(served, 0);
    assert!(!db.is_sealed());
    assert!(!matches!(
        db.auth().validate(&tokens[0]),
        Ok(Validation::Valid(_))
    ));
}

/// A backup into a target that cannot be written fails without stopping
/// writes, sealed or not.
#[test]
fn test_a_backup_that_cannot_write_its_target_leaves_writes_on() {
    let t = TempDir::new("backup-target");
    let db = Database::open(t.0.join("db")).unwrap();
    let _ = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    std::fs::write(t.0.join("file"), b"x").unwrap();
    assert!(db.backup(t.0.join("file")).is_err());
    db.seal().unwrap();
    assert!(db.backup(t.0.join("file")).is_err());
    db.unseal().unwrap();
    let _ = db.auth().sign_up("bob@example.com", PASSWORD).unwrap();
    assert!(!t.0.join("db").join("core").join("SYNC_FAILED").exists());
}

/// Seals and unseals beside writes that each ask for a checkpoint: every
/// seal takes, and writes go on.
#[cfg(feature = "content")]
#[test]
fn test_seals_beside_checkpoints_leave_writes_on() {
    let t = TempDir::new("seal-race");
    let db = Database::builder(t.0.join("db"))
        .checkpoint_every(1)
        .open()
        .unwrap();
    let _ = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let started = std::time::Instant::now();
    let failed = std::sync::Mutex::new(None);
    let limit = Duration::from_secs(10);
    std::thread::scope(|s| {
        let _writer = s.spawn(|| {
            let mut n = 0u32;
            while started.elapsed() < limit && failed.lock().unwrap().is_none() {
                n += 1;
                if let Err(err) = db
                    .content()
                    .create(nex_db::Entity::new("page").path(format!("/p{n}")))
                {
                    *failed.lock().unwrap() = Some(format!("write {n}: {err}"));
                }
            }
        });
        let mut rounds = 0u32;
        while started.elapsed() < limit && failed.lock().unwrap().is_none() {
            if let Err(err) = db.seal().and_then(|()| db.unseal()) {
                *failed.lock().unwrap() = Some(format!("seal {rounds}: {err}"));
            }
            rounds += 1;
        }
    });
    assert_eq!(*failed.lock().unwrap(), None);
}

/// Seals and unseals, re-keys, backups, and content and auth writers, all
/// at once, with a checkpoint at every commit. Every lock these take is
/// met from every side: nothing waits on itself (the whole run ends within
/// a minute of its 10 s), no call fails but for the reasons each one has
/// (auth calls while sealed, a re-key while sealed, a backup that met a
/// seal and is taken into a new directory), writes go on, and the database
/// opens with the last key a re-key took.
#[cfg(feature = "content")]
#[test]
fn test_seals_rekeys_backups_and_writers_at_once() {
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    let t = TempDir::new("all-at-once");
    let keys = [[3u8; 32], [4u8; 32]];
    let db = Arc::new(
        Database::builder(t.0.join("db"))
            .keys(nex_db::Keys::secret(&mut keys[0].clone()))
            .checkpoint_every(1)
            .open()
            .unwrap(),
    );
    let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
    let hash = Arc::new(db.auth().hash_password(PASSWORD).unwrap());
    let limit = Duration::from_secs(10);
    let started = std::time::Instant::now();
    let stop = Arc::new(AtomicBool::new(false));
    let failed: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let current = Arc::new(AtomicU32::new(0));
    let fail = {
        let failed = Arc::clone(&failed);
        let stop = Arc::clone(&stop);
        move |what: String| {
            failed.lock().unwrap().get_or_insert(what);
            stop.store(true, Ordering::Release);
        }
    };
    let go = {
        let stop = Arc::clone(&stop);
        move || started.elapsed() < limit && !stop.load(Ordering::Acquire)
    };
    let mut threads = Vec::new();
    // Content writer: never refused.
    threads.push(std::thread::spawn({
        let (db, fail, go) = (Arc::clone(&db), fail.clone(), go.clone());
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
        let (db, fail, go, hash) = (Arc::clone(&db), fail.clone(), go.clone(), Arc::clone(&hash));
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
        let (db, fail, go) = (Arc::clone(&db), fail.clone(), go.clone());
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
            Arc::clone(&db),
            fail.clone(),
            go.clone(),
            Arc::clone(&current),
        );
        move || {
            let mut n = 0u32;
            while go() {
                let next = 1 - current.load(Ordering::Acquire);
                match db.rekey(nex_db::Keys::secret(&mut keys[next as usize].clone())) {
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
        let (db, fail, go, root) = (Arc::clone(&db), fail.clone(), go.clone(), t.0.clone());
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
    let last = keys[current.load(Ordering::Acquire) as usize];
    let db = Database::builder(t.0.join("db"))
        .keys(nex_db::Keys::secret(&mut last.clone()))
        .open()
        .unwrap();
    assert!(matches!(
        db.auth()
            .verify_password("ann@example.com", PASSWORD)
            .unwrap(),
        PasswordCheck::Verified(_)
    ));
}

/// An observer told during the pass (its commit, the unseal) that calls
/// back into auth is answered as any other caller: nothing the pass is to
/// remove is served to it, even on the pass's own thread.
#[test]
fn test_an_observer_called_back_during_the_pass_is_not_served() {
    struct Probe {
        db: std::sync::Arc<std::sync::OnceLock<std::sync::Weak<Database>>>,
        token: String,
        served: std::sync::Arc<std::sync::atomic::AtomicU32>,
    }
    impl Probe {
        fn probe(&self) {
            let Some(db) = self.db.get().and_then(std::sync::Weak::upgrade) else {
                return;
            };
            if matches!(db.auth().validate(&self.token), Ok(Validation::Valid(_))) {
                let _ = self
                    .served
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }
    impl Observer for Probe {
        fn on_commit(&self, _: &nex_db::CommitInfo) {
            self.probe();
        }
        fn on_security_event(&self, _: &SecurityEvent) {
            self.probe();
        }
        fn on_storage_event(&self, _: &StorageEvent) {
            self.probe();
        }
    }
    let t = TempDir::new("pass-observer");
    let (into, tokens, _) = restored_sealed_before_revocations(&t, 3);
    let slot = std::sync::Arc::new(std::sync::OnceLock::new());
    let served = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0));
    let db = std::sync::Arc::new(
        Database::builder(&into)
            .observer(Probe {
                db: std::sync::Arc::clone(&slot),
                token: tokens[0].clone(),
                served: std::sync::Arc::clone(&served),
            })
            .open()
            .unwrap(),
    );
    slot.set(std::sync::Arc::downgrade(&db)).unwrap();
    db.unseal().unwrap();
    assert_eq!(served.load(std::sync::atomic::Ordering::Relaxed), 0);
    assert!(!matches!(
        db.auth().validate(&tokens[0]),
        Ok(Validation::Valid(_))
    ));
}
