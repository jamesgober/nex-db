//! Backups taken while the database runs, and point-in-time restores.

use std::path::{Path, PathBuf};

use nex_db::{
    Database, Entity, Error, PasswordCheck, Position, RestorePoint, RevokeReason, SessionSpec,
    Standing, Validation,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        TempDir(std::env::temp_dir().join(format!(
            "nex-db-backup-{name}-{}-{}",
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

const PASSWORD: &str = "correct horse battery staple";

fn sign_up(db: &Database, who: &str) -> nex_db::AccountId {
    let hash = db.auth().hash_password(PASSWORD).unwrap();
    db.auth().create_account(who, &hash).unwrap()
}

fn page(db: &Database, path: &str) -> nex_db::EntityId {
    let rid = db
        .content()
        .create(Entity::new("page").field("title", path).path(path))
        .unwrap();
    let _ = db.content().publish(rid).unwrap();
    rid
}

fn resolves(db: &Database, path: &str) -> bool {
    db.content()
        .resolve(nex_db::DEFAULT_SITE, path)
        .unwrap()
        .is_some()
}

fn open(dir: &Path) -> Database {
    Database::open(dir).unwrap()
}

#[path = "support/random_restore.rs"]
mod random_restore;

#[test]
fn test_a_full_backup_restores_every_engine() {
    let t = TempDir::new("full");
    let (live, backup, restored) = (t.at("live"), t.at("backup"), t.at("restored"));
    let (ann, token, info) = {
        let db = open(&live);
        let ann = sign_up(&db, "ann@example.com");
        let token = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
        let _ = page(&db, "/home");
        db.define_realm("staff", nex_db::RealmPolicy::new())
            .unwrap();
        let staff = db.auth_realm("staff").unwrap();
        let hash = staff.hash_password(PASSWORD).unwrap();
        let _ = staff.create_account("sam@example.com", &hash).unwrap();
        let info = db.backup(&backup).unwrap();
        assert!(!info.incremental() && info.holds_key());
        assert_eq!(info.base(), info.position());
        // Writes after the backup are not in it.
        let _ = page(&db, "/later");
        (ann, token, info)
    };
    let at = nex_db::restore(&backup, &restored, RestorePoint::Latest).unwrap();
    assert_eq!(at, info.position());
    let db = open(&restored);
    assert!(db.auth().account(ann).unwrap().is_some());
    assert!(matches!(
        db.auth().validate(&token).unwrap(),
        Validation::Valid(_)
    ));
    assert!(resolves(&db, "/home") && !resolves(&db, "/later"));
    assert!(matches!(
        db.auth_realm("staff")
            .unwrap()
            .verify_password("sam@example.com", PASSWORD)
            .unwrap(),
        PasswordCheck::Verified(_)
    ));
    assert!(matches!(
        db.auth()
            .verify_password("ann@example.com", PASSWORD)
            .unwrap(),
        PasswordCheck::Verified(_)
    ));
    // The restored database takes new commits.
    let _ = page(&db, "/after");
    drop(db);
    assert!(resolves(&open(&restored), "/after"));
}

#[test]
fn test_later_backups_add_commits_and_restores_pick_a_point() {
    let t = TempDir::new("points");
    let backup = t.at("backup");
    let (first, middle, last) = {
        let db = open(&t.at("live"));
        let _ = page(&db, "/one");
        let first = db.backup(&backup).unwrap();
        let _ = page(&db, "/two");
        let middle = db.backup(&backup).unwrap();
        assert!(middle.incremental() && middle.base() == first.base());
        let _ = page(&db, "/three");
        let last = db.backup(&backup).unwrap();
        // Nothing new: the same position.
        assert_eq!(db.backup(&backup).unwrap().position(), last.position());
        (first, middle, last)
    };
    // Times that do not depend on the clock's steps: after every commit,
    // and before the backup.
    let later = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
    let cases = [
        (
            "base",
            RestorePoint::Position(first.position()),
            [true, false, false],
        ),
        (
            "middle",
            RestorePoint::Position(middle.position()),
            [true, true, false],
        ),
        ("time", RestorePoint::At(later), [true, true, true]),
        ("latest", RestorePoint::Latest, [true, true, true]),
    ];
    for (name, point, want) in cases {
        let into = t.at(name);
        let _ = nex_db::restore(&backup, &into, point).unwrap();
        let db = open(&into);
        let got = ["/one", "/two", "/three"].map(|p| resolves(&db, p));
        assert_eq!(got, want, "{name}");
    }
    // Points outside the backup, a used directory, and no backup.
    assert!(matches!(
        nex_db::restore(
            &backup,
            t.at("early"),
            RestorePoint::At(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1))
        ),
        Err(Error::Invalid { .. })
    ));
    let outside = Position::from_u64(last.position().get() + 1);
    assert!(matches!(
        nex_db::restore(&backup, t.at("x"), RestorePoint::Position(outside)),
        Err(Error::Invalid { .. })
    ));
    assert!(matches!(
        nex_db::restore(&backup, t.at("latest"), RestorePoint::Latest),
        Err(Error::Invalid { .. })
    ));
    assert!(matches!(
        nex_db::restore(t.at("latest"), t.at("y"), RestorePoint::Latest),
        Err(Error::Invalid { .. })
    ));
    // Another database cannot add to this backup.
    let other = open(&t.at("other"));
    assert!(matches!(other.backup(&backup), Err(Error::Invalid { .. })));
}

#[test]
fn test_revocations_after_the_restore_point_stay() {
    let t = TempDir::new("revocations");
    let backup = t.at("backup");
    let (point, ann, bob, cy, ann_token, bob_token, cy_token) = {
        let db = open(&t.at("live"));
        let ann = sign_up(&db, "ann@example.com");
        let bob = sign_up(&db, "bob@example.com");
        let cy = sign_up(&db, "cy@example.com");
        let ann_token = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
        let bob_token = db.auth().issue_session(bob, SessionSpec::web()).unwrap();
        let cy_token = db.auth().issue_session(cy, SessionSpec::web()).unwrap();
        let point = db.backup(&backup).unwrap().position();
        // After the point: a sign-out, a ban, a password change, an
        // erasure, and an ordinary write.
        assert!(db.auth().revoke(&ann_token).unwrap());
        db.auth()
            .set_standing(bob, Standing::Banned { reason: 7 }, None)
            .unwrap();
        let new = db.auth().hash_password("a new password").unwrap();
        db.auth().set_password(cy, &new).unwrap();
        let _ = page(&db, "/later");
        let dan = sign_up(&db, "dan@example.com");
        db.auth().erase_account(dan).unwrap();
        let _ = db.backup(&backup).unwrap();
        (point, ann, bob, cy, ann_token, bob_token, cy_token)
    };
    let into = t.at("restored");
    assert_eq!(
        nex_db::restore(&backup, &into, RestorePoint::Position(point)).unwrap(),
        point
    );
    for _ in 0..2 {
        // Applied once; a second open finds nothing more to apply.
        let db = open(&into);
        assert!(!resolves(&db, "/later"));
        assert_eq!(
            db.auth().validate(&ann_token).unwrap(),
            Validation::Revoked {
                reason: RevokeReason::Revoked
            }
        );
        assert!(!matches!(
            db.auth().validate(&bob_token).unwrap(),
            Validation::Valid(_)
        ));
        assert_eq!(
            db.auth().standing(bob).unwrap(),
            Some(Standing::Banned { reason: 7 })
        );
        // The old password no longer works, and its sessions ended.
        assert_eq!(
            db.auth()
                .verify_password("cy@example.com", PASSWORD)
                .unwrap(),
            PasswordCheck::Failed
        );
        assert!(matches!(
            db.auth()
                .verify_password("cy@example.com", "a new password")
                .unwrap(),
            PasswordCheck::Verified(a) if a == cy
        ));
        assert!(!matches!(
            db.auth().validate(&cy_token).unwrap(),
            Validation::Valid(_)
        ));
        assert!(db.auth().account(ann).unwrap().is_some());
    }
}

/// A WebAuthn authenticator with one Ed25519 credential, enough to
/// register a passkey.
#[cfg(feature = "passkey")]
fn add_passkey(db: &Database, account: nex_db::AccountId) {
    use nex_db::{PasskeyRegistration, RelyingParty};
    let origin = "https://example.com";
    let rp = RelyingParty::new("example.com", origin);
    let key = crypt_io::sign::Ed25519SigningKey::from_seed(&[7; 32]).unwrap();
    let challenge = db.auth().passkey_registration(account).unwrap();
    let id = b"credential-1";
    // COSE_Key: {1: 1 (OKP), 3: -8 (EdDSA), -1: 6 (Ed25519), -2: x}.
    let mut cose = vec![0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20];
    cose.extend_from_slice(&key.public_key());
    let mut data = crypt_io::hash::sha256(b"example.com").to_vec();
    data.push(0x45);
    data.extend_from_slice(&0u32.to_be_bytes());
    data.extend_from_slice(&[0; 16]);
    data.extend_from_slice(&(id.len() as u16).to_be_bytes());
    data.extend_from_slice(id);
    data.extend_from_slice(&cose);
    let client = format!(
        r#"{{"type":"webauthn.create","challenge":"{}","origin":"{origin}","crossOrigin":false}}"#,
        challenge.to_base64url()
    );
    let _ = db
        .auth()
        .add_passkey(
            account,
            &rp,
            &PasskeyRegistration::new(client.as_bytes(), &data),
        )
        .unwrap();
}

/// A restore to a point before an account was erased leaves it erased,
/// though the stores hold it as it was: its data key is gone from the
/// restored key file, and the restore applies the erasure again from the
/// log. Nothing that gave the account access works again: sessions, API
/// keys, single-use tokens, recovery codes, remembered devices, passkeys,
/// and its identifiers, which are free again, one removed before the
/// erasure included. An identifier removed from a live account after the
/// point stays removed.
#[test]
fn test_a_restore_before_an_erasure_gives_the_account_nothing_back() {
    use nex_db::{ApiKeyCheck, Purpose};
    let t = TempDir::new("erased");
    let backup = t.at("backup");
    let (point, ann, bo, token, key, link, code) = {
        let db = open(&t.at("live"));
        let ann = sign_up(&db, "ann@example.com");
        db.auth()
            .add_identifier(ann, "ann.work@example.com")
            .unwrap();
        let bo = sign_up(&db, "bo@example.com");
        db.auth().add_identifier(bo, "bo.old@example.com").unwrap();
        let token = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
        let key = db
            .auth()
            .create_api_key(ann, &["posts:write"], None)
            .unwrap();
        let link = db
            .auth()
            .single_use_token(
                Purpose::SignInLink,
                ann,
                std::time::Duration::from_secs(3600),
            )
            .unwrap();
        let code = db
            .auth()
            .new_recovery_codes(ann)
            .unwrap()
            .codes()
            .next()
            .unwrap()
            .to_owned();
        #[cfg(feature = "device")]
        {
            let device = crypt_io::sign::Ed25519SigningKey::from_seed(&[3; 32]).unwrap();
            let _ = db
                .auth()
                .bind_device(
                    ann,
                    &nex_db::DeviceKey::ed25519(&device.public_key()).unwrap(),
                )
                .unwrap();
        }
        #[cfg(feature = "passkey")]
        add_passkey(&db, ann);
        let point = db.backup(&backup).unwrap().position();
        assert!(
            db.auth()
                .remove_identifier(ann, "ann.work@example.com")
                .unwrap()
        );
        db.auth().erase_account(ann).unwrap();
        assert!(
            db.auth()
                .remove_identifier(bo, "bo.old@example.com")
                .unwrap()
        );
        let _ = page(&db, "/later");
        let _ = db.backup(&backup).unwrap();
        (point, ann, bo, token, key, link, code)
    };
    let into = t.at("restored");
    assert_eq!(
        nex_db::restore(&backup, &into, RestorePoint::Position(point)).unwrap(),
        point
    );
    for _ in 0..2 {
        // Applied once; a second open finds nothing more to apply.
        let db = open(&into);
        assert!(!resolves(&db, "/later"));
        assert!(db.auth().account(ann).unwrap().is_none());
        assert_eq!(
            db.auth().validate(&token).unwrap(),
            Validation::Revoked {
                reason: RevokeReason::Erased
            }
        );
        assert!(db.auth().sessions(ann).unwrap().is_empty());
        assert_eq!(
            db.auth().validate_api_key(key.as_str()).unwrap(),
            ApiKeyCheck::Unknown
        );
        assert!(db.auth().api_keys(ann).unwrap().is_empty());
        assert_eq!(db.auth().redeem(&link, Purpose::SignInLink).unwrap(), None);
        assert!(!matches!(db.auth().use_recovery_code(ann, &code), Ok(true)));
        #[cfg(feature = "device")]
        assert!(db.auth().devices(ann).unwrap().is_empty());
        #[cfg(feature = "passkey")]
        assert!(db.auth().passkeys(ann).unwrap().is_empty());
        assert_eq!(
            db.auth()
                .verify_password("ann@example.com", PASSWORD)
                .unwrap(),
            PasswordCheck::Failed
        );
        assert_eq!(
            db.auth()
                .verify_password("bo.old@example.com", PASSWORD)
                .unwrap(),
            PasswordCheck::Failed
        );
        assert!(matches!(
            db.auth().verify_password("bo@example.com", PASSWORD).unwrap(),
            PasswordCheck::Verified(a) if a == bo
        ));
    }
    // The identifiers are free again.
    let db = open(&into);
    let _ = sign_up(&db, "ann@example.com");
    let _ = sign_up(&db, "ann.work@example.com");
    let _ = sign_up(&db, "bo.old@example.com");
}

/// An identifier an erased account took after the restore point frees
/// nothing that another account holds at the point. There, `bo` has only
/// that identifier; after the point `bo` adds another and drops it, `ann`
/// takes it, and `ann` is erased. The restore keeps it on `bo` (its only
/// identifier), and the erasure of `ann` leaves it there.
#[test]
fn test_a_restored_erasure_frees_only_identifiers_still_its_own() {
    let t = TempDir::new("erased-taken");
    let backup = t.at("backup");
    let (point, ann, bo) = {
        let db = open(&t.at("live"));
        let ann = sign_up(&db, "ann@example.com");
        let bo = sign_up(&db, "shared@example.com");
        let point = db.backup(&backup).unwrap().position();
        db.auth().add_identifier(bo, "bo@example.com").unwrap();
        assert!(
            db.auth()
                .remove_identifier(bo, "shared@example.com")
                .unwrap()
        );
        db.auth().add_identifier(ann, "shared@example.com").unwrap();
        db.auth().erase_account(ann).unwrap();
        let _ = db.backup(&backup).unwrap();
        (point, ann, bo)
    };
    let into = t.at("restored");
    let _ = nex_db::restore(&backup, &into, RestorePoint::Position(point)).unwrap();
    for _ in 0..2 {
        let db = open(&into);
        assert!(db.auth().account(ann).unwrap().is_none());
        assert!(matches!(
            db.auth()
                .verify_password("shared@example.com", PASSWORD)
                .unwrap(),
            PasswordCheck::Verified(a) if a == bo
        ));
        assert!(signs_in(&db, "shared@example.com"));
        assert_eq!(
            db.auth()
                .verify_password("ann@example.com", PASSWORD)
                .unwrap(),
            PasswordCheck::Failed
        );
    }
    let db = open(&into);
    let _ = sign_up(&db, "ann@example.com");
    assert!(matches!(
        db.auth().create_account(
            "shared@example.com",
            &db.auth().hash_password(PASSWORD).unwrap()
        ),
        Err(Error::AlreadyExists { .. })
    ));
}

/// An account that, after the restore point, revokes an API key, removes
/// a device, changes its password and signs out everywhere, and is then
/// erased: the restore to the point opens, twice, and nothing gives the
/// account access.
#[test]
fn test_a_restored_erasure_after_other_account_changes_gives_nothing_back() {
    use nex_db::ApiKeyCheck;
    let t = TempDir::new("erased-busy");
    let backup = t.at("backup");
    let (point, ann, tokens, keys) = {
        let db = open(&t.at("live"));
        let ann = sign_up(&db, "ann@example.com");
        let tokens = [
            db.auth().issue_session(ann, SessionSpec::web()).unwrap(),
            db.auth().issue_session(ann, SessionSpec::web()).unwrap(),
        ];
        let keys = [
            db.auth().create_api_key(ann, &["a"], None).unwrap(),
            db.auth().create_api_key(ann, &["b"], None).unwrap(),
        ];
        #[cfg(feature = "device")]
        let device = {
            let key = crypt_io::sign::Ed25519SigningKey::from_seed(&[5; 32]).unwrap();
            db.auth()
                .bind_device(ann, &nex_db::DeviceKey::ed25519(&key.public_key()).unwrap())
                .unwrap()
        };
        let point = db.backup(&backup).unwrap().position();
        assert!(db.auth().revoke_api_key(keys[0].id()).unwrap());
        #[cfg(feature = "device")]
        assert!(db.auth().remove_device(ann, device).unwrap());
        let new = db.auth().hash_password("a new password").unwrap();
        db.auth().set_password(ann, &new).unwrap();
        let _ = db.auth().revoke_all(ann).unwrap();
        db.auth().erase_account(ann).unwrap();
        let _ = db.backup(&backup).unwrap();
        (point, ann, tokens, keys)
    };
    let into = t.at("restored");
    let _ = nex_db::restore(&backup, &into, RestorePoint::Position(point)).unwrap();
    for _ in 0..2 {
        let db = open(&into);
        assert!(db.auth().account(ann).unwrap().is_none());
        for token in &tokens {
            assert!(!matches!(
                db.auth().validate(token).unwrap(),
                Validation::Valid(_)
            ));
        }
        assert!(db.auth().sessions(ann).unwrap().is_empty());
        for key in &keys {
            assert_eq!(
                db.auth().validate_api_key(key.as_str()).unwrap(),
                ApiKeyCheck::Unknown
            );
        }
        assert!(db.auth().api_keys(ann).unwrap().is_empty());
        #[cfg(feature = "device")]
        assert!(db.auth().devices(ann).unwrap().is_empty());
        for password in [PASSWORD, "a new password"] {
            assert_eq!(
                db.auth()
                    .verify_password("ann@example.com", password)
                    .unwrap(),
                PasswordCheck::Failed
            );
        }
    }
    let _ = sign_up(&open(&into), "ann@example.com");
}

/// Whether any file under `dir` holds `key`'s bytes.
fn holds(dir: &Path, key: &[u8; 32]) -> bool {
    std::fs::read_dir(dir).unwrap().any(|entry| {
        let path = entry.unwrap().path();
        if path.is_dir() {
            holds(&path, key)
        } else {
            std::fs::read(&path).unwrap().windows(32).any(|w| w == key)
        }
    })
}

fn signs_in(db: &Database, who: &str) -> bool {
    matches!(
        db.auth()
            .sign_in(who, PASSWORD, SessionSpec::web())
            .unwrap(),
        nex_db::SignIn::Success { .. }
    )
}

/// A key the application derived; never written by nex-db.
const SECRET: [u8; 32] = [
    0x3a, 0x91, 0x0c, 0x5e, 0xd2, 0x47, 0x88, 0x1f, 0x6b, 0xe0, 0x24, 0x7d, 0xb3, 0x59, 0x0a, 0xc6,
    0x12, 0x9f, 0x4e, 0x73, 0xa8, 0x2d, 0xf1, 0x66, 0x05, 0xbc, 0x38, 0xd9, 0x7a, 0x41, 0xe5, 0x93,
];

fn secret() -> nex_db::Keys {
    nex_db::Keys::secret(&mut SECRET.clone())
}

#[test]
fn test_a_database_under_a_secret_key_keeps_no_key_on_disk_or_in_backups() {
    let t = TempDir::new("secret");
    let db = Database::builder(t.at("db")).keys(secret()).open().unwrap();
    let _ = sign_up(&db, "ann@example.com");
    let _ = page(&db, "/a");
    let _ = db.backup(t.at("backup")).unwrap();
    drop(db);
    assert!(!t.at("db").join("auth").join("keys").exists());
    assert!(!holds(&t.at("db"), &SECRET));
    assert!(!holds(&t.at("backup"), &SECRET));

    let _ = nex_db::restore(t.at("backup"), t.at("restored"), RestorePoint::Latest).unwrap();
    // Only the same bytes open it.
    for keys in [
        nex_db::Keys::in_directory(),
        nex_db::Keys::secret(&mut [9; 32]),
        nex_db::Keys::secret(&mut [0; 32]),
    ] {
        assert!(matches!(
            Database::builder(t.at("restored")).keys(keys).open(),
            Err(Error::KeyUnavailable)
        ));
    }
    let db = Database::builder(t.at("restored"))
        .keys(secret())
        .open()
        .unwrap();
    assert!(signs_in(&db, "ann@example.com"));
    assert!(resolves(&db, "/a"));
}

#[test]
fn test_moving_to_a_secret_key_leaves_later_backups_without_key_material() {
    let t = TempDir::new("to-secret");
    let db = open(&t.at("db"));
    let _ = sign_up(&db, "ann@example.com");
    let _ = page(&db, "/a");
    let file = std::fs::read(t.at("db").join("auth").join("keys")).unwrap();
    let mut old = [0u8; 32];
    old.copy_from_slice(&file[2..34]);
    // A backup with the key in the directory holds it.
    let _ = db.backup(t.at("before")).unwrap();
    assert!(holds(&t.at("before"), &old));

    db.rekey(secret()).unwrap();
    assert!(!t.at("db").join("auth").join("keys").exists());
    let _ = db.backup(t.at("after")).unwrap();
    drop(db);
    for dir in ["db", "after"] {
        assert!(!holds(&t.at(dir), &old));
        assert!(!holds(&t.at(dir), &SECRET));
    }
    let _ = nex_db::restore(t.at("after"), t.at("restored"), RestorePoint::Latest).unwrap();
    assert!(matches!(
        Database::builder(t.at("restored")).open(),
        Err(Error::KeyUnavailable)
    ));
    let db = Database::builder(t.at("restored"))
        .keys(secret())
        .open()
        .unwrap();
    assert!(signs_in(&db, "ann@example.com"));
    assert!(resolves(&db, "/a"));
}

/// A later backup holds writes only while it appends the new records: the
/// archive is opened and read before writes wait, however large it is.
/// Prints the longest commit wait during the backup and outside it.
#[test]
#[allow(clippy::print_stdout)]
fn test_a_later_backup_holds_writes_only_for_the_new_records() {
    use std::{
        sync::atomic::{AtomicBool, Ordering},
        time::{Duration, Instant},
    };

    let t = TempDir::new("wait");
    let backup = t.at("backup");
    let db = open(&t.at("live"));
    let _ = page(&db, "/base");
    let _ = db.backup(&backup).unwrap();
    // About 20 MiB of archive to read again at the next backup.
    let body = "x".repeat(64 * 1024);
    for i in 0..320 {
        let _ = db
            .content()
            .create(
                Entity::new("page")
                    .field("body", body.as_str())
                    .path(format!("/big/{i}")),
            )
            .unwrap();
    }
    let _ = db.backup(&backup).unwrap();
    let _ = page(&db, "/new");

    let stop = AtomicBool::new(false);
    let (took, during, outside) = std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            let mut waits = Vec::new();
            let mut n = 0;
            while !stop.load(Ordering::Acquire) {
                let started = Instant::now();
                let _ = db
                    .content()
                    .create(Entity::new("page").path(format!("/w/{n}")))
                    .unwrap();
                waits.push((started, started.elapsed()));
                n += 1;
            }
            waits
        });
        std::thread::sleep(Duration::from_millis(200));
        let from = Instant::now();
        let info = db.backup(&backup).unwrap();
        let to = Instant::now();
        std::thread::sleep(Duration::from_millis(200));
        stop.store(true, Ordering::Release);
        let waits = writer.join().unwrap();
        assert!(info.incremental());
        // A later backup has no base to fix and copies no store with
        // writes held; its steps add up to no more than its hold.
        let steps = info.held_steps();
        assert_eq!(steps.base() + steps.copy(), Duration::ZERO);
        assert!(
            steps.freeze() + steps.checks() + steps.log_tail() + steps.sync() + steps.keys()
                <= info.held()
        );
        let overlaps = |started: Instant, wait: Duration| started <= to && started + wait >= from;
        let longest = |keep: bool| {
            waits
                .iter()
                .filter(|(s, w)| overlaps(*s, *w) == keep)
                .map(|(_, w)| *w)
                .max()
                .unwrap_or_default()
        };
        (to - from, longest(true), longest(false))
    });
    println!(
        "later backup over a 20 MiB archive: took {took:?}; longest commit wait during it \
         {during:?}, outside it {outside:?}"
    );
    // The archive is read before writes wait: a commit never waits for the
    // whole backup.
    assert!(during < took, "{during:?} {took:?}");
    let at = nex_db::restore(&backup, t.at("restored"), RestorePoint::Latest).unwrap();
    let restored = open(&t.at("restored"));
    assert!(resolves(&restored, "/base") && resolves(&restored, "/new"));
    assert!(at.get() >= 323);
}

/// A first backup takes a directory that holds only the lock file a
/// failed attempt left, and refuses one whose lock another owner holds.
#[test]
fn test_a_first_backup_takes_a_directory_holding_only_its_lock() {
    let t = TempDir::new("lockonly");
    let backup = t.at("backup");
    std::fs::create_dir_all(&backup).unwrap();
    std::fs::write(backup.join("LOCK"), b"").unwrap();
    let db = open(&t.at("live"));
    let _ = page(&db, "/one");
    let info = db.backup(&backup).unwrap();
    assert!(!info.incremental());
    // Anything else still refuses it.
    let other = t.at("used");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("notes.txt"), b"x").unwrap();
    assert!(matches!(db.backup(&other), Err(Error::Invalid { .. })));
    // A directory whose lock is held, here by an open database, is refused
    // before anything is read or written in it.
    let held = t.at("held");
    let holder = open(&held);
    assert!(matches!(db.backup(&held), Err(Error::Locked)));
    drop(holder);
}

/// A restore to a point before a role was taken away, a passkey or device
/// removed, or a recovery code used keeps each of them taken away, and
/// gives back no role granted after the point. The other codes still work.
#[cfg(all(feature = "passkey", feature = "device"))]
#[test]
fn test_removals_after_the_restore_point_stay_and_no_role_comes_back() {
    use nex_db::Role;
    let t = TempDir::new("removals");
    let backup = t.at("backup");
    let (point, ann, used, kept) = {
        let db = open(&t.at("live"));
        let admin = db
            .auth()
            .define_role(Role::new("admin").permission("site:admin"))
            .unwrap();
        let editor = db
            .auth()
            .define_role(Role::new("editor").permission("posts:edit"))
            .unwrap();
        let ann = sign_up(&db, "ann@example.com");
        db.auth().assign_roles(ann, &[admin]).unwrap();
        add_passkey(&db, ann);
        let key = crypt_io::sign::Ed25519SigningKey::from_seed(&[3; 32]).unwrap();
        let device = db
            .auth()
            .bind_device(ann, &nex_db::DeviceKey::ed25519(&key.public_key()).unwrap())
            .unwrap();
        let codes = db.auth().new_recovery_codes(ann).unwrap();
        let mut each = codes.codes();
        let used = each.next().unwrap().to_owned();
        let kept = each.next().unwrap().to_owned();
        let point = db.backup(&backup).unwrap().position();
        // After the point: the admin role swapped for editor, the passkey
        // and the device removed, a code used.
        db.auth().assign_roles(ann, &[editor]).unwrap();
        let passkey = db.auth().passkeys(ann).unwrap()[0].id();
        assert!(db.auth().remove_passkey(ann, passkey).unwrap());
        assert!(db.auth().remove_device(ann, device).unwrap());
        assert!(db.auth().use_recovery_code(ann, &used).unwrap());
        let _ = db.backup(&backup).unwrap();
        (point, ann, used, kept)
    };
    let into = t.at("restored");
    let _ = nex_db::restore(&backup, &into, RestorePoint::Position(point)).unwrap();
    for _ in 0..2 {
        let db = open(&into);
        assert!(!db.auth().allowed(ann, "site:admin").unwrap());
        assert!(!db.auth().allowed(ann, "posts:edit").unwrap());
        assert!(db.auth().passkeys(ann).unwrap().is_empty());
        assert!(db.auth().devices(ann).unwrap().is_empty());
        assert!(!db.auth().use_recovery_code(ann, &used).unwrap());
        drop(db);
    }
    let db = open(&into);
    assert!(db.auth().use_recovery_code(ann, &kept).unwrap());
}

/// A restore to a point before a TOTP secret was removed keeps it removed,
/// and one enrolled after the point is not given back: the password alone
/// signs in. The first open raises `RestoreRemovedSecondFactor` for that
/// account only, once; an account that kept its secret keeps it.
#[cfg(feature = "totp")]
#[test]
fn test_a_totp_secret_removed_after_the_restore_point_stays_removed() {
    use nex_db::{Observer, SecurityEvent};
    use std::sync::{Arc, Mutex};
    #[derive(Clone, Default)]
    struct Events(Arc<Mutex<Vec<SecurityEvent>>>);
    impl Observer for Events {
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
    let needs_code = |db: &Database, who: &str| {
        matches!(
            db.auth().verify_password(who, PASSWORD).unwrap(),
            PasswordCheck::NeedsSecondFactor { .. }
        )
    };
    let t = TempDir::new("totp-removed");
    let backup = t.at("backup");
    let (point, ann) = {
        let db = open(&t.at("live"));
        let ann = sign_up(&db, "ann@example.com");
        let bob = sign_up(&db, "bob@example.com");
        enrol(&db, ann);
        enrol(&db, bob);
        assert!(needs_code(&db, "ann@example.com"));
        let point = db.backup(&backup).unwrap().position();
        // After the point: Ann's secret replaced by a new one.
        assert!(db.auth().remove_totp(ann).unwrap());
        enrol(&db, ann);
        assert!(needs_code(&db, "ann@example.com"));
        let _ = db.backup(&backup).unwrap();
        (point, ann)
    };
    let into = t.at("restored");
    let _ = nex_db::restore(&backup, &into, RestorePoint::Position(point)).unwrap();
    for first in [true, false] {
        let events = Events::default();
        let db = Database::builder(&into)
            .observer(events.clone())
            .open()
            .unwrap();
        assert!(matches!(
            db.auth()
                .verify_password("ann@example.com", PASSWORD)
                .unwrap(),
            PasswordCheck::Verified(_)
        ));
        assert!(needs_code(&db, "bob@example.com"));
        let removed: Vec<_> = events
            .0
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                SecurityEvent::RestoreRemovedSecondFactor { account } => Some(*account),
                _ => None,
            })
            .collect();
        assert_eq!(removed, if first { vec![ann] } else { vec![] });
    }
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

/// A restored database whose removals are still to apply (as while an
/// unseal applies them, or after one failed; put back by hand here): a
/// re-key is refused, since it would retire the keys they are sealed
/// under, and an unseal of the database, sealed or not, answers once they
/// are applied.
#[test]
fn test_a_rekey_waits_for_the_removals_of_a_restore() {
    let t = TempDir::new("rekey-before-removals");
    let (point, token) = {
        let db = open(&t.at("db"));
        let ann = sign_up(&db, "ann@example.com");
        let token = db.auth().issue_session(ann, SessionSpec::web()).unwrap();
        let point = db.backup(t.at("backup")).unwrap().position();
        let _ = db.auth().revoke_all(ann).unwrap();
        let _ = db.backup(t.at("backup")).unwrap();
        (point, token)
    };
    let into = t.at("restored");
    let _ = nex_db::restore(t.at("backup"), &into, RestorePoint::Position(point)).unwrap();
    let reapply = into.join("core").join("reapply");
    let aside = t.at("aside");
    std::fs::rename(&reapply, &aside).unwrap();
    let db = open(&into);
    std::fs::rename(&aside, &reapply).unwrap();
    assert!(matches!(
        db.auth().validate(token.as_str()),
        Ok(Validation::Valid(_))
    ));
    let mut key = [9u8; 32];
    assert!(matches!(
        db.rekey(nex_db::Keys::secret(&mut key)),
        Err(Error::Invalid { field: "rekey", .. })
    ));
    db.unseal().unwrap();
    assert!(!reapply.exists());
    assert!(!matches!(
        db.auth().validate(token.as_str()),
        Ok(Validation::Valid(_))
    ));
    let mut key = [9u8; 32];
    db.rekey(nex_db::Keys::secret(&mut key)).unwrap();
    drop(db);
    let mut key = [9u8; 32];
    let db = Database::builder(&into)
        .keys(nex_db::Keys::secret(&mut key))
        .open()
        .unwrap();
    assert!(!matches!(
        db.auth().validate(token.as_str()),
        Ok(Validation::Valid(_))
    ));
}

/// Random account operations in two realms before and after a restore
/// point, then a restore to every point: each open succeeds, and nothing
/// taken away after the point is back (see `support/random_restore.rs`).
/// Four fixed seeds; `NEX_RESTORE_SEEDS` adds more.
#[test]
fn test_restores_to_every_point_of_random_account_operations() {
    for seed in random_restore::seeds(&[1, 2, 3, 5]) {
        let t = TempDir::new(&format!("random-restore-{seed}"));
        random_restore::run(&t.0, seed, 20, 1, &|dir, events| {
            Database::builder(dir).observer(events).open()
        });
    }
}

/// A restored database opened sealed, its removals not applied yet: a
/// backup of it is refused until an unseal applies them, so no backup
/// holds the restore point's state without the removals waiting on it.
#[test]
fn test_a_backup_waits_for_a_restores_removals() {
    use nex_db::ApiKeyCheck;
    let t = TempDir::new("backup-before-removals");
    let (live, backup) = (t.0.join("live"), t.0.join("backup"));
    let (point, key) = {
        let db = Database::open(&live).unwrap();
        let ann = db.auth().sign_up("ann@example.com", PASSWORD).unwrap();
        let key = db.auth().create_api_key(ann, &["a"], None).unwrap();
        let point = db.backup(&backup).unwrap().position();
        assert!(db.auth().revoke_api_key(key.id()).unwrap());
        let _ = db.backup(&backup).unwrap();
        (point, key.as_str().to_owned())
    };
    let restored = t.0.join("restored");
    let _ = nex_db::restore(&backup, &restored, RestorePoint::Position(point)).unwrap();
    std::fs::write(restored.join("auth").join("sealed"), b"sealed\n").unwrap();
    let db = Database::open(&restored).unwrap();
    let second = t.0.join("second");
    let refused = db.backup(&second);
    // Taken, it held the key as at the restore point, without the
    // revocation waiting on it, and its restore gave the key back.
    assert!(matches!(refused, Err(Error::Invalid { .. })), "{refused:?}");
    assert!(!second.exists());
    db.unseal().unwrap();
    let _ = db.backup(&second).unwrap();
    drop(db);
    let again = t.0.join("again");
    let _ = nex_db::restore(&second, &again, RestorePoint::Latest).unwrap();
    let db = Database::open(&again).unwrap();
    assert!(!matches!(
        db.auth().validate_api_key(&key),
        Ok(ApiKeyCheck::Valid { .. })
    ));
}
